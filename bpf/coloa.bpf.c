// SPDX-License-Identifier: GPL-2.0-only
/* Enforcement in the kernel.
 *
 * The label of a file is read straight from its xattr when a program opens it.
 *
 * A process that reads a labelled file is marked with the level of the file,
 * and may not write to USB disks if the policy says so. The mark is never
 * removed. It spreads to child processes, and through pipes and files on tmpfs
 * to whoever reads from them.
 *
 * Label layout: crates/coloa-common/src/label.rs. Maps and events are shared
 * with crates/coload/src/enforce.rs. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
#include <stddef.h>

#define EPERM 1
#define ENOMEM 12
#define ENODATA 61
#define EOPNOTSUPP 95
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IWGRP_OR_OTH 0022
#define S_IFIFO 0010000
#define FMODE_READ 0x1
#define FMODE_WRITE 0x2
#define MAY_WRITE 0x2
#define MAY_READ 0x4
#define PROT_EXEC 0x4
#define MAP_SHARED 0x1 /* Also set in MAP_SHARED_VALIDATE. */
#define CLONE_THREAD 0x10000
#define TMPFS_MAGIC 0x01021994
#define MNT_NOSUID 0x1
#define PTRACE_MODE_ATTACH 0x2
#define PATH_MAX 4096

/* Only the kernel fields used here. Their real positions are filled in when
 * the program is loaded (CO-RE), so no generated vmlinux.h is needed. */
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct vfsmount {
	int mnt_flags;
};
struct path {
	struct vfsmount *mnt;
};
typedef struct {
	__u32 val;
} kuid_t;
struct gendisk {
	__u64 diskseq;
};
struct block_device {
	struct gendisk *bd_disk;
};
struct super_block {
	unsigned long s_magic;
	struct block_device *s_bdev;
};
struct inode {
	__u16 i_mode;
	kuid_t i_uid;
	unsigned long i_ino;
	struct super_block *i_sb;
	struct pipe_inode_info *i_pipe;
};
struct file {
	__u32 f_mode;
	struct inode *f_inode;
	struct path f_path;
};
struct kiocb {
	struct file *ki_filp;
};
struct linux_binprm {
	struct file *file;
};
struct mm_struct {
	struct file *exe_file;
};
struct task_struct {
	__u32 ptrace;
	int tgid;
	struct mm_struct *mm;
	struct task_struct *group_leader;
};
#pragma clang attribute pop

extern int bpf_get_file_xattr(struct file *file, const char *name__str,
			      struct bpf_dynptr *value_p) __ksym;
extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern void bpf_put_file(struct file *file) __ksym;
extern int bpf_path_d_path(const struct path *path, char *buf, size_t buf__sz) __ksym;
extern void bpf_rcu_read_lock(void) __ksym;
extern void bpf_rcu_read_unlock(void) __ksym;

#define LABEL_VERSION 1
#define LEVELS 4
#define LEVEL_PUBLIC 0
#define LEVEL_SECRET 3
#define SOURCE_MANUAL 1

struct label {
	__u8 version;
	__u8 level;
	__u8 source;
	__u8 reserved;
	__u32 rules_id;
	__u64 mtime_ns;
	__u64 size;
};

enum action { ALLOW, AUDIT, BLOCK, WOULD_BLOCK };

struct policy {
	__u8 enforce;
	__u8 actions[LEVELS];
	__u8 usb[LEVELS];
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct policy);
} policy SEC(".maps");

/* Programs that may read blocked files, by the inode of their executable. The
 * daemon keeps these files open, so the entries cannot disappear while it runs. */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} allowed_programs SEC(".maps");

/* Set on the daemon itself. Bound to the task, so it dies with it. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} exempt SEC(".maps");

/* file_open can sleep, so a global or per-CPU buffer could be overwritten by
 * another task. Each task gets its own. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct label);
} label_buf SEC(".maps");

/* What a process has read. Kept on the first thread of the process. */
struct mark {
	__u8 level;
	/* The last file it was reported for, to report each file only once. */
	__u64 reported_inode;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct mark);
} processes SEC(".maps");

/* Level of what marked processes have written to files on tmpfs. */
struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} tmpfs_files SEC(".maps");

/* The same for pipes, by the address of their struct pipe_inode_info. Programs
 * that trace functions cannot use inode storage. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);
	__type(value, __u8);
} pipes SEC(".maps");

/* Disks that are not connected by USB, by their sequence number, which the
 * kernel never uses twice. The daemon fills this in. A disk that it has not
 * looked at yet counts as USB, so a new one cannot slip through. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} internal_disks SEC(".maps");

enum event_kind { EVENT_OPEN, EVENT_PTRACE, EVENT_LOAD_CODE, EVENT_USB_WRITE };

struct event {
	__u32 pid;
	__u32 uid;
	__u32 target; /* Only for EVENT_PTRACE. */
	__u8 kind;
	__u8 level;
	__u8 action;
	__u8 pad;
	char path[PATH_MAX];
	char exe[PATH_MAX];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 8 * 1024 * 1024);
} events SEC(".maps");

enum counter { BLOCKED, WOULD_HAVE_BLOCKED, LOST_EVENTS, COUNTERS };

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, COUNTERS);
	__type(key, __u32);
	__type(value, __u64);
} counters SEC(".maps");

static __always_inline void count(__u32 counter)
{
	__u64 *value = bpf_map_lookup_elem(&counters, &counter);

	if (value)
		__sync_fetch_and_add(value, 1);
}

/* Starts an event about the current program. It must be submitted. */
static __always_inline struct event *new_event(__u8 kind, __u8 level, __u8 action)
{
	struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);

	if (!event) {
		count(LOST_EVENTS);
		return NULL;
	}
	event->pid = bpf_get_current_pid_tgid() >> 32;
	event->uid = (__u32)bpf_get_current_uid_gid();
	event->target = 0;
	event->kind = kind;
	event->level = level;
	event->action = action;
	event->pad = 0;
	event->path[0] = 0;
	event->exe[0] = 0;
	return event;
}

static __always_inline void send_file_event(__u8 kind, __u8 level, __u8 action,
					    const struct path *path)
{
	struct event *event = new_event(kind, level, action);
	struct file *exe;

	if (!event)
		return;
	if (bpf_path_d_path(path, event->path, sizeof(event->path)) < 0)
		event->path[0] = 0;
	exe = bpf_get_task_exe_file(bpf_get_current_task_btf());
	if (exe) {
		if (bpf_path_d_path(&exe->f_path, event->exe, sizeof(event->exe)) < 0)
			event->exe[0] = 0;
		bpf_put_file(exe);
	}
	bpf_ringbuf_submit(event, 0);
}

/* Counts something that is not allowed. Returns the action to log. */
static __always_inline __u8 count_block(const struct policy *policy)
{
	count(policy->enforce ? BLOCKED : WOULD_HAVE_BLOCKED);
	return policy->enforce ? BLOCK : WOULD_BLOCK;
}

static __always_inline const struct policy *get_policy(void)
{
	__u32 key = 0;

	return bpf_map_lookup_elem(&policy, &key);
}

/* Takes task_lock(task): see coloa_ptrace. */
static __always_inline bool is_allowed_program(struct task_struct *task)
{
	struct file *exe = bpf_get_task_exe_file(task);
	bool allowed;

	if (!exe)
		return false;
	allowed = bpf_inode_storage_get(&allowed_programs, exe->f_inode, 0, 0);
	bpf_put_file(exe);
	return allowed;
}

/* Level of the file, or -1 if it has no label. */
static __always_inline int read_level(struct file *file)
{
	struct bpf_dynptr value;
	struct label *label;
	int ret;

	label = bpf_task_storage_get(&label_buf, bpf_get_current_task_btf(), 0,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!label || bpf_dynptr_from_mem(label, sizeof(*label), 0, &value))
		return LEVEL_SECRET;

	ret = bpf_get_file_xattr(file, "security.bpf.coloa", &value);
	if (ret == -ENODATA || ret == -EOPNOTSUPP)
		return -1;
	/* Anything that is not a valid label counts as secret. */
	if (ret != sizeof(*label) || label->version != LABEL_VERSION ||
	    label->level > LEVEL_SECRET || label->source > SOURCE_MANUAL ||
	    label->reserved)
		return LEVEL_SECRET;
	return label->level;
}

static __always_inline struct mark *get_mark(void)
{
	struct task_struct *task = bpf_get_current_task_btf();

	return bpf_task_storage_get(&processes, task->group_leader, 0, 0);
}

/* Raises the mark of the current process. Fails only without memory. */
static __always_inline bool mark_process(__u8 level)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct mark *mark;

	mark = bpf_task_storage_get(&processes, task->group_leader, 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!mark)
		return false;
	if (mark->level < level)
		mark->level = level;
	return true;
}

/* The current process is about to write to this pipe. */
static __always_inline void write_pipe(struct pipe_inode_info *pipe)
{
	__u64 key = (__u64)pipe;
	struct mark *mark = get_mark();
	__u8 *old, level;

	if (!mark)
		return;
	level = mark->level;
	old = bpf_map_lookup_elem(&pipes, &key);
	if (!old || *old < level)
		bpf_map_update_elem(&pipes, &key, &level, BPF_ANY);
}

/* The current process has read from this pipe. */
static __always_inline void read_pipe(struct pipe_inode_info *pipe)
{
	__u64 key = (__u64)pipe;
	__u8 *level = bpf_map_lookup_elem(&pipes, &key);

	if (level)
		mark_process(*level);
}

static __always_inline bool is_fifo(struct inode *inode)
{
	return (inode->i_mode & S_IFMT) == S_IFIFO;
}

static __always_inline bool is_on_usb(struct inode *inode)
{
	struct block_device *device = inode->i_sb->s_bdev;
	__u64 disk;

	if (!device)
		return false;
	disk = device->bd_disk->diskseq;
	return !bpf_map_lookup_elem(&internal_disks, &disk);
}

/* Applies the USB policy to a regular file that is about to be written. */
static __always_inline int check_usb_write(struct file *file)
{
	const struct policy *policy;
	struct inode *inode = file->f_inode;
	struct mark *mark = get_mark();
	__u8 level, action;

	if (!mark)
		return 0;
	level = mark->level;
	policy = get_policy();
	if (!policy || level >= LEVELS)
		return 0;
	action = policy->usb[level];
	if (action == ALLOW || !is_on_usb(inode))
		return 0;
	if (action == BLOCK)
		action = policy->enforce ? BLOCK : WOULD_BLOCK;
	if (mark->reported_inode != inode->i_ino) {
		mark->reported_inode = inode->i_ino;
		if (action != AUDIT)
			count_block(policy);
		send_file_event(EVENT_USB_WRITE, level, action, &file->f_path);
	}
	return action == BLOCK ? -EPERM : 0;
}

SEC("lsm.s/file_open")
int BPF_PROG(coloa_file_open, struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct policy *policy;
	__u8 action;
	bool marked;
	int level, ret;

	if ((file->f_inode->i_mode & S_IFMT) != S_IFREG)
		return 0;
	if (file->f_mode & FMODE_WRITE) {
		/* Later writes are checked too. Failing here already keeps
		 * O_TRUNC from emptying a file that cannot be written. */
		bpf_rcu_read_lock();
		ret = check_usb_write(file);
		bpf_rcu_read_unlock();
		if (ret)
			return ret;
	}
	if (!(file->f_mode & FMODE_READ))
		return 0;

	level = read_level(file);
	if (level < 0 || level >= LEVELS)
		return 0;
	policy = get_policy();
	if (!policy || bpf_task_storage_get(&exempt, task, 0, 0))
		return 0;
	action = policy->actions[level];
	/* Whoever traces an allowed program can read its memory. */
	if (action == BLOCK && (task->ptrace || !is_allowed_program(task))) {
		action = count_block(policy);
		send_file_event(EVENT_OPEN, level, action, &file->f_path);
		if (action == BLOCK)
			return -EPERM;
	} else if (action == AUDIT) {
		send_file_event(EVENT_OPEN, level, AUDIT, &file->f_path);
	}

	if (level == LEVEL_PUBLIC)
		return 0;
	bpf_rcu_read_lock();
	marked = mark_process(level);
	bpf_rcu_read_unlock();
	return marked || !policy->enforce ? 0 : -EPERM;
}

/* Runs for every read and write. */
SEC("lsm/file_permission")
int BPF_PROG(coloa_file_permission, struct file *file, int mask)
{
	struct inode *inode = file->f_inode;
	__u32 type = inode->i_mode & S_IFMT;
	struct mark *mark;
	__u8 *level;

	if (type != S_IFREG && type != S_IFIFO)
		return 0;
	if (mask & MAY_READ) {
		/* Pipes are handled in coloa_pipe_read: when a read starts, the
		 * data may not have been written yet. */
		level = bpf_inode_storage_get(&tmpfs_files, inode, 0, 0);
		if (level)
			mark_process(*level);
	}
	if (!(mask & MAY_WRITE))
		return 0;
	if (type == S_IFIFO) {
		write_pipe(inode->i_pipe);
		return 0;
	}
	mark = get_mark();
	if (!mark)
		return 0;
	if (inode->i_sb->s_magic == TMPFS_MAGIC) {
		level = bpf_inode_storage_get(&tmpfs_files, inode, 0,
					      BPF_LOCAL_STORAGE_GET_F_CREATE);
		if (level && *level < mark->level)
			*level = mark->level;
		return 0;
	}
	return check_usb_write(file);
}

/* A new process starts with the mark of its parent. */
SEC("lsm/task_alloc")
int BPF_PROG(coloa_fork, struct task_struct *task, unsigned long clone_flags)
{
	struct mark *parent, *child;

	if (clone_flags & CLONE_THREAD)
		return 0;
	parent = get_mark();
	if (!parent)
		return 0;
	child = bpf_task_storage_get(&processes, task, 0,
				     BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!child)
		return -ENOMEM;
	child->level = parent->level;
	return 0;
}

/* A thread that starts a program becomes the first thread of the process. */
SEC("lsm/bprm_check_security")
int BPF_PROG(coloa_exec, struct linux_binprm *bprm)
{
	struct mark *process, *thread;

	process = get_mark();
	if (!process)
		return 0;
	thread = bpf_task_storage_get(&processes, bpf_get_current_task_btf(), 0,
				      BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!thread)
		return -ENOMEM;
	thread->level = process->level;
	return 0;
}

SEC("fexit/anon_pipe_read")
int BPF_PROG(coloa_pipe_read, struct kiocb *iocb, void *to, long ret)
{
	read_pipe(iocb->ki_filp->f_inode->i_pipe);
	return 0;
}

/* The address may be used again for a new pipe. */
SEC("fentry/free_pipe_info")
int BPF_PROG(coloa_pipe_free, struct pipe_inode_info *pipe)
{
	__u64 key = (__u64)pipe;

	bpf_map_delete_elem(&pipes, &key);
	return 0;
}

/* sendfile() and splice() fill a pipe without calling file_permission for it. */
SEC("fentry/splice_file_to_pipe")
int BPF_PROG(coloa_fill_pipe, struct file *in, struct pipe_inode_info *pipe)
{
	write_pipe(pipe);
	return 0;
}

/* splice() and tee() also move data out of pipes. Data can arrive while they
 * wait, so look before and after. */
static __always_inline int move_data(struct file *in, struct file *out)
{
	if (is_fifo(in->f_inode))
		read_pipe(in->f_inode->i_pipe);
	if (is_fifo(out->f_inode))
		write_pipe(out->f_inode->i_pipe);
	return 0;
}

SEC("fentry/do_splice")
int BPF_PROG(coloa_splice, struct file *in, void *off_in, struct file *out)
{
	return move_data(in, out);
}

SEC("fexit/do_splice")
int BPF_PROG(coloa_splice_done, struct file *in, void *off_in, struct file *out)
{
	return move_data(in, out);
}

SEC("fentry/do_tee")
int BPF_PROG(coloa_tee, struct file *in, struct file *out)
{
	return move_data(in, out);
}

SEC("fexit/do_tee")
int BPF_PROG(coloa_tee_done, struct file *in, struct file *out)
{
	return move_data(in, out);
}

/* Nobody but root may take control of an allowed program.
 *
 * The kernel calls this hook while it holds task_lock(child), a spinlock.
 * bpf_get_task_exe_file() takes the same lock, so calling it here for any task
 * can deadlock the machine. The lock also keeps child->mm valid, so it is safe
 * to follow the pointers. The daemon looks up the paths for the log. */
SEC("lsm/ptrace_access_check")
int BPF_PROG(coloa_ptrace, struct task_struct *child, unsigned int mode)
{
	const struct policy *policy = get_policy();
	struct event *event;
	struct mm_struct *mm;
	struct file *exe;
	__u8 action;

	if (!policy || !(mode & PTRACE_MODE_ATTACH) ||
	    (__u32)bpf_get_current_uid_gid() == 0)
		return 0;
	mm = child->mm;
	if (!mm)
		return 0;
	exe = mm->exe_file;
	if (!exe || !bpf_inode_storage_get(&allowed_programs, exe->f_inode, 0, 0))
		return 0;
	action = count_block(policy);
	event = new_event(EVENT_PTRACE, LEVEL_SECRET, action);
	if (event) {
		event->target = child->tgid;
		bpf_ringbuf_submit(event, 0);
	}
	return action == BLOCK ? -EPERM : 0;
}

/* An allowed program may only load code that root installed. This stops
 * LD_PRELOAD and similar ways to run other code under its name. The hook also
 * covers writing to USB disks through shared memory. */
SEC("lsm/mmap_file")
int BPF_PROG(coloa_mmap, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags)
{
	const struct policy *policy;
	struct inode *inode;
	__u8 action;

	if (!file)
		return 0;
	inode = file->f_inode;
	/* Writes to shared memory do not go through file_permission. Checking the
	 * file and not prot also covers a later mprotect(). */
	if ((flags & MAP_SHARED) && (file->f_mode & FMODE_WRITE) &&
	    (inode->i_mode & S_IFMT) == S_IFREG && check_usb_write(file))
		return -EPERM;
	if (!(prot & PROT_EXEC))
		return 0;
	/* Users can mount FUSE filesystems that claim any owner, but such mounts
	 * are always nosuid. */
	if (inode->i_uid.val == 0 && !(inode->i_mode & S_IWGRP_OR_OTH) &&
	    !(file->f_path.mnt->mnt_flags & MNT_NOSUID))
		return 0;
	policy = get_policy();
	if (!policy || !is_allowed_program(bpf_get_current_task_btf()))
		return 0;
	action = count_block(policy);
	send_file_event(EVENT_LOAD_CODE, LEVEL_SECRET, action, &file->f_path);
	return action == BLOCK ? -EPERM : 0;
}

char LICENSE[] SEC("license") = "GPL";
