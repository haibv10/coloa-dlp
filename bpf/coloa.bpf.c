// SPDX-License-Identifier: GPL-2.0-only
/* Enforcement in the kernel.
 *
 * The label of a file is read straight from its xattr when a program opens it.
 * Label layout: crates/coloa-common/src/label.rs. Maps and events are shared
 * with crates/coload/src/enforce.rs. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <stdbool.h>
#include <stddef.h>

#define EPERM 1
#define ENODATA 61
#define EOPNOTSUPP 95
#define S_IFMT 0170000
#define S_IFREG 0100000
#define S_IWGRP_OR_OTH 0022
#define FMODE_READ 0x1
#define PROT_EXEC 0x4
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
struct inode {
	__u16 i_mode;
	kuid_t i_uid;
};
struct file {
	__u32 f_mode;
	struct inode *f_inode;
	struct path f_path;
};
struct mm_struct {
	struct file *exe_file;
};
struct task_struct {
	__u32 ptrace;
	int tgid;
	struct mm_struct *mm;
};
#pragma clang attribute pop

extern int bpf_get_file_xattr(struct file *file, const char *name__str,
			      struct bpf_dynptr *value_p) __ksym;
extern struct file *bpf_get_task_exe_file(struct task_struct *task) __ksym;
extern void bpf_put_file(struct file *file) __ksym;
extern int bpf_path_d_path(const struct path *path, char *buf, size_t buf__sz) __ksym;

#define LABEL_VERSION 1
#define LEVELS 4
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

enum event_kind { EVENT_OPEN, EVENT_PTRACE, EVENT_LOAD_CODE };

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

SEC("lsm.s/file_open")
int BPF_PROG(coloa_file_open, struct file *file)
{
	struct task_struct *task = bpf_get_current_task_btf();
	const struct policy *policy;
	__u8 action;
	int level;

	if (!(file->f_mode & FMODE_READ) ||
	    (file->f_inode->i_mode & S_IFMT) != S_IFREG)
		return 0;

	level = read_level(file);
	if (level < 0 || level >= LEVELS)
		return 0;
	policy = get_policy();
	if (!policy)
		return 0;
	action = policy->actions[level];
	if (action == ALLOW || bpf_task_storage_get(&exempt, task, 0, 0))
		return 0;
	if (action == AUDIT) {
		send_file_event(EVENT_OPEN, level, AUDIT, &file->f_path);
		return 0;
	}
	/* Whoever traces an allowed program can read its memory. */
	if (!task->ptrace && is_allowed_program(task))
		return 0;
	action = count_block(policy);
	send_file_event(EVENT_OPEN, level, action, &file->f_path);
	return action == BLOCK ? -EPERM : 0;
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
 * LD_PRELOAD and similar ways to run other code under its name. */
SEC("lsm/mmap_file")
int BPF_PROG(coloa_mmap, struct file *file, unsigned long reqprot,
	     unsigned long prot, unsigned long flags)
{
	const struct policy *policy;
	struct inode *inode;
	__u8 action;

	if (!file || !(prot & PROT_EXEC))
		return 0;
	inode = file->f_inode;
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
