#!/bin/sh
# PID 1 in the virtual machine: runs the tests, prints the results, powers off.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t bpf bpf /sys/fs/bpf
mount -t securityfs sec /sys/kernel/security
fstype=$(sed 's/.*fstype=\([a-z0-9]*\).*/\1/' /proc/cmdline)
if [ -f /modules/order ]; then
	while read -r module; do insmod "/modules/$module"; done </modules/order
fi
mount -t "$fstype" /dev/vda /mnt || { echo "RESULT: cannot mount $fstype"; poweroff -f; }
# Let users trace their own programs, so that only Coloa stands in the way.
echo 0 >/proc/sys/kernel/yama/ptrace_scope

H=/mnt/home/alice
X=security.bpf.coloa
LOG=/var/log/coloa/events.jsonl
pass=0
fail=0

# Full path: the busybox shell would otherwise run its own smaller setpriv.
user() { /bin/setpriv --reuid 1000 --regid 1000 --clear-groups "$@"; }
result() {
	if [ "$1" = 0 ]; then pass=$((pass + 1)); echo "PASS  $2"
	else fail=$((fail + 1)); echo "FAIL  $2"; sed 's/^/      /' /tmp/out; fi
}
ok() { n=$1; shift; "$@" >/tmp/out 2>&1; result $? "$n"; }
# The command must fail, and for the expected reason.
denied() {
	n=$1; shift
	if "$@" >/tmp/out 2>&1; then result 1 "$n"
	else grep -q 'not permitted' /tmp/out; result $? "$n"; fi
}
# Tries a check for up to 5 seconds.
soon() {
	n=$1; shift
	i=0
	while [ $i -lt 50 ]; do
		if "$@" >/tmp/out 2>&1; then result 0 "$n"; return; fi
		sleep 0.1
		i=$((i + 1))
	done
	result 1 "$n"
}
finish() {
	[ $fail = 0 ] || { echo "--- daemon log"; cat /tmp/daemon.log; }
	echo "RESULT: $pass passed, $fail failed"
	poweroff -f
}
label() { got=$(coloa show "$1"); echo "$got"; [ "$got" = "$2" ]; }
logged() { tail -n 40 $LOG; grep "$1" $LOG | grep -q "$2"; }
idle() { coloa status; coloa status | grep -q 'Scan: *idle'; }
start() {
	rm -f /run/coloa/status.json
	coload >>/tmp/daemon.log 2>&1 &
	daemon=$!
	soon "$1" test -f /run/coloa/status.json
	[ -f /run/coloa/status.json ] || finish
}
configure() {
	cat >/etc/coloa/coloa.toml <<-EOF
		mode = "$1"
		[scan]
		paths = ["/mnt/home"]
		exclude = ["**/skip/**"]
		[policy]
		allowed_programs = ["/bin/reader"]
	EOF
}
reload() { kill -HUP $daemon; soon "$1" grep -q "$2" /tmp/daemon.log; }

SCAN="found by a scan"
HAND="set by hand"
# Put together here, so that secret scanners do not report this file.
KEY="-----BEGIN PRIVATE"" KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ
-----END PRIVATE"" KEY-----"

echo "kernel $(uname -r), $fstype"
mkdir -p $H/skip /mnt/outside
echo hello >$H/plain
echo "$KEY" >$H/key
echo "4111 1111 1111 1111" >$H/card
echo "$KEY" >$H/skip/key
printf 'PK\003\004damaged' >$H/damaged.docx
cp /bin/reader $H/myreader
cp /bin/preload.so $H/preload.so
echo "$KEY" >/mnt/outside/key
mkdir /mnt/outside/dir
echo "$KEY" >/mnt/outside/dir/key
chown -R 1000:1000 /mnt/home/alice /mnt/outside

echo "--- installation"
ok     "coloa check passes"                            coloa check
ok     "the packaged configuration is valid"           sh -c 'mkdir -p /home; coload & sleep 2; kill $!; wait $!; true'
ok     "...and only the filesystem of /home is refused" sh -c 'coload 2>&1 | grep -q "cannot scan /home.*unsupported filesystem"'
ok     "status without a daemon says so"               sh -c 'coloa status | grep -q "not running"'
denied "a user cannot run the daemon"                  sh -c "/bin/setpriv --reuid 1000 --regid 1000 --clear-groups coload || echo not permitted; false"

if [ "$fstype" = btrfs ]; then
	btrfs -q subvolume create /mnt/sub
	configure enforce
	sed -i 's|/mnt/home|/mnt/sub|' /etc/coloa/coloa.toml
	ok "a btrfs subvolume is refused with a clear message" sh -c 'coload 2>&1 | grep -q "in a btrfs subvolume"'
fi

echo "--- labels"
configure enforce
chmod 666 /etc/coloa/coloa.toml
ok     "a configuration that users can change is refused" sh -c 'coload 2>&1 | grep -q "can be changed by other users"'
chmod 644 /etc/coloa/coloa.toml
start  "the daemon starts"
soon   "old file with a private key: secret"           label $H/key "secret ($SCAN)"
soon   "old file with a card number: confidential"     label $H/card "confidential ($SCAN)"
soon   "old file without either: public"               label $H/plain "public ($SCAN)"
soon   "the first scan ends"                           idle
ok     "excluded file: no label"                       label $H/skip/key "no label"
ok     "file outside the scan paths: no label"         label /mnt/outside/key "no label"
ok     "program: no label"                             label $H/myreader "no label"
ok     "damaged file is logged"                        logged damaged.docx '"event":"scan_skipped"'
user sh -c "echo '$KEY' >$H/new"
soon   "new file"                                      label $H/new "secret ($SCAN)"
user cp $H/plain $H/changed
soon   "copied file"                                   label $H/changed "public ($SCAN)"
user sh -c "echo '$KEY' >>$H/changed"
soon   "changed file gets a higher level"              label $H/changed "secret ($SCAN)"
ok     "the log names the rule"                        logged alice/changed '"rule":"private-key","count":1'
ok     "the log does not hold the content"             sh -c "! grep -q MIIEvQ $LOG"
user mv /mnt/outside/key $H/moved
soon   "file moved into the scan path"                 label $H/moved "secret ($SCAN)"
user mv /mnt/outside/dir $H/dir
soon   "directory moved into the scan path"            label $H/dir/key "secret ($SCAN)"
user sh -c "echo clean >$H/new; echo done >$H/marker"
soon   "...later file is scanned"                      label $H/marker "public ($SCAN)"
ok     "a scan never lowers the level"                 label $H/new "secret ($SCAN)"
ok     "coloa label --auto"                            coloa label $H/new --auto
soon   "...lets a scan lower it"                       label $H/new "public ($SCAN)"
ok     "coloa label sets a level by hand"              coloa label $H/plain secret
user sh -c "echo more >>$H/plain; echo done >>$H/marker2"
soon   "...later file is scanned"                      label $H/marker2 "public ($SCAN)"
ok     "a scan does not replace it"                    label $H/plain "secret ($HAND)"
ok     "a user cannot use coloa label"                 sh -c "! /bin/setpriv --reuid 1000 --regid 1000 --clear-groups coloa label $H/plain public"
denied "owner cannot change the label"                 user /bin/setfattr -n $X -v 0x01 $H/key
denied "owner cannot remove the label"                 user /bin/setfattr -x $X $H/key

echo "--- worker"
worker=$(pidof coloa-worker)
ok     "runs as its own user without groups"           sh -c "grep -q 'Uid:.990.990.990.990' /proc/$worker/status && grep -q '^Groups:[[:space:]]*$' /proc/$worker/status"
ok     "has no capabilities"                           grep -q 'CapEff:.0000000000000000' /proc/$worker/status
ok     "is limited by seccomp"                         grep -q 'Seccomp:.2' /proc/$worker/status
kill -STOP $worker
user sh -c "echo '$KEY' >$H/slow"
sleep 11
ok     "a scan that hangs is given up"                 logged alice/slow 'took longer than 10 seconds'
user sh -c "echo '$KEY' >$H/after"
soon   "...and the next file is scanned"               label $H/after "secret ($SCAN)"

echo "--- enforcement"
denied "secret file: user cannot read it"              user cat $H/key
denied "secret file: root cannot read it"              cat $H/key
denied "secret file: cp"                               user cp $H/key $H/copy
denied "secret file: another program"                  user other $H/key
ok     "...is logged"                                  logged '"path":"/mnt/home/alice/key","uid":1000' '"action":"block".*"exe":"/bin/other"'
ok     "secret file: the allowed program reads it"     user reader $H/key
denied "copy of the allowed program"                   user $H/myreader $H/key
ok     "public file: any program reads it"             user cat $H/marker
ok     "confidential file: any program reads it"       user cat $H/card
soon   "...and it is logged"                           logged alice/card '"action":"audit"'
ok     "control: LD_PRELOAD works in other programs"   sh -c "LD_PRELOAD=$H/preload.so other $H/marker | grep -q PRELOADED"
ok     "LD_PRELOAD does not work in the allowed program" sh -c "export LD_PRELOAD=$H/preload.so; reader $H/key >/tmp/pre 2>&1; cat /tmp/pre; grep -q MIIEvQ /tmp/pre && ! grep -q PRELOADED /tmp/pre"
ok     "...and it is logged"                           logged preload.so '"event":"load_code"'
denied "allowed program started by a tracer"           user strace -o /dev/null reader $H/key
mkfifo -m 666 /tmp/fifo
for program in other reader; do
	user $program $H/marker wait </tmp/fifo >/dev/null &
	exec 3>/tmp/fifo
	sleep 0.2
	pid=$(pidof $program)
	if [ $program = other ]; then
		ok     "control: a tracer attaches to other programs" sh -c "/bin/setpriv --reuid 1000 --regid 1000 --clear-groups strace -o /dev/null -p $pid & sleep 0.5; grep 'TracerPid:.[1-9]' /proc/$pid/status; r=\$?; killall strace; exit \$r"
	else
		denied "a tracer cannot attach to the allowed program" user strace -o /dev/null -p $pid
		soon   "...and it is logged"                           logged '"path":"/bin/reader"' '"event":"ptrace".*"exe":"/bin/strace"'
	fi
	exec 3>&-
	wait $!
done
user ln $H/key $H/hardlink
denied "hard link"                                     user cat $H/hardlink
user mv $H/key $H/renamed
denied "renamed file"                                  user cat $H/renamed
/bin/setfattr -n $X -v 0x0100 $H/marker2
denied "invalid label counts as secret"                user cat $H/marker2

echo "--- configuration and restarts"
ok     "a second daemon does not start"                sh -c 'coload 2>&1 | grep -q "already running"'
configure audit
reload "reload to audit mode" "reloaded, now in Audit mode"
ok     "audit mode: secret file can be read"           user cat $H/renamed
soon   "...and it is logged"                           logged alice/renamed '"action":"would_block"'
echo 'mode = ' >/etc/coloa/coloa.toml
reload "invalid configuration is refused" "keeping the old configuration"
ok     "...and the daemon goes on"                     kill -0 $daemon
configure enforce
reload "reload to enforce mode" "reloaded, now in Enforce mode"
denied "enforce mode: secret file is blocked"          user cat $H/renamed
ok     "the allowed program still works"               user reader $H/renamed
soon   "status counts what was blocked"                sh -c "coloa status; coloa status | grep -q 'Blocked: *[1-9]'"
kill -9 $daemon
wait $daemon
denied "killed daemon: secret file is still blocked"   user cat $H/renamed
start  "it starts again"
denied "...secret file is still blocked"               user cat $H/renamed
ok     "...the allowed program works"                  user reader $H/renamed
ok     "...the old programs are gone"                  sh -c '[ "$(ls /sys/fs/bpf/coloa | tr "\n" " ")" = "file_open mmap ptrace " ]'
ok     "coloa events shows recent events"              sh -c "coloa events --since 1h | grep -q would_block"
kill $daemon
ok     "SIGTERM stops the daemon"                      wait $daemon
# The kernel removes the programs a moment after the last reference is gone.
soon   "stopped daemon: nothing is blocked"            user cat $H/renamed
ok     "...and nothing is left behind"                 sh -c '! ls /sys/fs/bpf/coloa /run/coloa/status.json'

finish
