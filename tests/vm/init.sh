#!/bin/sh
# PID 1 in the virtual machine: runs the tests, prints the results, powers off.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t bpf bpf /sys/fs/bpf
mount -t securityfs sec /sys/kernel/security
fstype=$(sed 's/.*fstype=\([a-z0-9]*\).*/\1/' /proc/cmdline)
while read -r module; do insmod "/modules/$module"; done </modules/order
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
logged() { tail -n 5 $LOG; grep "$1" $LOG | grep -q "$2"; }
idle() { coloa status; coloa status | grep -q 'Scan: *idle'; }
start() {
	rm -f /run/coloa/status.json
	coload >>/tmp/daemon.log 2>&1 &
	daemon=$!
	soon "$1" test -f /run/coloa/status.json
	[ -f /run/coloa/status.json ] || finish
}
# Usage: configure MODE [ACTION], where ACTION is what happens when confidential
# data goes to the network.
configure() {
	cat >/etc/coloa/coloa.toml <<-EOF
		mode = "$1"
		[scan]
		paths = ["/mnt/home"]
		exclude = ["**/skip/**"]
		[policy]
		allowed_programs = ["/bin/reader", "/bin/peer"]
		[network]
		confidential = "${2:-audit}"
		allowed = ["10.9.0.0/16"]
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

echo "--- USB"
i=0
while [ $i -lt 100 ] && [ "$(ls -d /sys/block/sd? 2>/dev/null | wc -l)" -lt 3 ]; do sleep 0.1; i=$((i + 1)); done
mkdir -p /usb /usb2 /usb3 /usbimage /internal /shm
mount -t vfat -o uid=1000 /dev/sda /usb
mount -t vfat -o uid=1000 /dev/vdb /internal
mount -t tmpfs -o mode=1777 tmpfs /shm
echo "0 $(cat /sys/block/sdb/size) linear /dev/sdb 0" | dmsetup create layer
mount -t vfat -o uid=1000 /dev/dm-0 /usb2
mount -t vfat -o uid=1000 /dev/sdc /usb3
dd if=/dev/vdb of=/usb3/image bs=1M 2>/dev/null
losetup /dev/loop0 /usb3/image
mount -t vfat -o uid=1000 /dev/loop0 /usbimage
sleep 3 # The daemon looks for new disks every 2 seconds.
echo "public text" >$H/open
soon   "public file for these tests"                   label $H/open "public ($SCAN)"
# Runs a command that may fail, then checks that nothing sensitive has arrived.
leaks() {
	n=$1; target=$2; shift 2
	user sh -c "$*" >/tmp/out 2>&1
	sync
	if [ -e $target ] && grep -qE "4111|MIIEvQ" $target; then echo "leaked to $target" >>/tmp/out; result 1 "$n"
	else result 0 "$n"; fi
}
ok     "control: public file can be copied"            user cp $H/open /usb/open
ok     "control: ...by the cp of the distribution"     user /dist/cp $H/open /usb/open2
ok     "control: ...through a pipe"                    user sh -c "cat $H/open | /dist/cat >/usb/open3 && grep -q public /usb/open3"
ok     "control: sensitive file to an internal disk"   user cp $H/card /internal/card
denied "sensitive file: cp"                            user cp $H/card /usb/copy
denied "sensitive file: cp of the distribution"        user /dist/cp $H/card /usb/copy
soon   "...is logged"                                  logged '"event":"usb_write","action":"block","level":"confidential","path":"/usb/copy"' '"exe":"/dist/'
user cp $H/card /usb/open
ok     "a refused copy keeps the old file"             grep -q "public text" /usb/open
leaks  "redirected output"             /usb/a          "cat $H/card >/usb/a"
leaks  "...of the distribution's cat"  /usb/a2         "/dist/cat $H/card >/usb/a2"
leaks  "pipe"                          /usb/b          "cat $H/card | dd of=/usb/b"
leaks  "pipe: the reader waits first"  /usb/b2         "(sleep 1; cat $H/card) | dd of=/usb/b2"
leaks  "pipe filled by splice"         /usb/b3         "/dist/cat $H/card | dd of=/usb/b3"
leaks  "pipe emptied by splice"        /usb/b4         "(sleep 1; cat $H/card) | /dist/cat >/usb/b4"
leaks  "pipe filled by write"          /usb/b6         "mover pipe $H/card - | dd of=/usb/b6"
leaks  "three pipes"                   /usb/b5         "/dist/cat $H/card | /dist/cat | tr 5 6 | tee /usb/b5"
leaks  "named pipe"                    /usb/c          "mkfifo /shm/fifo; (sleep 1; cat $H/card >/shm/fifo) & cat </shm/fifo >/usb/c"
leaks  "command substitution"          /usb/d          "x=\$(cat $H/card); echo \$x >/usb/d"
user cp $H/card /shm/card
denied "copy by way of tmpfs"                          user cp /shm/card /usb/e
denied "child of a program that has read it"           user sh -c "read x <$H/card; cp $H/open /usb/f"
denied "target opened before reading"                  user mover write $H/card /usb/g
denied "shared memory"                                 user mover mmap $H/card /usb/h
denied "read by another thread"                        user mover thread $H/card /usb/i
denied "program started by another thread"             user mover exec $H/card /bin/cp $H/open /usb/j
leaks  "allowed program with a secret file" /usb/k     "reader $H/after >/usb/k"
ok     "...which holds nothing"                        test ! -s /usb/k
denied "device on top of a USB disk"                   user cp $H/card /usb2/copy
denied "image file on a USB disk"                      user cp $H/card /usbimage/copy
ok     "nothing sensitive is on any USB disk"          sh -c '! grep -rlE "4111|MIIEvQ" /usb /usb2 /usb3 /usbimage'
ok     "other programs are not affected"               user cp $H/open /usb/open4
coloa label $H/marker internal
ok     "internal file can be copied"                   user cp $H/marker /usb/marker
soon   "...and is logged"                              logged '"path":"/usb/marker"' '"event":"usb_write","action":"audit","level":"internal"'

echo "--- network"
ip link set lo up
OUT=203.0.113.1 # Documentation addresses stand for the outside world.
OUT6=2001:db8::1
IN=10.9.9.9     # Is in the allowed network.
ip addr add $OUT/32 dev lo
ip addr add $IN/32 dev lo
ip addr add $OUT6/128 dev lo nodad 2>/dev/null || ip addr add $OUT6/128 dev lo
echo 3 >/proc/sys/net/ipv4/tcp_fastopen
sleep 1
for address in $OUT $OUT6 $IN 127.0.0.1 ::1; do
	user peer receive $address /shm/got-$address &
done
sleep 0.5
got() { cat /shm/got-$1; grep -q "$2" /shm/got-$1; }
modes="tcp tcp-early tcp-decoy tcp-fastopen sendfile splice udp udp-early udp-redirect"
for mode in $modes udp-unspec; do
	echo "public $mode" >$H/public-$mode
	user peer $mode $OUT $H/public-$mode
	soon   "control: $mode sends a public file"    got $OUT "public $mode"
	denied "secret file: $mode"                    user peer $mode $OUT $H/after
done
soon   "...is logged"                                  logged '"to":"203.0.113.1:7000"' '"event":"network","action":"block","level":"secret".*"exe":"/bin/peer"'
for mode in tcp tcp-early tcp-fastopen sendfile udp udp-early udp-redirect; do
	echo "public $mode" >$H/public6-$mode
	user peer $mode $OUT6 $H/public6-$mode
	soon   "control: IPv6: $mode sends a public file" got $OUT6 "public $mode"
	denied "secret file: IPv6: $mode"              user peer $mode $OUT6 $H/after
	denied "secret file: IPv4 in IPv6: $mode"      user peer $mode ::ffff:$OUT $H/after
done
denied "secret file: another kind of socket"           user peer vsock $OUT $H/after
leaks  "secret file: pipe into another program"  /shm/got-$OUT  "reader $H/after | nc $OUT 7000"
user peer serve $OUT $H/after >/tmp/serve 2>&1 &
sleep 0.3
user peer fetch $OUT /shm/fetched
ok     "secret file: answer to a client"               sh -c "grep 'not permitted' /tmp/serve && ! grep -q MIIEvQ /shm/fetched"
ok     "no secret has arrived outside"                 sh -c "! grep -lE MIIEvQ /shm/got-$OUT /shm/got-$OUT6"
for address in $IN 127.0.0.1 ::1 ::ffff:$IN ::ffff:127.0.0.1; do
	ok     "secret file may go to $address"        user peer tcp-early $address $H/after
	ok     "...also by UDP"                        user peer udp $address $H/after
done
soon   "...and arrives"                                got $IN MIIEvQ
ok     "option A: confidential file may leave"         user peer tcp $OUT6 $H/card
soon   "...and arrives"                                got $OUT6 4111
soon   "...and is logged"                              logged '"to":"\[2001:db8::1\]:7000"' '"event":"network","action":"audit","level":"confidential"'
ok     "...once per connection"                        sh -c "[ \$(grep '\"action\":\"audit\"' $LOG | grep -c '2001:db8') = 1 ]"

mkdir -p /share /fuse
mount -t 9p -o trans=virtio,access=any share /share
cp /ntfs.img /shm/ntfs.img
ntfs-3g -o uid=1000 /shm/ntfs.img /fuse
ok     "control: public file to a network drive"       user cp $H/open /share/open
ok     "control: public file to a FUSE filesystem"     user cp $H/open /fuse/open
denied "secret file: network drive"                    user sh -c "reader $H/after | /dist/cat >/share/secret"
denied "secret file: FUSE filesystem"                  user sh -c "reader $H/after | /dist/cat >/fuse/secret"
ok     "...nothing has arrived"                        sh -c "! grep -rl MIIEvQ /share /fuse"
soon   "...and it is logged"                           logged '"path":"/share/secret"' '"event":"network_write","action":"block","level":"secret"'
ok     "option A: confidential file to a network drive" user cp $H/card /share/card

configure enforce block
kill -HUP $daemon
soon   "option B: reload"                              sh -c "[ \$(grep -c 'reloaded, now in Enforce mode' /tmp/daemon.log) = 1 ]"
denied "option B: confidential file may not leave"     user peer tcp $OUT $H/card
denied "...also not over an older connection"          user peer tcp-early $OUT $H/card
denied "...or to a network drive"                      user cp $H/card /share/card2
ok     "...but to the allowed network"                 user peer tcp $IN $H/card
ok     "...and nothing has arrived outside"            sh -c "! grep -q 4111 /shm/got-$OUT"
ok     "other programs still have network access"      user peer tcp $OUT $H/open

echo "--- configuration and restarts"
ok     "a second daemon does not start"                sh -c 'coload 2>&1 | grep -q "already running"'
configure audit
reload "reload to audit mode" "reloaded, now in Audit mode"
ok     "audit mode: secret file can be read"           user cat $H/renamed
soon   "...and it is logged"                           logged alice/renamed '"action":"would_block"'
ok     "audit mode: sensitive file can be copied to USB" user sh -c "cat $H/card /dev/zero | dd bs=1k count=500 of=/usb/audit"
soon   "...and it is logged"                           logged '"path":"/usb/audit"' '"event":"usb_write","action":"would_block"'
ok     "...only once for all the writes"               sh -c "[ \$(grep -c '\"path\":\"/usb/audit\"' $LOG) = 1 ]"
echo 'mode = ' >/etc/coloa/coloa.toml
reload "invalid configuration is refused" "keeping the old configuration"
ok     "...and the daemon goes on"                     kill -0 $daemon
configure enforce
: >/tmp/daemon.log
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
ok     "...the old programs are gone"                  sh -c '[ ! "$(ls /sys/fs/bpf/coloa | grep -c new)" -gt 0 ] && [ "$(ls /sys/fs/bpf/coloa | wc -l)" = 15 ]'
ok     "coloa events shows recent events"              sh -c "coloa events --since 1h | grep -q would_block"
kill $daemon
ok     "SIGTERM stops the daemon"                      wait $daemon
# The kernel removes the programs a moment after the last reference is gone.
soon   "stopped daemon: nothing is blocked"            user cat $H/renamed
ok     "...and nothing is left behind"                 sh -c '! ls /sys/fs/bpf/coloa /run/coloa/status.json'

finish
