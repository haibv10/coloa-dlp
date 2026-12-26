#!/bin/bash
# Installs Coloa on a clean Ubuntu 26.04 in a virtual machine and checks that the
# service protects /home, also after a reboot. Needs KVM and cloud-localds, but
# no root. Downloads the Ubuntu image the first time.
set -euo pipefail
umask 022

repo=$(cd "$(dirname "$0")/../.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/coloa-dlp
image=$cache/ubuntu-26.04-minimal-cloudimg-amd64.img
url=https://cloud-images.ubuntu.com/minimal/releases/resolute/release
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
mkdir -p "$cache"

if [ ! -f "$image" ]; then
	curl -fsS -o "$image.part" "$url/${image##*/}"
	sum=$(curl -fsS "$url/SHA256SUMS" | awk -v f="*${image##*/}" '$2 == f {print $1}')
	echo "$sum  $image.part" | sha256sum -c --quiet
	mv "$image.part" "$image"
fi

make -C "$repo" --no-print-directory
make -C "$repo" --no-print-directory install DESTDIR="$build/files" >/dev/null
tar -C "$build/files" --owner=0 --group=0 -czf "$build/coloa.tar.gz" .

# Runs at every boot: installs and tests at the first, tests at the second.
cat >"$build/test.sh" <<'EOF'
#!/bin/bash
exec >/dev/ttyS0 2>&1
pass=0 fail=0
check() {
	n=$1; shift
	for _ in $(seq 50); do
		if out=$("$@" 2>&1); then pass=$((pass + 1)); echo "PASS  $n"; return; fi
		sleep 0.2
	done
	fail=$((fail + 1)); echo "FAIL  $n: $out"
}
blocked() { ! out=$(runuser -u alice cat "$1" 2>&1) && [[ $out == *"not permitted"* ]]; }
key=/home/alice/key
if [ ! -e /installed ]; then
	echo "--- first boot"
	useradd -m alice
	{
		echo "-----BEGIN PRIVATE"" KEY-----"
		echo "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDZ"
		echo "-----END PRIVATE"" KEY-----"
	} >$key
	tar -C / -xzf /root/coloa.tar.gz --no-overwrite-dir
	systemd-sysusers coloa.conf
	systemctl daemon-reload
	check "coloa check" coloa check
	check "the service starts" systemctl enable --now coload
	check "audit mode: file is labelled" sh -c "coloa show $key | grep -q secret"
	check "audit mode: file can be read" runuser -u alice cat $key
	check "...and it is logged" sh -c "coloa events | grep -q would_block"
	sed -i 's/^mode = .*/mode = "enforce"/' /etc/coloa/coloa.toml
	check "the service reloads" systemctl reload coload
	check "enforce mode: file is blocked" blocked $key
	echo "4111 1111 1111 1111" >/home/alice/card
	check "card number is labelled" sh -c "coloa show /home/alice/card | grep -q confidential"
	check "the internal disk does not count as USB" \
		runuser -u alice -- sh -c "cat /home/alice/card >/home/alice/copy"
	check "status works for users" sh -c "runuser -u alice coloa status | grep -q 'Mode: *enforce'"
	systemctl kill -s KILL coload
	check "killed service: file is still blocked" blocked $key
	check "...and the service comes back" sh -c "sleep 2; systemctl is-active coload && coloa status"
	touch /installed
	[ $fail = 0 ] || journalctl -u coload --no-pager
	echo "RESULT-1: $pass passed, $fail failed"
	reboot
else
	echo "--- second boot"
	check "the service is running" systemctl is-active coload
	check "file is blocked" blocked $key
	systemctl stop coload
	check "stopped service: file can be read" runuser -u alice cat $key
	check "...and it left no error" sh -c "! systemctl is-failed coload"
	check "stopped service: status says so" sh -c "coloa status | grep -q 'not running'"
	systemd-analyze security coload --no-pager | tail -1
	[ $fail = 0 ] || journalctl -b -u coload --no-pager
	echo "RESULT-2: $pass passed, $fail failed"
	poweroff
fi
EOF
cat >"$build/user-data" <<EOF
#cloud-config
write_files:
  - path: /root/coloa.tar.gz
    encoding: b64
    content: $(base64 -w0 "$build/coloa.tar.gz")
  - path: /root/test.sh
    permissions: "0755"
    encoding: b64
    content: $(base64 -w0 "$build/test.sh")
  - path: /etc/systemd/system/second-boot.service
    content: |
      [Unit]
      ConditionPathExists=/installed
      [Service]
      ExecStart=/root/test.sh
      [Install]
      WantedBy=multi-user.target
runcmd:
  - [systemctl, enable, second-boot.service]
  - [/root/test.sh]
EOF
echo '{"instance-id": "coloa"}' >"$build/meta-data"
cat >"$build/network" <<'EOF'
version: 2
ethernets:
  net:
    match: {driver: virtio_net}
    optional: true
EOF
cloud-localds -N "$build/network" "$build/seed.img" "$build/user-data" "$build/meta-data"
qemu-img create -q -f qcow2 -b "$image" -F qcow2 "$build/disk.qcow2" 8G

# The network goes nowhere. "optional" above keeps the boot from waiting for it.
timeout 240 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 2G \
	-nodefaults -display none -serial stdio \
	-nic user,model=virtio-net-pci,restrict=on \
	-drive "file=$build/disk.qcow2,if=virtio" \
	-drive "file=$build/seed.img,format=raw,if=virtio" </dev/null >"$build/log" || true
grep -aE '^(---|PASS|FAIL|RESULT|→|[A-Z][a-z]{2} [0-9 ]{2} .*coload)' "$build/log" || true

if ! grep -aq 'RESULT-1: [0-9]* passed, 0 failed' "$build/log" ||
	! grep -aq 'RESULT-2: [0-9]* passed, 0 failed' "$build/log"; then
	echo "--- end of the console"
	tail -n 40 "$build/log"
	exit 1
fi
