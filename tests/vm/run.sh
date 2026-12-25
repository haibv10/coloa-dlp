#!/bin/bash
# Runs init.sh, the end-to-end tests, in a QEMU virtual machine with the same
# kernel version as this computer. A mistake in the enforcement could lock up
# the system it runs on, so it is never tested on the computer itself.
#
# Usage: run.sh [ext4|xfs|btrfs]
# Needs KVM and Debian or Ubuntu, but no root.
set -euo pipefail
umask 022

fs=${1:-ext4}
src=$(cd "$(dirname "$0")" && pwd)
repo=$(dirname "$(dirname "$src")")
cache=${XDG_CACHE_HOME:-$HOME/.cache}/coloa-dlp
target=${CARGO_TARGET_DIR:-$repo/target}/debug
release=$(uname -r)
build=$(mktemp -d)
trap 'rm -rf "$build"' EXIT
root=$build/root
mkdir -p "$cache"

(cd "$repo" && cargo build --locked)

# /boot/vmlinuz is readable by root only, so take the kernel from its package.
kernel=$cache/vmlinuz-$release
if [ ! -f "$kernel" ]; then
	(cd "$build" && apt-get download "linux-image-$release")
	dpkg-deb -x "$build"/linux-image-*.deb "$build/kernel"
	mv "$build/kernel/boot/vmlinuz-$release" "$kernel"
fi

mkdir -p "$root"/{bin,proc,sys,dev,mnt,tmp,run,etc/coloa,var/log,modules}
chmod 755 "$root"
cp "$(command -v busybox)" "$root/bin/busybox"
for applet in $("$root/bin/busybox" --list); do
	[ "$applet" = busybox ] || ln -s busybox "$root/bin/$applet"
done

add_program() {
	cp --remove-destination -L "$1" "$root/bin/"
	for lib in $(ldd "$1" | grep -o '/[^ ]*'); do
		mkdir -p "$root$(dirname "$lib")"
		cp -L "$lib" "$root$lib"
	done
}
for program in setfattr setpriv strace; do
	add_program "$(command -v "$program")"
done
for program in coloa coload coloa-worker; do
	add_program "$target/$program"
done
# "reader" stands for an allowed program and "other" for any other program.
gcc -Wall -Werror "$src/reader.c" -o "$build/reader"
add_program "$build/reader"
cp "$root/bin/reader" "$root/bin/other"
gcc -Wall -Werror -shared -fPIC "$src/preload.c" -o "$root/bin/preload.so"

[ "$fs" != btrfs ] || add_program "$(command -v btrfs)"

if [ "$fs" != ext4 ]; then
	for module in $(modprobe --show-depends "$fs" | awk '$1 == "insmod" {print $2}'); do
		name=$(basename "$module" .zst)
		zstd -qdc "$module" >"$root/modules/$name"
		echo "$name" >>"$root/modules/order"
	done
fi
printf 'root:x:0:0::/:/bin/sh\ncoloa:x:990:990::/:/bin/false\n' >"$root/etc/passwd"
cp "$repo/packaging/coloa.toml" "$root/etc/coloa/coloa.toml"
install -m 755 "$src/init.sh" "$root/init"
(cd "$root" && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1) >"$build/initramfs.gz"

truncate -s 512M "$build/disk.img"
"mkfs.$fs" -q "$build/disk.img"

timeout 120 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 2G \
	-nodefaults -no-reboot -display none -serial stdio \
	-kernel "$kernel" -initrd "$build/initramfs.gz" \
	-drive "file=$build/disk.img,format=raw,if=virtio" \
	-append "console=ttyS0 quiet panic=-1 fstype=$fs" </dev/null | tee "$build/log"

grep -q 'RESULT: [0-9]* passed, 0 failed' "$build/log"
