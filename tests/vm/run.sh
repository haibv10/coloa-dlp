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
for program in setfattr setpriv strace dmsetup ntfs-3g; do
	add_program "$(command -v "$program")"
done
for program in coloa coload coloa-worker; do
	add_program "$target/$program"
done
# "reader" stands for an allowed program and "other" for any other program.
gcc -Wall -Werror "$src/reader.c" -o "$build/reader"
add_program "$build/reader"
cp "$root/bin/reader" "$root/bin/other"
gcc -Wall -Werror -pthread "$src/mover.c" -o "$build/mover"
add_program "$build/mover"
gcc -Wall -Werror "$src/peer.c" -o "$build/peer"
add_program "$build/peer"
# The cat and cp of the distribution work differently from those of busybox.
mkdir "$root/dist"
for program in cat cp; do
	add_program "$(command -v "$program")"
	mv "$root/bin/$program" "$root/dist/"
	ln -s busybox "$root/bin/$program"
done
gcc -Wall -Werror -shared -fPIC "$src/preload.c" -o "$root/bin/preload.so"

[ "$fs" != btrfs ] || add_program "$(command -v btrfs)"

modules="usb-storage nls_iso8859-1 9p 9pnet_virtio vsock"
[ "$fs" = ext4 ] || modules="$modules $fs"
for module in $(modprobe --show-depends -a $modules | awk '$1 == "insmod" && !seen[$2]++ {print $2}'); do
	name=$(basename "$module" .zst)
	zstd -qdc "$module" >"$root/modules/$name"
	echo "$name" >>"$root/modules/order"
done
printf 'root:x:0:0::/:/bin/sh\ncoloa:x:990:990::/:/bin/false\n' >"$root/etc/passwd"
cp "$repo/packaging/coloa.toml" "$root/etc/coloa/coloa.toml"
install -m 755 "$src/init.sh" "$root/init"
# ntfs-3g uses FUSE. For the kernel, that could be any program, such as sshfs.
truncate -s 8M "$root/ntfs.img"
mkfs.ntfs -qF "$root/ntfs.img" >/dev/null 2>&1
(cd "$root" && find . | cpio -o -H newc -R 0:0 --quiet | gzip -1) >"$build/initramfs.gz"

truncate -s 512M "$build/disk.img"
"mkfs.$fs" -q "$build/disk.img"
# A second internal disk, and three USB sticks: one to use as it is, and two for
# a device on top of a stick and for an image file on a stick.
for disk in internal:64M stick:64M stick2:64M stick3:128M; do
	size=${disk#*:} disk=${disk%:*}
	truncate -s "$size" "$build/$disk.img"
	mkfs.vfat "$build/$disk.img" >/dev/null
done
usb=(-device qemu-xhci)
for disk in stick stick2 stick3; do
	usb+=(-drive "if=none,id=$disk,file=$build/$disk.img,format=raw"
		-device "usb-storage,drive=$disk,serial=$disk")
done

# A directory of this computer, which the virtual machine mounts over 9P.
mkdir -m 777 "$build/share"
timeout 120 qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 2G \
	-nodefaults -no-reboot -display none -serial stdio \
	-kernel "$kernel" -initrd "$build/initramfs.gz" \
	-drive "file=$build/disk.img,format=raw,if=virtio" \
	-drive "file=$build/internal.img,format=raw,if=virtio" "${usb[@]}" \
	-virtfs "local,path=$build/share,mount_tag=share,security_model=none" \
	-append "console=ttyS0 quiet panic=-1 fstype=$fs" </dev/null | tee "$build/log"

grep -q 'RESULT: [0-9]* passed, 0 failed' "$build/log"
