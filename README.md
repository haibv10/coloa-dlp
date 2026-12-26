# Coloa DLP

**The walls were never the problem. The leak was.**

Coloa is a data loss prevention (DLP) agent for Linux. It finds files that hold
sensitive data, labels them, and uses eBPF to stop programs that should not read
them, inside the kernel.

Coloa is named after Cổ Loa, the ancient Vietnamese citadel. In the legend, it
fell not because its walls were weak, but because the secret of its magic
crossbow was leaked from the inside.

```console
$ coloa scan ~/Documents
secret       /home/alice/Documents/deploy.pem (private-key x1)
confidential /home/alice/Documents/customers.xlsx (citizen-id x12)
214 files scanned, 2 sensitive, 31 of an unsupported type, 0 failed

$ cp ~/Documents/deploy.pem /tmp
cp: cannot open '/home/alice/Documents/deploy.pem' for reading: Operation not permitted
```

## What it does

- **Finds** private keys, AWS and GitHub tokens, payment card numbers and
  Vietnamese citizen ID (CCCD) numbers in text, `docx`, `xlsx` and `pptx` files.
  You can add rules of your own.
- **Labels** each file as `public`, `internal`, `confidential` or `secret`. The
  label is stored on the file itself. Only root can change it.
- **Blocks** programs from reading `secret` files, unless you allow them. This
  also covers copies, renamed files, `LD_PRELOAD` and debuggers.
- **Keeps data off USB disks.** A program that has read a sensitive file cannot
  write to a USB disk, not even through a pipe, a temporary file in `/tmp` or
  another process that it starts.
- **Keeps data off the network.** The same goes for sending: by default, a program
  that has read a `secret` file cannot send anything to another computer or write
  to a network drive. You can list networks that are allowed.
- **Logs** every blocked attempt as one line of JSON, without the sensitive data.

It starts in audit mode, which only logs. You switch to blocking when the log
looks right.

## What it does not do

It does not control the clipboard yet, and it does not read PDF files or images.
By default, `confidential` files may still be sent to the network, which is only
logged. Coloa protects against ordinary users and the programs they run, not
against root. [The specification](docs/spec.md) (in Vietnamese) lists all known
limits in section 10. Read them before you rely on Coloa.

## Requirements

- Linux 6.15 or later with BTF, and `bpf` in `/sys/kernel/security/lsm`.
- Files on ext4, xfs or btrfs. Directories in a btrfs subvolume are not supported.
- To build: Rust 1.93 or later, `clang`, `make`, `pkg-config`, and the
  development files of libelf and zlib.

Coloa is tested on Ubuntu 26.04, x86-64.

## Install

```bash
sudo apt install build-essential cargo clang pkg-config libelf-dev zlib1g-dev
make
sudo make install
coloa check
sudo systemctl enable --now coload
```

If `coloa check` says that BPF LSM is missing, add `bpf` to the end of the list
in the `lsm=` kernel parameter and restart.

## Use

| Command | What it does |
|---|---|
| `coloa check` | Checks that the kernel has everything Coloa needs |
| `coloa scan <path>` | Shows what is sensitive, without labelling it |
| `coloa show <file>` | Shows the label of a file |
| `sudo coloa label <file> <level>` | Sets a label by hand. Scans do not change it |
| `sudo coloa label <file> --auto` | Drops the label and scans the file again |
| `coloa status` | Shows the mode and the counters |
| `sudo coloa events --since 1h` | Shows the event log |

To start blocking:

1. Look for programs that need access: `sudo coloa events | grep would_block`.
2. Add them to `allowed_programs` (for reading) or change `[usb]` and
   `[network]` in `/etc/coloa/coloa.toml`.
3. Set `mode = "enforce"` in the same file.
4. Run `sudo systemctl reload coload`.

`sudo systemctl stop coload` turns the protection off. If the daemon crashes, the
protection stays on.

## Develop

| Directory | Content |
|---|---|
| `bpf/` | The eBPF programs, in C |
| `crates/coload` | The daemon |
| `crates/coloa-scan` | The detectors, and the sandboxed process that runs them |
| `crates/coloa` | The command line tool |
| `crates/coloa-common` | Label format, configuration and other shared code |
| `packaging/` | Default configuration and systemd files |
| `tests/vm/` | End-to-end tests in a virtual machine |

```bash
make test                 # format, lints and unit tests
tests/vm/run.sh           # enforcement, in a virtual machine; also: xfs, btrfs
tests/vm/install.sh       # installation on a clean Ubuntu, in a virtual machine
```

The virtual machine tests need KVM and QEMU, but no root. Never try a changed
eBPF program on your own computer first: a mistake there can freeze the system.

## License

[Apache-2.0](LICENSE), except for the eBPF programs in `bpf/`, which are
[GPL-2.0-only](bpf/LICENSE).
