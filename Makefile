CARGO ?= cargo
DESTDIR ?=
TARGET := $(or $(CARGO_TARGET_DIR),target)/release

.PHONY: all test test-vm install uninstall

all:
	$(CARGO) build --release --locked

test:
	$(CARGO) fmt --check
	$(CARGO) clippy --all-targets --locked -- -D warnings
	$(CARGO) test --locked

# Tests enforcement in a virtual machine. Needs no root.
test-vm:
	tests/vm/run.sh

# Does not build, so that cargo never runs as root: run "make" first.
install:
	install -Dm755 $(TARGET)/coloa $(DESTDIR)/usr/bin/coloa
	install -Dm755 $(TARGET)/coload $(DESTDIR)/usr/libexec/coloa/coload
	install -Dm755 $(TARGET)/coloa-worker $(DESTDIR)/usr/libexec/coloa/coloa-worker
	install -Dm644 packaging/coload.service $(DESTDIR)/usr/lib/systemd/system/coload.service
	install -Dm644 packaging/sysusers.conf $(DESTDIR)/usr/lib/sysusers.d/coloa.conf
	install -Dm644 README.md $(DESTDIR)/usr/share/doc/coloa/README.md
	test -e $(DESTDIR)/etc/coloa/coloa.toml || \
		install -Dm644 packaging/coloa.toml $(DESTDIR)/etc/coloa/coloa.toml
ifeq ($(DESTDIR),)
	systemd-sysusers coloa.conf
	systemctl daemon-reload
endif

# Keeps the configuration, the event log and the labels on files.
uninstall:
	-systemctl disable --now coload
	rm -f /usr/bin/coloa /usr/lib/systemd/system/coload.service /usr/lib/sysusers.d/coloa.conf
	rm -rf /usr/libexec/coloa /usr/share/doc/coloa
	systemctl daemon-reload
