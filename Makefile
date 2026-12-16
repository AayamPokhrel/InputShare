PREFIX ?= /usr/local
CARGO_TARGET_DIR ?= target
BINDIR = $(DESTDIR)$(PREFIX)/bin
SHARE = $(DESTDIR)$(PREFIX)/share
UNITDIR = $(DESTDIR)$(PREFIX)/lib/systemd/user
GNOMEDIR = $(SHARE)/gnome-shell/extensions/inputshare@aayampokhrel.github.io
BINS = inputshare inputshare-agent inputshare-helper inputshare-desktop
ARCHDIR = $(abspath $(CARGO_TARGET_DIR))/arch
VERSION ?= $(shell cargo pkgid --locked -p inputshare | sed 's/.*@//')

.PHONY: all check install uninstall arch arch-package

all:
	cargo build --workspace --locked --release

arch: all
	$(MAKE) arch-package

arch-package:
	test -n "$(VERSION)"
	install -d "$(ARCHDIR)"
	sed 's/@VERSION@/$(VERSION)/g' packaging/linux/PKGBUILD.in > "$(ARCHDIR)/PKGBUILD"
	cd "$(ARCHDIR)" && INPUTSHARE_ROOT="$(CURDIR)" INPUTSHARE_TARGET="$(abspath $(CARGO_TARGET_DIR))" makepkg --clean --force

check:
	cargo fmt --all --check
	cargo clippy --workspace --locked --all-targets -- -D warnings
	cargo test --workspace --locked

install:
	install -d "$(BINDIR)" "$(UNITDIR)" "$(SHARE)/polkit-1/actions" "$(SHARE)/licenses/inputshare"
	for bin in $(BINS); do install -m755 "$(CARGO_TARGET_DIR)/release/$$bin" "$(BINDIR)" || exit 1; done
	install -Dm644 packaging/linux/inputshare.desktop "$(SHARE)/applications/inputshare.desktop"
	install -Dm644 assets/inputshare.svg "$(SHARE)/icons/hicolor/scalable/apps/inputshare.svg"
	install -d "$(GNOMEDIR)"
	install -m644 packaging/linux/gnome/extension.js packaging/linux/gnome/metadata.json "$(GNOMEDIR)"
	install -m644 LICENSE "$(SHARE)/licenses/inputshare/LICENSE"
	install -m644 assets/fonts/OFL.txt "$(SHARE)/licenses/inputshare/Overpass"
	install -m644 assets/icons/LICENSE "$(SHARE)/licenses/inputshare/Lucide"
	sed 's|@PREFIX@|$(PREFIX)|g' packaging/linux/inputshare-agent.service.in > "$(UNITDIR)/inputshare-agent.service"
	sed 's|@PREFIX@|$(PREFIX)|g' packaging/linux/io.github.aayampokhrel.inputshare.policy.in > "$(SHARE)/polkit-1/actions/io.github.aayampokhrel.inputshare.policy"
	chmod 644 "$(SHARE)/polkit-1/actions/io.github.aayampokhrel.inputshare.policy"

uninstall:
	rm -f "$(GNOMEDIR)/extension.js" "$(GNOMEDIR)/metadata.json"
	rmdir --ignore-fail-on-non-empty "$(GNOMEDIR)"
	rm -f $(addprefix $(BINDIR)/,$(BINS))
	rm -f "$(SHARE)/applications/inputshare.desktop" "$(SHARE)/icons/hicolor/scalable/apps/inputshare.svg"
	rm -f "$(UNITDIR)/inputshare-agent.service" "$(SHARE)/polkit-1/actions/io.github.aayampokhrel.inputshare.policy"
	rm -f $(addprefix $(SHARE)/licenses/inputshare/,LICENSE Overpass Lucide)
	rmdir --ignore-fail-on-non-empty "$(SHARE)/licenses/inputshare"
