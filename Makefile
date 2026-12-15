PREFIX ?= /usr/local
CARGO_TARGET_DIR ?= target
BINDIR = $(DESTDIR)$(PREFIX)/bin
SHARE = $(DESTDIR)$(PREFIX)/share
UNITDIR = $(DESTDIR)$(PREFIX)/lib/systemd/user
BINS = inputshare inputshare-agent inputshare-helper inputshare-desktop

.PHONY: all check install uninstall

all:
	cargo build --workspace --locked --release

check:
	cargo fmt --all --check
	cargo clippy --workspace --locked --all-targets -- -D warnings
	cargo test --workspace --locked

install:
	install -d "$(BINDIR)" "$(UNITDIR)" "$(SHARE)/licenses/inputshare"
	install -m755 $(addprefix $(CARGO_TARGET_DIR)/release/,$(BINS)) "$(BINDIR)"
	install -Dm644 packaging/linux/inputshare.desktop "$(SHARE)/applications/inputshare.desktop"
	install -Dm644 assets/inputshare.svg "$(SHARE)/icons/hicolor/scalable/apps/inputshare.svg"
	install -m644 LICENSE "$(SHARE)/licenses/inputshare/LICENSE"
	install -m644 assets/fonts/OFL.txt "$(SHARE)/licenses/inputshare/Inter"
	install -m644 assets/icons/LICENSE "$(SHARE)/licenses/inputshare/Lucide"
	sed 's|@PREFIX@|$(PREFIX)|g' packaging/linux/inputshare-agent.service.in > "$(UNITDIR)/inputshare-agent.service"

uninstall:
	rm -f $(addprefix $(BINDIR)/,$(BINS))
	rm -f "$(SHARE)/applications/inputshare.desktop" "$(SHARE)/icons/hicolor/scalable/apps/inputshare.svg"
	rm -f "$(UNITDIR)/inputshare-agent.service"
	rm -f $(addprefix $(SHARE)/licenses/inputshare/,LICENSE Inter Lucide)
	rmdir --ignore-fail-on-non-empty "$(SHARE)/licenses/inputshare"
