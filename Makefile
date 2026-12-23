# Setup and everyday tasks for Ubuntu/WSL. Run `make` to list them.

PREFIX ?= $(HOME)/.local
BINDIR := $(DESTDIR)$(PREFIX)/bin
PROGRAM := directory_interrogator

.DEFAULT_GOAL := help
.PHONY: help deps rust build install uninstall run check

help: ## List these commands
	@awk -F ':.*## ' '/^[a-z]+:.*## / { printf "make %-10s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

deps: ## Install the system packages (uses sudo)
	sudo apt-get update
	sudo apt-get install build-essential python3-dev libxkbcommon-x11-0 zenity

rust:
	@command -v cargo >/dev/null || { \
		echo "Rust is not installed. Get it from https://rustup.rs, then open a new terminal." >&2; \
		exit 1; }

build: rust ## Build the release program
	cargo build --release --locked

install: build ## Build, then install to ~/.local/bin (change with PREFIX=)
	install -D -m 755 "target/release/$(PROGRAM)" "$(BINDIR)/$(PROGRAM)"
	@case ":$$PATH:" in *":$(BINDIR):"*) ;; \
		*) echo "$(BINDIR) is not on your PATH. Open a new terminal, or add it." ;; esac

uninstall: ## Remove the installed program
	rm -f "$(BINDIR)/$(PROGRAM)"

run: build ## Build, then open the window
	"./target/release/$(PROGRAM)"

check: rust ## Check formatting, lint, types and run the tests
	cargo fmt --check
	cargo clippy --all-targets --locked -- -D warnings
	cargo test --locked
	@if command -v ruff >/dev/null; then ruff check python_scripts && ruff format --check python_scripts; \
		else echo "Skipped the Python lint: ruff is not installed"; fi
	@if command -v mypy >/dev/null; then mypy; \
		else echo "Skipped the Python type check: mypy is not installed"; fi
