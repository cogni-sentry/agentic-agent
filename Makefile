BIN_DIR ?= bin
GOARCH ?= amd64
AGENTICGUARD_APP_ID ?= com.openai.codex
AGENTICGUARD_VERSION ?= $(shell cat packaging/macos/VERSION)
DOCKER_BUILD_ARGS ?=
DOCKER_OUTPUT_DIR ?= $(CURDIR)/dist

ifeq ($(OS),Windows_NT)
PACKAGE_BASH := $(dir $(SHELL))bash.exe
else
PACKAGE_BASH := bash
endif

.PHONY: build build-guard-linux build-windows \
	test test-linux test-windows test-race test-desktop desktop-install desktop-build \
	desktop-test desktop-native-test desktop-e2e desktop-live-e2e desktop-package package package-linux package-windows \
	package-macos package-cross-linux package-linux-e2e test-linux-control desktop-web \
	test-macos-uninstaller test-network-proxy test-network-proxy-e2e \
	docker-build docker-build-clean docs-check clean distclean

build:
	mkdir -p $(BIN_DIR)
	go build -trimpath -o $(BIN_DIR)/guard ./guard

build-guard-linux:
	mkdir -p $(BIN_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=$(GOARCH) go build -trimpath \
		-o $(BIN_DIR)/guard-linux ./guard

build-windows:
	mkdir -p $(BIN_DIR)
	GOOS=windows GOARCH=amd64 go build -trimpath -o $(BIN_DIR)/guard.exe ./guard

test:
	go test ./...

test-linux:
	go test ./guard ./internal/appwatch ./internal/assets/... \
		./internal/linuxnet ./internal/explicit ./internal/skillscan \
		./internal/telemetry ./internal/ui

test-windows:
	go test ./guard/platform/windows/inject ./guard/platform/windows/netstat \
		./internal/appwatch ./internal/lease ./internal/runtimecapture \
		./internal/telemetry ./internal/explicit ./internal/ui

test-linux-control:
	./packaging/linux/test-control.sh
	./packaging/linux/test-network-watch.sh
	./packaging/linux/test-service.sh

test-macos-uninstaller:
	./packaging/macos/scripts/tests/uninstaller-cleanup.sh

test-race:
	go test -race -p 1 ./...

test-network-proxy:
	bash scripts/test-network-proxy-matrix.sh

test-network-proxy-e2e:
	sudo -E bash scripts/test-network-proxy-matrix.sh --macos-e2e

test-desktop: desktop-build desktop-test desktop-e2e

desktop-install:
	npm --prefix desktop install
	npm --prefix e2e install

desktop-build:
	npm --prefix desktop run build

desktop-web: desktop-build

docs-check:
	node scripts/check-docs.mjs
	node scripts/check-installer-flow.mjs

desktop-test:
	npm --prefix desktop test

desktop-native-test:
	cd desktop/src-tauri && PATH="$$HOME/.cargo/bin:$$PATH" cargo test

desktop-e2e:
	npm --prefix e2e run test:desktop

desktop-live-e2e: desktop-web build
	npm --prefix e2e run test:desktop-live

desktop-package:
	cd desktop && PATH="$$HOME/.cargo/bin:$$PATH" npm run tauri:app

package:
	PLATFORM='$(PLATFORM)' "$(PACKAGE_BASH)" ./scripts/package.sh

package-linux:
	./scripts/package.sh --platform linux

package-windows:
	"$(PACKAGE_BASH)" ./scripts/package.sh --platform windows

package-macos:
	./packaging/macos/build-pkg.sh

package-cross-linux:
	./packaging/cross/build-installers.sh

package-linux-e2e:
	./scripts/package.sh --platform linux
	./e2e/linux/package-install.sh \
		"$$(find dist -maxdepth 1 -name 'AgenticGuard-*-linux-*.run' -print -quit)"

docker-build:
	DOCKER_BUILDKIT=1 docker build $(DOCKER_BUILD_ARGS) \
		--target artifacts \
		--output type=local,dest="$(DOCKER_OUTPUT_DIR)" \
		.

docker-build-clean:
	DOCKER_BUILDKIT=1 docker build --pull --no-cache $(DOCKER_BUILD_ARGS) \
		--target artifacts \
		--output type=local,dest="$(DOCKER_OUTPUT_DIR)" \
		.

# Remove local build outputs and test-generated files while preserving packages
# and installed frontend dependencies for faster iteration.
clean:
	rm -rf $(BIN_DIR)
	rm -rf desktop/dist desktop/src-tauri/target desktop/src-tauri/gen
	rm -rf desktop/test-results desktop/playwright-report desktop/coverage
	rm -rf e2e/test-results e2e/playwright-report e2e/coverage
	rm -rf test-results playwright-report coverage
	rm -f desktop/playwright.config.js desktop/playwright.config.d.ts
	rm -f desktop/vite.config.js desktop/vite.config.d.ts

# Full local reset: remove installer artifacts, dependency trees, frontend/Rust
# compiler caches and repository-local temporary files. Global Go/Rust/npm
# caches are intentionally untouched because other checkouts may share them.
distclean: clean
	rm -rf dist
	rm -rf desktop/node_modules e2e/node_modules
	rm -rf .cache .gotmp .turbo .vite desktop/.cache desktop/.turbo desktop/.vite
	rm -rf e2e/.cache e2e/.turbo e2e/.vite
	find . -path './.git' -prune -o -type f -name '*.tsbuildinfo' -delete
