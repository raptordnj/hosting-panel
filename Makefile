SHELL := /usr/bin/env bash
GOPATH_BIN := $(shell go env GOPATH)/bin
PROTO_PATH := PATH="$(GOPATH_BIN):$(PATH)"
PNPM ?= pnpm

.PHONY: proto test test-race test-unit test-integration test-bdd test-e2e test-all lint web-install web-typecheck web-test web-build build-go build clean

proto:
	mkdir -p gen/agent/v1 gen/addon/v1
	$(PROTO_PATH) protoc -I proto \
		--go_out=gen --go_opt=paths=source_relative \
		--go-grpc_out=gen --go-grpc_opt=paths=source_relative \
		proto/agent/v1/agent.proto \
		proto/addon/v1/addon.proto

test:
	go test ./...

test-race:
	go test -race -v ./...

# Tier 1: Web typecheck + Vitest unit tests + Go unit, arch, golden, conformance & migration tests
test-unit: web-typecheck web-test
	@set -euo pipefail; \
	mapfile -t PKGS < <(go list ./... | grep -vE '/tests/(integration|bdd)(/|$$)'); \
	go test -race -count=1 "$${PKGS[@]}"

# Tier 2: Go -race full-stack, milestone1, and real-OS live integration suites
test-integration:
	go test -race -count=1 -v ./tests/integration/...

# Tier 3: Go -race Godog Gherkin BDD suite across all 11 .feature files
test-bdd: web-build
	go test -race -count=1 -v ./tests/bdd/...

# Tier 4: Build embedded web SPA + Playwright headless Chromium E2E across all 11 specs (retries: 0)
test-e2e: web-build
	$(PNPM) --dir tests/e2e typecheck
	$(PNPM) --dir tests/e2e test --retries=0

# Run all 4 testing tiers sequentially
test-all:
	$(MAKE) test-unit
	$(MAKE) test-integration
	$(MAKE) test-bdd
	$(MAKE) test-e2e

lint:
	go vet ./...
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	elif [ -x "$(GOPATH_BIN)/golangci-lint" ]; then \
		"$(GOPATH_BIN)/golangci-lint" run ./...; \
	fi

web-install:
	$(PNPM) --dir web install --frozen-lockfile

web-typecheck:
	$(PNPM) --dir web typecheck

web-test:
	$(PNPM) --dir web test

web-build:
	$(PNPM) --dir web build

build-go:
	mkdir -p bin
	go build -o bin/panel-server ./cmd/panel-server
	go build -o bin/orchestrator ./cmd/orchestrator
	go build -o bin/node-agent ./cmd/node-agent
	go build -o bin/telemetry-service ./cmd/telemetry-service
	go build -o bin/panel-addon ./cmd/panel-addon
	go build -o bin/addon-docker-compose ./addons/docker-compose
	go build -o bin/addon-app-toolkit ./addons/app-toolkit
	go build -o bin/addon-docker-apps ./addons/docker-apps

build:
	@if [ -d web/node_modules ]; then \
		if command -v $(PNPM) >/dev/null 2>&1; then \
			$(PNPM) --dir web build; \
		elif [ -x web/node_modules/.bin/vite ]; then \
			(cd web && ./node_modules/.bin/vite build); \
		fi; \
	elif command -v $(PNPM) >/dev/null 2>&1; then \
		if $(PNPM) --dir web install --frozen-lockfile --offline >/dev/null 2>&1; then \
			$(PNPM) --dir web build; \
		else \
			echo "note: web/node_modules not installed; skipping web-build (run 'make web-install' first or use 'make build-go')"; \
		fi; \
	else \
		echo "note: pnpm and web/node_modules not found; building Go-only binaries"; \
	fi
	$(MAKE) build-go

clean:
	rm -rf bin/
	find web/dist -mindepth 1 ! -name '.gitkeep' -delete
