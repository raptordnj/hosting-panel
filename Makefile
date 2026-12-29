SHELL := /usr/bin/env bash
GOPATH_BIN := $(shell go env GOPATH)/bin
PROTO_PATH := PATH="$(GOPATH_BIN):$(PATH)"
PNPM ?= pnpm

.PHONY: proto test test-race lint web-install web-typecheck web-test web-build build-go build clean

proto:
	mkdir -p gen/agent/v1
	$(PROTO_PATH) protoc -I proto \
		--go_out=gen --go_opt=paths=source_relative \
		--go-grpc_out=gen --go-grpc_opt=paths=source_relative \
		proto/agent/v1/agent.proto

test:
	go test ./...

test-race:
	go test -race -v ./...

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
