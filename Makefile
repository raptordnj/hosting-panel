SHELL := /usr/bin/env bash
GOPATH_BIN := $(shell go env GOPATH)/bin
PROTO_PATH := PATH="$(GOPATH_BIN):$(PATH)"

.PHONY: proto test test-race lint build clean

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

build:
	mkdir -p bin
	go build -o bin/panel-server ./cmd/panel-server
	go build -o bin/orchestrator ./cmd/orchestrator
	go build -o bin/node-agent ./cmd/node-agent
	go build -o bin/telemetry-service ./cmd/telemetry-service

clean:
	rm -rf bin/
