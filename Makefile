.PHONY: build build-all test test-race fmt clean

BINARY := clef-proxy
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS := -ldflags "-s -w -X github.com/clef-sh/proxy/internal/version.Version=$(VERSION)"

# Pure Go: CGO_ENABLED=0 across the board. Cross-compilation is just
# GOOS/GOARCH; no per-target C toolchain needed.
GOFLAGS := CGO_ENABLED=0

# Build for current platform.
build:
	$(GOFLAGS) go build $(LDFLAGS) -o bin/$(BINARY) ./cmd/clef-proxy

# Cross-compile for all five published platforms.
build-all:
	$(GOFLAGS) GOOS=darwin  GOARCH=arm64 go build $(LDFLAGS) -o bin/$(BINARY)-darwin-arm64    ./cmd/clef-proxy
	$(GOFLAGS) GOOS=darwin  GOARCH=amd64 go build $(LDFLAGS) -o bin/$(BINARY)-darwin-x64      ./cmd/clef-proxy
	$(GOFLAGS) GOOS=linux   GOARCH=arm64 go build $(LDFLAGS) -o bin/$(BINARY)-linux-arm64     ./cmd/clef-proxy
	$(GOFLAGS) GOOS=linux   GOARCH=amd64 go build $(LDFLAGS) -o bin/$(BINARY)-linux-x64       ./cmd/clef-proxy
	$(GOFLAGS) GOOS=windows GOARCH=amd64 go build $(LDFLAGS) -o bin/$(BINARY)-win32-x64.exe   ./cmd/clef-proxy

# Unit tests.
test:
	$(GOFLAGS) go test ./...

# Unit tests with race detector. Race detector requires CGO; we enable it
# only for this target.
test-race:
	CGO_ENABLED=1 go test -race ./...

fmt:
	gofmt -w .

clean:
	rm -rf bin/
