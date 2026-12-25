ifeq ($(strip $(VERSION)),)
VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
endif
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: build test dist deb clean

build:
	mkdir -p bin
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/droidbridge ./cmd/droidbridge

test:
	go vet ./...
	go test -race ./...

dist:
	rm -rf dist
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/droidbridge-linux-amd64 ./cmd/droidbridge
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/droidbridge-linux-arm64 ./cmd/droidbridge
	cd dist && sha256sum droidbridge-linux-amd64 droidbridge-linux-arm64 > SHA256SUMS

deb: dist
	bash packaging/build-deb.sh --version "$(VERSION)" --arch amd64 --bin dist/droidbridge-linux-amd64 --out-dir dist
	bash packaging/build-deb.sh --version "$(VERSION)" --arch arm64 --bin dist/droidbridge-linux-arm64 --out-dir dist
	cd dist && sha256sum droidbridge-linux-amd64 droidbridge-linux-arm64 droidbridge-mcp_*_amd64.deb droidbridge-mcp_*_arm64.deb > SHA256SUMS

clean:
	rm -rf bin dist
