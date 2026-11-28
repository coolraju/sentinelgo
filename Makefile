VERSION ?= 1.0.0
LDFLAGS := -s -w -X main.version=$(VERSION)
PKG     := ./cmd/securityagent

.PHONY: build deb linux linux-arm64 all clean test vet dist

## build for THIS machine (what you want after `git clone` on the server)
build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o securityagent $(PKG)

## static Linux amd64 binary (the shipping artifact)
linux:
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/securityagent-linux-amd64 $(PKG)

## static Linux arm64 binary
linux-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" \
		-o dist/securityagent-linux-arm64 $(PKG)

all: linux linux-arm64

vet:
	go vet ./...

test:
	go test ./...

deb: all
	./scripts/build-deb.sh

dist: all
	cd dist && sha256sum securityagent-linux-* > SHA256SUMS

clean:
	rm -rf dist
