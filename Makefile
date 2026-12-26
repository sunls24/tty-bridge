DIST := dist
BINDIR ?= $(HOME)/.local/bin

.PHONY: all test build-mac build-win-arm64 build-win-amd64 install clean

all: test build-mac build-win-arm64

test:
	go test -v -race ./...

build-mac:
	mkdir -p $(DIST)
	GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/tty-bridge-darwin-arm64 ./cmd/tty-bridge

install:
	mkdir -p $(BINDIR)
	go build -trimpath -ldflags="-s -w" -o $(BINDIR)/tty-bridge ./cmd/tty-bridge
	ln -sf tty-bridge $(BINDIR)/ttyb

build-win-arm64:
	mkdir -p $(DIST)
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o $(DIST)/tty-bridge-windows-arm64.exe ./cmd/tty-bridge
	GOOS=windows GOARCH=arm64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/tty-bridge-shim-windows-arm64.exe ./cmd/tty-bridge-shim

build-win-amd64:
	mkdir -p $(DIST)
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o $(DIST)/tty-bridge-windows-amd64.exe ./cmd/tty-bridge
	GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o $(DIST)/tty-bridge-shim-windows-amd64.exe ./cmd/tty-bridge-shim

clean:
	rm -rf $(DIST)
