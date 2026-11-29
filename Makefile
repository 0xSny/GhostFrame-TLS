CGO_ENABLED ?= 0
LDFLAGS     := -s -w
WIN_LDFLAGS := -s -w -H=windowsgui
DIST_DIR    := dist

.PHONY: all vet test test-race build build-server build-core build-windows build-kbox update-rules clean

all: build

vet:
	KSL_NO_SYSPROXY=1 go vet ./cmd/... ./internal/...

test:
	KSL_NO_SYSPROXY=1 go test -count=1 ./cmd/... ./internal/...

test-race:
	KSL_NO_SYSPROXY=1 go test -race -v ./cmd/... ./internal/...

build: build-server build-core build-windows build-kbox

build-server:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/kestrel-server-linux-amd64 ./cmd/gft-server
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/kestrel-server-linux-arm64 ./cmd/gft-server

build-core:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/kestrel-core-linux-amd64 ./cmd/gft-core
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/kestrel-core-linux-arm64 ./cmd/gft-core

build-windows:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$(WIN_LDFLAGS)" -o $(DIST_DIR)/Kestrel-Pro.exe ./cmd/gft-client-gui

build-kbox:
	mkdir -p $(DIST_DIR)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="$(LDFLAGS)" -o $(DIST_DIR)/kbox-linux-arm64 ./cmd/0ghost

update-rules:
	go run ./tools/gen-rules -update-cidr

clean:
	rm -rf $(DIST_DIR)
