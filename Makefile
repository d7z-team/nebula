GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
NFPM_PACKAGE ?= github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0
VERSION ?= 0.0.0
RELEASE ?= 1

.PHONY: check fmt lint test race vet tidy web build package

check: vet test

fmt:
	go run $(GOLANGCI_LINT_PACKAGE) fmt ./...

lint:
	go run $(GOLANGCI_LINT_PACKAGE) run ./...

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

tidy:
	go mod tidy

web:
	cd internal/admin/web && npm ci && npm run build

build: web
	go build -o build/waysplice ./cmd/waysplice

package: export PKG_VERSION = $(VERSION)
package: export PKG_RELEASE = $(RELEASE)
package: web
	mkdir -p build
	@set -eu; \
	stage=$$(mktemp -d build/.packages.XXXXXXXX); \
	trap 'rm -rf "$$stage"' EXIT; \
	mkdir "$$stage/packages"; \
	host_os=$$(go env GOHOSTOS); \
	host_arch=$$(go env GOHOSTARCH); \
	for arch in amd64 arm64; do \
		binary="$$stage/waysplice-$$arch"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -trimpath \
			-ldflags "-s -w -X main.buildVersion=$$PKG_VERSION -X gopkg.d7z.net/waysplice/service/localapi.defaultSocketPath=/run/waysplice/waysplice.sock" \
			-o "$$binary" ./cmd/waysplice; \
		for format in apk deb rpm archlinux; do \
			GOOS=$$host_os GOARCH=$$host_arch PKG_ARCH=$$arch PKG_BINARY="$$binary" go run $(NFPM_PACKAGE) package \
				--config packaging/nfpm.yaml --packager "$$format" --target "$$stage/packages/"; \
		done; \
	done; \
	(cd "$$stage/packages" && sha256sum waysplice* > SHA256SUMS); \
	rm -rf build/packages; \
	mv "$$stage/packages" build/packages
