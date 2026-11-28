GOLANGCI_LINT_PACKAGE ?= github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0

.PHONY: check fmt lint test race vet tidy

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

.PHONY: web
web:
	cd internal/admin/web && npm ci && npm run build

.PHONY: build
build: web
	go build -o build/nebula ./cmd/nebula
