.PHONY: test test-race cover lint vulncheck check build tidy

GOCACHE ?= $(CURDIR)/.gocache

tidy:
	go mod tidy

build:
	go build -o bin/folksart-iam .

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

cover:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -n 1

vet:
	go vet ./...

lint:
	@if command -v golangci-lint >/dev/null 2>&1; then \
		golangci-lint run ./...; \
	else \
		echo "golangci-lint not installed; running go vet fallback"; \
		go vet ./...; \
	fi

vulncheck:
	@if command -v govulncheck >/dev/null 2>&1; then \
		govulncheck ./...; \
	else \
		echo "govulncheck not installed; skipping"; \
	fi

check: vet test-race lint vulncheck
