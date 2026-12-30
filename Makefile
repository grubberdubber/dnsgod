BINARY := bin/dnsgod
GO ?= go

.PHONY: build test lint vet fmt tidy fixtures clean

build:
	@mkdir -p bin
	$(GO) build -trimpath -ldflags "-s -w" -o $(BINARY) ./cmd/dnsgod

test:
	$(GO) test -race ./...

lint:
	golangci-lint run

vet:
	$(GO) vet ./...

fmt:
	gofmt -s -w .

tidy:
	$(GO) mod tidy

fixtures:
	$(GO) test ./tests/fixtures/... -count=1

clean:
	rm -rf bin coverage.out
