.PHONY: build install test verify release-boundary

build:
	go build -o bin/infraguard ./cmd/infraguard

install:
	CGO_ENABLED=0 go install -trimpath ./cmd/infraguard

# The one test entrypoint, shared with CI. Prerequisites: docs/DEVELOPING.md.
test:
	bash scripts/test.sh

release-boundary:
	bash scripts/release/verify-boundary.sh

verify: build test
	go mod verify
	go vet ./...
	test -z "$$(gofmt -l .)"
