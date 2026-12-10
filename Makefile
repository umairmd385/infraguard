.PHONY: build test verify release-boundary

build:
	go build -o bin/infraguard ./cmd/infraguard

# internal/netguard fixtures replace the destination policy, so they run only in
# the verified no-egress namespace (M2-0 P2). TMPDIR must be on ext4 for both.
test:
	pkgs="$$(go list ./...)" && go test -race -count=1 $$(printf '%s\n' "$$pkgs" | grep -v '/internal/netguard$$')
	bash scripts/fixture/run-fixture-tests.sh -race ./internal/netguard

release-boundary:
	bash scripts/release/verify-boundary.sh

verify: build test
	go mod verify
	go vet ./...
	test -z "$$(gofmt -l .)"
