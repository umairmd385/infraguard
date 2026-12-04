.PHONY: build test verify

build:
	go build -o bin/infraguard ./cmd/infraguard

test:
	go test -race -count=1 ./...

verify: build test
	go mod verify
	go vet ./...
	test -z "$$(gofmt -l .)"
