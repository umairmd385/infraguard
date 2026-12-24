.PHONY: build install test verify release-boundary

PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

build:
	go build -o bin/infraguard ./cmd/infraguard

install:
	CGO_ENABLED=0 go install -trimpath ./cmd/infraguard
	@gobin="$$(go env GOBIN)"; [ -n "$$gobin" ] || gobin="$$(go env GOPATH)/bin"; \
	echo "Installed: $$gobin/infraguard"; \
	case ":$$PATH:" in \
	  *":$$gobin:"*) ;; \
	  *) \
	    case ":$$PATH:" in \
	      *":$(BINDIR):"*) \
	        install -d -m 0755 "$(BINDIR)" && \
	        ln -sf "$$gobin/infraguard" "$(BINDIR)/infraguard" && \
	        echo "Linked: $(BINDIR)/infraguard -> $$gobin/infraguard" ;; \
	      *) \
	        echo "Note: $$gobin is not in PATH. Run: export PATH=\"$$gobin:\$$PATH\"" ;; \
	    esac ;; \
	esac

# The one test entrypoint, shared with CI. Prerequisites: docs/project/DEVELOPING.md.
test:
	bash scripts/test.sh

release-boundary:
	bash scripts/release/verify-boundary.sh

verify: build test
	go mod verify
	go vet ./...
	test -z "$$(gofmt -l .)"
