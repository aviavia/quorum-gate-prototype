.PHONY: build test vet fmt check isolation

build:
	go build ./...

test:
	go test ./...
	@# The build for a test run of the token path, which alone accepts
	@# stand-in approvers. The product is never built with this tag.
	go vet -tags qg_standin_run ./...
	go test -tags qg_standin_run ./internal/enforcetest ./internal/gate ./internal/checker ./internal/verifier ./internal/verdict ./internal/stage5

vet:
	go vet ./...

fmt:
	gofmt -l -w .

check: vet test isolation
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)

# A model vendor's library belongs to that vendor's verifier only. It must
# never be built into the gate, the policy engine or the checker.
isolation:
	@! go list -deps ./cmd/gate ./cmd/checker ./internal/gate ./internal/policy ./internal/verdict ./internal/action ./internal/declog ./internal/gateauth ./internal/identity ./cmd/simulator ./internal/simulator ./cmd/report ./internal/report | grep -q anthropic-sdk-go || (echo "vendor library reached the gate or checker"; exit 1)
# The checker is the enforcement point and must stay small. Outside the
# standard library it may be built from these packages and nothing else.
	@extra=$$(go list -deps ./cmd/checker | grep '\.' | grep -v -e '^vendor/' -e '^crypto/internal/' -e '^github.com/aviavia/quorum-gate-prototype/internal/\(buildinfo\|action\|rolepin\|verdict\|checker\)$$' -e '^github.com/aviavia/quorum-gate-prototype/cmd/checker$$' -e '^github.com/go-jose/go-jose/v4' -e '^github.com/mdlayher/\(socket\|vsock\)$$' -e '^golang.org/x/\(net/bpf\|sync/errgroup\|sys/unix\)$$'); test -z "$$extra" || (echo "the checker gained a dependency:"; echo "$$extra"; exit 1)
	@! go list -deps ./cmd/checker | grep -q -x -e net/http -e os/user || (echo "the checker must not include a web client"; exit 1)
