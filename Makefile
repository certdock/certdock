# Development tasks. The tools are installed into bin/tools on first use.
# Each one has its version in its path, so a new version is installed when
# the number changes.
GOLANGCI_LINT_VERSION := v2.16.0
GOTESTSUM_VERSION     := v1.13.0
GOVULNCHECK_VERSION   := v1.11.0

TOOLS         := $(CURDIR)/bin/tools
GOLANGCI_LINT := $(TOOLS)/golangci-lint-$(GOLANGCI_LINT_VERSION)/golangci-lint
GOTESTSUM     := $(TOOLS)/gotestsum-$(GOTESTSUM_VERSION)/gotestsum
GOVULNCHECK   := $(TOOLS)/govulncheck-$(GOVULNCHECK_VERSION)/govulncheck

.PHONY: all
all: lint test build

.PHONY: help
help:
	@echo "make build   build bin/certdock"
	@echo "make test    run the tests with the race detector; writes coverage.out"
	@echo "make lint    run golangci-lint and govulncheck"
	@echo "make fmt     format the code and sort the imports"
	@echo "make image   build the container image certdock:dev"
	@echo "make clean   remove the build output and the tools"

.PHONY: build
build:
	CGO_ENABLED=0 go build -trimpath -o bin/certdock ./cmd/certdock

.PHONY: test
test: $(GOTESTSUM)
	$(GOTESTSUM) -- -race -short -coverprofile=coverage.out ./...

.PHONY: lint
lint: $(GOLANGCI_LINT) $(GOVULNCHECK)
	$(GOLANGCI_LINT) run
	scripts/vulncheck.sh $(GOVULNCHECK)

.PHONY: fmt
fmt: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) fmt

.PHONY: image
image:
	docker build -t certdock:dev .

.PHONY: clean
clean:
	rm -rf bin coverage.out

$(GOLANGCI_LINT):
	GOBIN=$(@D) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

$(GOTESTSUM):
	GOBIN=$(@D) go install gotest.tools/gotestsum@$(GOTESTSUM_VERSION)

$(GOVULNCHECK):
	GOBIN=$(@D) go install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
