GO      ?= go
GOFMT   ?= gofmt
BIN     := sbomlic
PKG     := ./...

# Stamped into main.version at build time. Falls back to "dev" without a git checkout.
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

# Release of the SPDX License List embedded by the spdx package.
SPDX_LIST_VERSION ?= 3.29.0
SPDX_BASE := https://raw.githubusercontent.com/spdx/license-list-data/v$(SPDX_LIST_VERSION)

.PHONY: all build test cover vet fmt fmt-check lint check update-list clean dist help

all: check

help: ## List the available targets
	@grep -hE '^[a-zA-Z][a-zA-Z0-9_-]*:.*?## ' $(MAKEFILE_LIST) \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-13s\033[0m %s\n", $$1, $$2}'

build: ## Compile sbomlic and genlist into build/
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o build/$(BIN) ./cmd/$(BIN)
	$(GO) build -trimpath -o build/genlist ./cmd/genlist

test: ## Run the test suite
	$(GO) test $(PKG)

cover: ## Write coverage.out and print per-package totals
	$(GO) test -coverprofile=coverage.out $(PKG)
	$(GO) tool cover -func=coverage.out

vet: ## Run go vet
	$(GO) vet $(PKG)

fmt: ## Rewrite files in gofmt order
	$(GOFMT) -s -w .

fmt-check: ## Fail if anything is not gofmt-clean
	@out="$$($(GOFMT) -l .)"; \
	if [ -n "$$out" ]; then echo "unformatted:"; echo "$$out"; exit 1; fi

lint: fmt-check vet ## Static checks, no third-party tooling

check: lint test ## Everything CI runs

update-list: ## Regenerate spdx/data/list.json from the upstream SPDX data
	$(GO) run ./cmd/genlist \
		-licenses  "$(SPDX_BASE)/json/licenses.json" \
		-exceptions "$(SPDX_BASE)/json/exceptions.json" \
		-out spdx/data/list.json
	@echo "review the diff, then commit spdx/data/list.json on its own"

dist: ## Build release archives for every supported platform
	@mkdir -p dist
	@for os in linux darwin windows; do \
		for arch in amd64 arm64; do \
			ext=; [ $$os = windows ] && ext=.exe; \
			echo "  $$os/$$arch"; \
			GOOS=$$os GOARCH=$$arch CGO_ENABLED=0 $(GO) build -trimpath \
				-ldflags '$(LDFLAGS)' -o "dist/$(BIN)-$$os-$$arch$$ext" ./cmd/$(BIN); \
		done; \
	done

clean: ## Remove build and coverage artefacts
	rm -rf build dist coverage.out
