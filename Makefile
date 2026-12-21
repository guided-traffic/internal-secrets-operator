# Image URL to use for building/pushing image targets
IMG ?= ghcr.io/guided-traffic/internal-secrets-operator:latest

# ENVTEST_K8S_VERSION refers to the version of kubebuilder assets to be downloaded by envtest binary.
# This is updated by Renovate from the index setup-envtest downloads from (custom datasource
# "envtest" in renovate.json), so a new version only arrives once its binaries are published.
# We derive ENVTEST_K8S_MINOR (e.g. 1.35.x) to use with setup-envtest, so that if the exact
# patch version isn't available yet, the latest available patch is used instead.
ENVTEST_K8S_VERSION = 1.38.0
ENVTEST_K8S_MINOR = $(shell echo $(ENVTEST_K8S_VERSION) | sed 's/\.[0-9]*$$/.x/')

## Tool Versions
# The single pin for every Go-installed tool: CI runs the make targets instead
# of installing tools itself. Renovate updates the annotated lines (custom
# managers in renovate.json); kustomize is only used for local deployment.
KUSTOMIZE_VERSION ?= v5.3.0
ENVTEST_VERSION ?= release-0.25
# renovate: datasource=go depName=github.com/golangci/golangci-lint/v2
GOLANGCI_LINT_VERSION ?= v2.16.0
# renovate: datasource=go depName=github.com/securego/gosec/v2
GOSEC_VERSION ?= v2.31.0
# renovate: datasource=go depName=golang.org/x/vuln
GOVULNCHECK_VERSION ?= v1.11.0
# renovate: datasource=go depName=github.com/fzipp/gocyclo
GOCYCLO_VERSION ?= v0.6.0

## Location to install dependencies to
LOCALBIN ?= $(shell pwd)/bin

## Tool Binaries
# Each file name carries the tool version and the Go toolchain it was built
# with, so changing a pin or upgrading Go installs a fresh binary instead of
# reusing a stale one (golangci-lint and gosec fail on code from a newer Go).
GO_TOOLCHAIN := $(shell go env GOVERSION)
KUSTOMIZE ?= $(LOCALBIN)/kustomize-$(KUSTOMIZE_VERSION)-$(GO_TOOLCHAIN)
ENVTEST ?= $(LOCALBIN)/setup-envtest-$(ENVTEST_VERSION)-$(GO_TOOLCHAIN)
GOLANGCI_LINT ?= $(LOCALBIN)/golangci-lint-$(GOLANGCI_LINT_VERSION)-$(GO_TOOLCHAIN)
GOSEC ?= $(LOCALBIN)/gosec-$(GOSEC_VERSION)-$(GO_TOOLCHAIN)
GOVULNCHECK ?= $(LOCALBIN)/govulncheck-$(GOVULNCHECK_VERSION)-$(GO_TOOLCHAIN)
GOCYCLO ?= $(LOCALBIN)/gocyclo-$(GOCYCLO_VERSION)-$(GO_TOOLCHAIN)

# Go commands
GOCMD = go
GOTEST = $(GOCMD) test
GOFMT = gofmt

# Coverage directory
COVERAGE_DIR = coverage

# Get the currently used golang install path (in GOPATH/bin, unless GOBIN is set)
ifeq (,$(shell go env GOBIN))
GOBIN=$(shell go env GOPATH)/bin
else
GOBIN=$(shell go env GOBIN)
endif

# Setting SHELL to bash allows bash commands like 'source' to be used
SHELL = /usr/bin/env bash -o pipefail
.SHELLFLAGS = -ec

.PHONY: all
all: build

##@ General

.PHONY: help
help: ## Display this help.
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n"} /^[a-zA-Z_0-9-]+:.*?##/ { printf "  \033[36m%-15s\033[0m %s\n", $$1, $$2 } /^##@/ { printf "\n\033[1m%s\033[0m\n", substr($$0, 5) } ' $(MAKEFILE_LIST)

##@ Development

.PHONY: fmt
fmt: ## Run go fmt against code.
	@echo "Formatting code..."
	$(GOFMT) -s -w .

.PHONY: vet
vet: ## Run go vet against code.
	go vet ./...

.PHONY: lint
lint: $(GOLANGCI_LINT) ## Run linting.
	@echo "Running static analysis..."
	go vet ./...
	$(GOFMT) -l .
	$(GOLANGCI_LINT) run --timeout=5m

.PHONY: cyclo
cyclo: $(GOCYCLO) ## Run cyclomatic complexity analysis.
	@echo "Running cyclomatic complexity analysis (threshold: $(CYCLO_THRESHOLD))..."
	@$(GOCYCLO) -over $(CYCLO_THRESHOLD) -ignore "_test.go" . && echo "✅ All functions are below complexity threshold $(CYCLO_THRESHOLD)" || (echo "❌ Functions above complexity threshold $(CYCLO_THRESHOLD) found!" && $(GOCYCLO) -over $(CYCLO_THRESHOLD) -ignore "_test.go" . && exit 1)

.PHONY: cyclo-report
cyclo-report: $(GOCYCLO) ## Show full cyclomatic complexity report (including tests).
	@$(GOCYCLO) -top 20 .

.PHONY: lint-fix
lint-fix: $(GOLANGCI_LINT) ## Run golangci-lint linter and perform fixes.
	$(GOLANGCI_LINT) run --fix

.PHONY: test
test: fmt vet envtest ## Run tests.
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" go test ./... -coverprofile cover.out

.PHONY: test-unit
test-unit: envtest ## Run unit tests only.
	@echo "Running unit tests..."
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -v -short ./...

.PHONY: test-unit-coverage
test-unit-coverage: envtest ## Run unit tests with coverage.
	@echo "Running unit tests with coverage..."
	@mkdir -p $(COVERAGE_DIR)
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -v -short -coverprofile=$(COVERAGE_DIR)/unit.out -covermode=atomic ./...

.PHONY: test-integration
test-integration: envtest ## Run integration tests only.
	@echo "Running integration tests..."
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -v -tags=integration -count=1 -timeout=60m ./test/integration/...

.PHONY: test-integration-coverage
test-integration-coverage: envtest ## Run integration tests with coverage.
	@echo "Running integration tests with coverage..."
	@mkdir -p $(COVERAGE_DIR)
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -v -tags=integration -count=1 -timeout=60m -coverprofile=$(COVERAGE_DIR)/integration.out -covermode=atomic -coverpkg=./... ./test/integration/...

.PHONY: test-e2e
test-e2e: ## Run E2E tests against a running Kind cluster.
	@echo "Running E2E tests..."
	$(GOTEST) -v -tags=e2e -count=1 -timeout=30m ./test/e2e/...

.PHONY: kind-create
kind-create: ## Create a Kind cluster for local testing.
	@echo "Creating Kind cluster..."
	@echo 'kind: Cluster\napiVersion: kind.x-k8s.io/v1alpha4\nname: secret-operator-test\nnodes:\n- role: control-plane' | sed 's/\\n/\n/g' > /tmp/kind-config.yaml
	kind create cluster --config /tmp/kind-config.yaml --wait 120s

.PHONY: kind-delete
kind-delete: ## Delete the Kind test cluster.
	@echo "Deleting Kind cluster..."
	-kind delete cluster --name secret-operator-test

.PHONY: kind-load
kind-load: docker-build ## Build and load the operator image into Kind.
	@echo "Loading image into Kind cluster..."
	kind load docker-image ${IMG} --name secret-operator-test

.PHONY: e2e-local
e2e-local: kind-create kind-load ## Run full E2E test locally with Kind.
	@echo "Installing operator via Helm..."
	helm install internal-secrets-operator deploy/helm/internal-secrets-operator \
		--namespace internal-secrets-operator-system \
		--create-namespace \
		--values test/e2e/helm-values.yaml \
		--wait \
		--timeout 120s
	@echo "Running E2E tests..."
	$(MAKE) test-e2e
	@echo "Cleaning up..."
	$(MAKE) kind-delete

.PHONY: test-coverage
test-coverage: test ## Run tests and show coverage report.
	go tool cover -html=cover.out -o coverage.html

.PHONY: coverage
coverage: envtest ## Generate test coverage report.
	@echo "Generating coverage report..."
	@mkdir -p $(COVERAGE_DIR)
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -coverprofile=$(COVERAGE_DIR)/coverage.out ./...
	$(GOCMD) tool cover -html=$(COVERAGE_DIR)/coverage.out -o $(COVERAGE_DIR)/coverage.html
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/coverage.out > $(COVERAGE_DIR)/coverage.txt
	@echo "Coverage report generated at $(COVERAGE_DIR)/coverage.html"
	@echo "Coverage summary:"
	@grep "total:" $(COVERAGE_DIR)/coverage.txt

.PHONY: coverage-ci
coverage-ci: envtest ## Generate CI coverage report.
	@echo "Generating CI coverage report..."
	@mkdir -p $(COVERAGE_DIR)
	KUBEBUILDER_ASSETS="$(shell $(ENVTEST) use $(ENVTEST_K8S_MINOR) --bin-dir $(LOCALBIN) -p path)" $(GOTEST) -coverprofile=$(COVERAGE_DIR)/coverage.out ./...
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/coverage.out > $(COVERAGE_DIR)/coverage.txt
	@grep "total:" $(COVERAGE_DIR)/coverage.txt
.PHONY: coverage-merge
coverage-merge: ## Merge unit and integration coverage profiles.
	@echo "Merging coverage profiles..."
	@mkdir -p $(COVERAGE_DIR)
	@# Install gocovmerge if not present
	@which gocovmerge > /dev/null || (echo "Installing gocovmerge..." && go install github.com/wadey/gocovmerge@latest)
	@# Merge coverage files
	gocovmerge $(COVERAGE_DIR)/unit.out $(COVERAGE_DIR)/integration.out > $(COVERAGE_DIR)/combined.out
	$(GOCMD) tool cover -func=$(COVERAGE_DIR)/combined.out > $(COVERAGE_DIR)/combined.txt
	@echo "Combined coverage:"
	@grep "total:" $(COVERAGE_DIR)/combined.txt

.PHONY: coverage-json
coverage-json: ## Generate coverage badge JSON for shields.io.
	@echo "Generating coverage badge JSON..."
	@mkdir -p .github/badges
	@COVERAGE=$$(grep "total:" $(COVERAGE_DIR)/combined.txt | awk '{print $$3}' | sed 's/%//'); \
	COLOR="red"; \
	if [ $$(echo "$$COVERAGE >= 80" | bc -l) -eq 1 ]; then COLOR="brightgreen"; \
	elif [ $$(echo "$$COVERAGE >= 60" | bc -l) -eq 1 ]; then COLOR="green"; \
	elif [ $$(echo "$$COVERAGE >= 40" | bc -l) -eq 1 ]; then COLOR="yellow"; \
	elif [ $$(echo "$$COVERAGE >= 20" | bc -l) -eq 1 ]; then COLOR="orange"; \
	fi; \
	echo "{\"schemaVersion\":1,\"label\":\"coverage\",\"message\":\"$$COVERAGE%\",\"color\":\"$$COLOR\"}" > .github/badges/coverage.json
	@echo "Badge JSON created at .github/badges/coverage.json"
	@cat .github/badges/coverage.json

##@ Release tooling

.PHONY: release-check
release-check: ## Run the release toolchain without releasing (reinstalls node_modules).
	.github/scripts/release-check.sh

##@ Security

.PHONY: gosec
gosec: $(GOSEC) ## Run gosec security scan.
	@echo "Running gosec security scan..."
	GOFLAGS="-buildvcs=false" $(GOSEC) ./...

.PHONY: vuln
vuln: $(GOVULNCHECK) ## Check for vulnerabilities.
	@echo "Checking for vulnerabilities..."
	GOFLAGS="-buildvcs=false" $(GOVULNCHECK) ./...

##@ Build

.PHONY: build
build: fmt vet ## Build manager binary.
	go build -o bin/manager cmd/main.go

.PHONY: run
run: fmt vet ## Run a controller from your host.
	go run ./cmd/main.go --zap-log-level=debug

.PHONY: docker-build
docker-build: ## Build docker image with the manager.
	docker build -f Containerfile -t ${IMG} .

.PHONY: docker-push
docker-push: ## Push docker image with the manager.
	docker push ${IMG}

.PHONY: docker-buildx
docker-buildx: ## Build and push docker image for cross-platform support.
	- docker buildx create --name project-builder
	docker buildx use project-builder
	docker buildx build -f Containerfile --push --platform=linux/amd64,linux/arm64 --tag ${IMG} .
	docker buildx rm project-builder

##@ Deployment

ifndef ignore-not-found
  ignore-not-found = false
endif

.PHONY: install
install: kustomize ## Install CRDs into the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/rbac | kubectl apply -f -

.PHONY: uninstall
uninstall: kustomize ## Uninstall CRDs from the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/rbac | kubectl delete --ignore-not-found=$(ignore-not-found) -f -

.PHONY: deploy
deploy: kustomize ## Deploy controller to the K8s cluster specified in ~/.kube/config.
	cd config/manager && $(KUSTOMIZE) edit set image controller=${IMG}
	$(KUSTOMIZE) build config/default | kubectl apply -f -

.PHONY: undeploy
undeploy: kustomize ## Undeploy controller from the K8s cluster specified in ~/.kube/config.
	$(KUSTOMIZE) build config/default | kubectl delete --ignore-not-found=$(ignore-not-found) -f -

##@ Dependencies

$(LOCALBIN):
	mkdir -p $(LOCALBIN)

# Cyclomatic complexity threshold (recommended: 10-15)
CYCLO_THRESHOLD ?= 15

.PHONY: kustomize
kustomize: $(KUSTOMIZE) ## Download kustomize locally if necessary.
$(KUSTOMIZE): | $(LOCALBIN)
	$(call go-install-tool,$(KUSTOMIZE),sigs.k8s.io/kustomize/kustomize/v5,$(KUSTOMIZE_VERSION))

.PHONY: envtest
envtest: $(ENVTEST) ## Download setup-envtest locally if necessary.
$(ENVTEST): | $(LOCALBIN)
	$(call go-install-tool,$(ENVTEST),sigs.k8s.io/controller-runtime/tools/setup-envtest,$(ENVTEST_VERSION))

.PHONY: golangci-lint
golangci-lint: $(GOLANGCI_LINT) ## Download golangci-lint locally if necessary.
$(GOLANGCI_LINT): | $(LOCALBIN)
	$(call go-install-tool,$(GOLANGCI_LINT),github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION))

$(GOSEC): | $(LOCALBIN)
	$(call go-install-tool,$(GOSEC),github.com/securego/gosec/v2/cmd/gosec,$(GOSEC_VERSION))

$(GOVULNCHECK): | $(LOCALBIN)
	$(call go-install-tool,$(GOVULNCHECK),golang.org/x/vuln/cmd/govulncheck,$(GOVULNCHECK_VERSION))

$(GOCYCLO): | $(LOCALBIN)
	$(call go-install-tool,$(GOCYCLO),github.com/fzipp/gocyclo/cmd/gocyclo,$(GOCYCLO_VERSION))

# go-install-tool installs package $(2) at version $(3) as the file $(1).
# A file target only runs when $(1) is missing, i.e. on a new pin or toolchain.
define go-install-tool
@set -e; tmp=$$(mktemp -d); \
echo "Installing $(2)@$(3) with $(GO_TOOLCHAIN)"; \
GOBIN=$$tmp go install $(2)@$(3); \
mv $$tmp/* $(1); rmdir $$tmp
endef
