GO       ?= go
FUZZTIME ?= 30s
# The repository audit script (identity, signatures, wording). Set it to run
# the audit as part of check; without it the step says it was skipped.
AUDIT    ?= $(MUSTER_AUDIT)

# Release builds. The same commit and SOURCE_DATE_EPOCH give the same bytes.
VERSION           ?= v0.1.1
COMMIT            ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)$(shell test -z "$$(git status --porcelain 2>/dev/null)" || echo -dirty)
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 1)
# The tag a release is built from, for the provenance. Empty for a build from a commit.
TAG               ?=
DATE               = $(shell date -u -r $(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d @$(SOURCE_DATE_EPOCH) +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS            = -s -w -buildid= -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)
PLATFORMS         := darwin-amd64 darwin-arm64 linux-amd64 linux-arm64 windows-amd64 windows-arm64
DIST              ?= dist

.PHONY: check vet test test-veil safety fuzz verify fmt audit build dist reproducible verify-release clean-tree mutation release docker

check: vet test safety fuzz verify fmt audit

build:
	$(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o bin/muster ./cmd/muster

dist:
	rm -rf $(DIST)/bin $(DIST)/muster-*.tar.gz $(DIST)/muster-*.cdx.json $(DIST)/muster-*.intoto.json $(DIST)/SHA256SUMS $(DIST)/SCRIPT-DIGESTS
	@set -e; for p in $(PLATFORMS); do \
		os=$${p%-*}; arch=$${p#*-}; ext=; if [ $$os = windows ]; then ext=.exe; fi; \
		echo "build $$p"; \
		CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch GOFLAGS=-mod=readonly \
			$(GO) build -trimpath -buildvcs=false -ldflags '$(LDFLAGS)' -o $(DIST)/bin/$$p/muster$$ext ./cmd/muster; \
	done
	$(GO) run ./scripts/dist -version $(VERSION) -epoch $(SOURCE_DATE_EPOCH) -bin $(DIST)/bin -out $(DIST)
	@if echo "$(COMMIT)" | grep -Eq '^[0-9a-f]{40}$$'; then \
		$(GO) run ./scripts/attest generate -root . -dir $(DIST) -version $(VERSION) -tag '$(TAG)' -commit $(COMMIT) -epoch $(SOURCE_DATE_EPOCH); \
	else echo "no SBOM or provenance: the tree has local changes or no commit"; fi

# The second build is from a fresh clone with an empty build cache, so nothing
# from the first build is reused.
reproducible: clean-tree dist
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	git clone --quiet --no-local . "$$tmp/src"; \
	GOCACHE="$$tmp/cache" $(MAKE) -C "$$tmp/src" dist VERSION=$(VERSION) TAG='$(TAG)' SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) DIST=dist; \
	for f in $(DIST)/SHA256SUMS $(DIST)/SCRIPT-DIGESTS $(DIST)/*.tar.gz $(DIST)/*.cdx.json $(DIST)/*.intoto.json; do cmp "$$f" "$$tmp/src/dist/$${f##*/}"; done; \
	echo "reproducible: two builds are byte for byte equal"

# Rebuilds a release from REF (the tag, or a commit) in a clean checkout and
# compares it with the files in RELEASE: archives, SBOMs and provenance.
REF     ?= $(TAG)
RELEASE ?= $(DIST)

verify-release:
	@test -n "$(REF)" || { echo "usage: make verify-release REF=v1.0.0 [RELEASE=dist]"; exit 2; }
	GO='$(GO)' ./scripts/verify-release.sh '$(REF)' '$(RELEASE)'

clean-tree:
	@test -z "$$(git status --porcelain)" || { echo "commit or remove local changes first:"; git status --short; exit 1; }

mutation:
	GO='$(GO)' ./scripts/mutation.sh

# Everything a release needs. It neither tags nor publishes.
release: clean-tree check mutation reproducible

docker:
	docker build --build-arg VERSION=$(VERSION) --build-arg COMMIT=$(COMMIT) --build-arg DATE=$(DATE) -t muster:$(VERSION) .

vet:
	$(GO) vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; else echo "staticcheck: not installed, skipped"; fi

# The script twins run every fixture under several shells and take about 60
# minutes on a Mac, so the limit is far above go test's default.
TEST_TIMEOUT ?= 150m

test:
	$(GO) test -count=1 -timeout $(TEST_TIMEOUT) ./...

# VEIL's own loaders read the seed policy. Needs VEIL's sources (VEIL_DIR) and
# the module cache. Muster's go.mod does not depend on VEIL: a workspace file
# in bin/ (not tracked) does, for this run only.
VEIL_DIR ?= ../veil

test-veil:
	@set -e; v=$$(cd "$(VEIL_DIR)/controlplane" && pwd); mkdir -p bin; \
	printf '%s\n\nuse (\n\t%s\n\t%s\n)\n' "$$(grep '^go ' go.mod)" "$(CURDIR)" "$$v" > bin/veil.work; \
	GOWORK="$(CURDIR)/bin/veil.work" $(GO) test -count=1 -tags veilcp -run Veil ./internal/export

# The safety tests again, verbose, so they are visible in the log.
safety:
	@$(GO) test -count=1 -timeout $(TEST_TIMEOUT) -v -run 'Secret|Hostile|NoExec|NoNet|Twins|Planted|Raw|Neutralise|Formula|OneTenant|CSP|Plan' ./... >.safety.log 2>&1; \
		status=$$?; grep -E '^(--- |ok|FAIL)' .safety.log; rm -f .safety.log; exit $$status

# Each fuzz target in turn (go test runs one fuzz target per invocation).
fuzz:
	@set -e; for pkg in $$($(GO) list ./...); do \
		for target in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz' || true); do \
			echo "fuzz $$pkg $$target ($(FUZZTIME))"; \
			$(GO) test -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) $$pkg; \
		done; \
	done

verify:
	$(GO) mod verify

fmt:
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

audit:
	@if [ -n "$(AUDIT)" ]; then "$(AUDIT)" .; else echo "audit: MUSTER_AUDIT not set, skipped"; fi
