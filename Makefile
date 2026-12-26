GO       ?= go
FUZZTIME ?= 30s
# The repository audit script (identity, signatures, wording). Set it to run
# the audit as part of check; without it the step says it was skipped.
AUDIT    ?= $(MUSTER_AUDIT)

.PHONY: check vet test safety fuzz verify fmt audit build

check: vet test safety fuzz verify fmt audit

build:
	$(GO) build -trimpath -o bin/muster ./cmd/muster

vet:
	$(GO) vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; else echo "staticcheck: not installed, skipped"; fi

# The script twins run every fixture under several shells and take about 20
# minutes, so the whole run gets a longer limit than go test's default.
test:
	$(GO) test -count=1 -timeout 45m ./...

# The safety tests again, verbose, so they are visible in the log.
safety:
	@$(GO) test -count=1 -timeout 45m -v -run 'Secret|Hostile|NoExec|NoNet|Twins|Planted|Raw|Neutralise|Formula|OneTenant|CSP|Plan' ./... >.safety.log 2>&1; \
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
