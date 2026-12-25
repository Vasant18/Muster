# Security of Muster itself

Muster reads files an attacker may control, on machines that hold secrets,
and writes reports that people (and their assistants) read. This page maps
each threat to the control in the architecture and the test that proves it.
The threat list is the one in `DESIGN.md`; this page adds where each control
lives.

## Threats, controls, tests

| Threat | Control | Where | Test |
|---|---|---|---|
| A config makes Muster read a secret file through a link | `lstat` first; open with `O_NOFOLLOW`; `os.SameFile` between the `lstat` and the open handle; links recorded, never followed | `walk` | `TestWalkNeverFollowsLinks`, `TestWalkRaceSwapToLink` (swaps a file for a link between lstat and open) |
| `../` or absolute paths inside configs | paths from configs are data (`model.Text`); only `walk` builds paths, from the allowlist and the homes | `walk`, `collect` | `TestConfigPathsNeverOpened` (planted path to a canary file; the canary's access time and the walker's open log show no read) |
| Huge, deep or slow files | size limits before read; `parse.Limits` (depth, nodes, aliases, string length, time); bounded tar reader | `parse`, `bundle` | `FuzzParse*`, `TestBillionLaughsBounded`, `TestYAMLCycleBounded`, `TestZipBombRefused` |
| A secret is copied into a bundle, the store, a report, a log or an error | textual pass before write; structural pass after; fingerprints keyed; errors never carry content | `redact`, `collect`, `bundle` | `TestNoPlantedSecretAnywhere` (scans every byte Muster writes, including stderr, for every planted secret and its base64, hex and URL-encoded forms): **build gate** |
| Muster runs a command named in a config | no process package in the binary | all | `archtest.TestNoExec` (import graph of `./cmd/muster`, built packages only) |
| Muster talks to the network | no `net`, `net/http`, `crypto/tls` in the binary's graph | all | `archtest.TestNoNet` |
| Terminal escapes in names | `safeout.Term` on all terminal output | `cmd`, `safeout` | `TestTermNeutralisesControls` |
| HTML or Markdown injection | `safeout` per format; strict CSP; evidence only in quoted blocks | `report` | `TestHostileEvidenceNeutralised`, `TestCSPHashMatchesStyle` |
| CSV formula injection | leading `'` on formula starts | `safeout` | `TestCSVFormulaGuard` |
| Shell injection through the AgentShield plan | safe word alphabet; comments sanitised; review guard variable | `export` | `TestPlanNoUnsafeWord`, `TestPlanParsesWithShN` |
| Prompt injection aimed at whoever reads the report with an assistant | evidence never in headings; a "quoted data" label; JSON keeps evidence in separate fields | `report` | golden reports of the hostile world |
| A planted file hides an agent | parse failures and skips are findings (MS-900, MS-902); coverage line in every report | `collect`, `census` | `TestUnreadableConfigIsAFinding` |
| A planted file forges a clean result after collection | bundle digests; `verify`; snapshots keep input digests; mode 0400 | `bundle`, `store` | `TestTamperedBundleRefused` |
| Cross-tenant leakage | `os.Root`; per-tenant keys; renderers get one snapshot value | `tenant`, `report` | isolation tests in [tenant-and-msp.md](tenant-and-msp.md) |
| Collection script altered before use | script digests in `SHA256SUMS` and the release notes; scripts are short and readable | `scripts`, release | `TestScriptsMatchAllowlist`, release checklist |
| A key on a command line | key only from a file; scripts pipe it through builtins | `cmd`, `scripts` | `TestCLINoKeyOnArgv`, `TestScriptKeyNotInArgv` (scans the script for the key file being passed as an argument to an external tool) |
| Supply chain | standard library plus two parsers, pinned in `go.sum`; `go mod verify` in CI; no downloads at run time; reproducible builds (`-trimpath`, fixed `-buildid`, `SOURCE_DATE_EPOCH`) | build | `make verify` compares two builds byte for byte |

## Build gates

`make check` must pass before any release tag. It runs:

1. `go vet ./...` and `staticcheck` when installed (not a dependency).
2. `go test ./...` including the `archtest` package.
3. `go test -run 'Secret|Hostile|NoExec|NoNet|Twins' ./...` again, verbose, so
   the safety tests are visible in the log.
4. Each fuzz target for 30 seconds (`-fuzztime 30s`), with the committed
   corpus in `testdata/fuzz/`.
5. `go mod verify`.
6. `gofmt -l` is empty.
7. The repo audit script for the personal identity and wording rules.

## Fuzz targets

| Target | Input | Must hold |
|---|---|---|
| `FuzzParseJSON`, `FuzzParseJSON5`, `FuzzParseYAML`, `FuzzParseTOML` | bytes | returns a tree or a limit note within the limits; never panics; memory under 256 MiB |
| `FuzzRedactLine` | a line | output contains no match of any token shape (other than placeholders); idempotent |
| `FuzzRedactTwins` (short corpus, needs `sh`) | a line | Go and `sh` outputs equal (in `scripts/`) |
| `FuzzBundleRead` | tar.gz bytes | accept or exit-3 refusal; never reads past the limits |
| `FuzzSafeoutHTML`, `FuzzSafeoutMD`, `FuzzSafeoutTerm` | a string | output has no `<`, no control characters, no unescaped Markdown block start |
| `FuzzCollect<Tool>` | a fixture with mutated values | records and notes; never a panic; no input bytes outside escaped `Text` |

## What the import-graph test checks

`internal/archtest` walks the import graph with `go/build.Import`, recursively
from `./cmd/muster` (no process start, so the test itself needs no
`os/exec`), then asserts:

- the graph of `./cmd/muster` contains none of `os/exec`, `net`, `net/http`,
  `net/rpc`, `crypto/tls`, `plugin`, `syscall/js`, `unsafe` (outside the
  standard library);
- only `cmd/muster`, `internal/walk`, `internal/bundle`, `internal/tenant` and
  `internal/store` import `os`, `io/fs` writers or `path/filepath`
  (`internal/sim` writes through an FS interface it is handed);
- `report` and `export` do not call `model.Text.Raw` (checked with `go/ast`);
- the layer order in [overview.md](overview.md#packages-and-import-rules);
- `_test.go` files that import `os/exec` exist only in `internal/redact` and
  `scripts/`.

## Secrets in this repository

Test vectors are built at test time from a prefix and filler
(`"ghp_" + strings.Repeat("X", 36)`), never stored whole, so secret scanners
do not flag the repository and no real-looking token is committed. The docs
write them the same way.
