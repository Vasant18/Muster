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
| `../` or absolute paths inside configs | paths from configs are data (`model.Text`); only `walk` builds paths, from the allowlist and the homes | `walk`, `collect` | `TestPluginReferencesNeverLeaveThePluginsDirectory` (a plugin file that points at another user's file, an absolute path or a sibling is named in a note and not resolved), `TestProjectBehindALinkAndASlashIsRefused` (a project folder behind a link into another home is refused) |
| Huge, deep or slow files | size limits before read; `parse.Limits` (depth, nodes, aliases, string length, time); bounded tar reader | `parse`, `bundle` | `FuzzParse*`, `TestBillionLaughsBounded`, `TestYAMLCycleBounded`, `TestZipBombRefused` |
| A secret is copied into a bundle, the store, a report, a log or an error | textual pass before write; structural pass after; fingerprints keyed; errors never carry content | `redact`, `collect`, `bundle` | `TestNoPlantedSecretAnywhere` (scans every byte Muster writes, including stderr, for every planted secret and its base64, hex and URL-encoded forms) and `TestNoWorldSecretAnywhere` (the same over every simulated world): **build gate** |
| A hostile process list (huge, NUL or bidi text, U+2800, carriage returns, very long lines, thousands of records, repeated pids, secrets in arguments) exhausts memory, forges a running agent, leaks a secret or reaches a report | the list is a file the operator names, a regular file, cut at 4 MiB and 20,000 lines; each line is read alone and refused with a count when over its limit or holding text a reader cannot see; secrets are redacted like any file, map keys included; a record marks an agent only by an absolute program path and the agent's own account, or by an MCP server's whole command line; nothing from the list reaches a record, a note or a report; no match is unknown, never "not running" | `procs`, `scrub`, `ingest` | `TestHostileTextIsRefused`, `TestLimits`, `FuzzParse`, `TestProcessListSecretsAreRedacted`, `TestHostileProcessListIsBoundedAndNoted`, `TestWhatDoesNotMarkAnAgent`, `TestNothingOfTheListReachesTheRecords`, `TestAListThatShowsNothingLeavesTheAgentUnknown` |
| Muster reads the process table | no string names `/proc`, a process API or a process-listing tool; no process is started | all | `archtest.TestNoProcessTableRead`, `archtest.TestNoExec` |
| Muster runs a command named in a config | no process package in the binary | all | `archtest.TestNoExec` (import graph of `./cmd/muster`, built packages only) |
| Muster talks to the network | no `net`, `net/http`, `crypto/tls` in the binary's graph | all | `archtest.TestNoNet` |
| Terminal escapes in names | `safeout.Term` on all terminal output | `cmd`, `safeout` | `TestTermNeutralisesControls` |
| HTML or Markdown injection | `safeout` per format; strict CSP; evidence only in quoted blocks | `report` | `TestHostileEvidenceNeutralised`, `TestCSPHashMatchesStyle` |
| A logo in the client report carries script or a second document | read only through the tenant's confined reader; PNG or JPEG only (SVG refused); chunk checksums, no data after the image, size and declared-pixel limits; the image is decoded and written again, so the report embeds Muster's own bytes | `brand`, `cmd` | `TestPolyglotRefused`, `TestSVGRefused`, `TestHugeDeclaredDimensionRefused`, `TestNothingOfTheFileIsKept`, `TestClientReportRefusesBadLogos` |
| CSV formula injection | leading `'` on formula starts | `safeout` | `TestCSVFormulaGuard` |
| Shell injection through the AgentShield plan | safe word alphabet; comments sanitised; review guard variable | `export` | `TestPlanNoUnsafeWord`, `TestPlanParsesWithShN` |
| Prompt injection aimed at whoever reads the report with an assistant | evidence never in headings; a "quoted data" label; JSON keeps evidence in separate fields | `report` | `TestOutputsAreInert` (every simulated world, the hostile one among them) |
| A planted file hides an agent | parse failures and skips are findings (MS-900, MS-902); coverage line in every report | `collect`, `census` | `TestCollectSaysWhyAFileWasNotRead`, `TestUnreadReportsWhatAScanDidNotRead` |
| A planted file forges a clean result after collection | bundle digests; `verify`; snapshots keep input digests; mode 0400 | `bundle`, `store` | `TestTamperedBundleRefused` |
| Cross-tenant leakage | `os.Root`; per-tenant keys; renderers get one snapshot value | `tenant`, `report` | isolation tests in [tenant-and-msp.md](tenant-and-msp.md) |
| Collection script altered before use | script digests in `SHA256SUMS` and the release notes; scripts are short and readable | `scripts`, release | `TestScriptsMatchAllowlist`, release checklist |
| A key on a command line | key only from a file; scripts pipe it through builtins | `cmd`, `scripts` | `TestCLINoKeyOnArgv`, `TestScriptKeyNotInArgv` (scans the script for the key file being passed as an argument to an external tool) |
| Supply chain | standard library plus two parsers, pinned in `go.sum`; no downloads at run time; reproducible builds (`-trimpath`, fixed `-buildid`, `SOURCE_DATE_EPOCH`) | build | `go mod verify` in `make check`; `make reproducible` compares two builds byte for byte; `make verify-release` rebuilds a release from its tag and compares its archives, SBOMs and provenance ([release.md](../release.md)) |

## Build gates

`make check` must pass before any release tag. It runs:

1. `go vet ./...` and `staticcheck` when installed (not a dependency).
2. `go test ./...` including the `archtest` package.
3. `go test -run 'Secret|Hostile|NoExec|NoNet|Twins|Planted|Raw|Neutralise|Formula|OneTenant|CSP|Plan' ./...`
   again, verbose, so the safety tests are visible in the log.
4. Each fuzz target for 30 seconds (`-fuzztime 30s`), with the committed
   corpus in `testdata/fuzz/`.
5. `go mod verify`.
6. `gofmt -l` is empty.
7. The repo audit script for the personal identity and wording rules (path in
   `MUSTER_AUDIT`; the step says so when it is not set).

## Fuzz targets

| Target | Input | Must hold |
|---|---|---|
| `FuzzParseJSON`, `FuzzParseJSON5`, `FuzzParseYAML`, `FuzzParseTOML` | bytes | returns a tree or a limit note within the limits; never panics; memory under 256 MiB |
| `FuzzRedactLine` | a line | output contains no match of any token shape (other than placeholders); idempotent |
| `FuzzRedactTwins` (short corpus, needs `sh`) | a line | Go and `sh` outputs equal (in `scripts/`) |
| `FuzzBundleRead` | tar.gz bytes | accept or exit-3 refusal; never reads past the limits |
| `FuzzSafeoutHTML`, `FuzzSafeoutMD`, `FuzzSafeoutTerm`, `FuzzSafeoutCSV`, `FuzzSafeoutShell` | a string | output has no `<`, no invisible or control characters, no unescaped Markdown punctuation or block start, no formula start, no unsafe shell word; terminal and TOML escaping undo exactly |
| `FuzzCollect<Tool>` | a fixture with mutated values | records and notes; never a panic; no input bytes outside escaped `Text` |

## What the import-graph test checks

`internal/archtest` walks the import graph from `./cmd/muster` for darwin,
linux and windows (cgo off). It reads packages with `go/build.ImportDir` and
finds their directories itself (the module, `GOROOT/src` and its vendor tree,
the module cache for a `go.mod` requirement), so it never starts the go
command or any other process. All of it lives in `_test.go` files. It asserts:

- the graph of `./cmd/muster` contains none of `os/exec`, `net`, `net/http`,
  `net/rpc`, `net/smtp`, `crypto/tls`, `plugin`, `syscall/js`, no package
  outside the standard library that imports `unsafe`, and no test-only
  package; no package of the module imports any of these directly either.
  The one exception is `internal/walk/owner_windows.go`, which asks Windows
  who owns an open file: the standard library has no call for that;
- only `cmd/muster`, `internal/walk`, `internal/bundle`, `internal/tenant`,
  `internal/store` (and the `scripts/` tooling) import `os`, `os/...`,
  `path/filepath` or `syscall` (`io/fs` interfaces are allowed anywhere:
  `internal/sim` writes through an FS it is handed);
- `report` and `export` do not call a method named `Raw` (checked with
  `go/ast`, without types, so any `Raw()` there is refused);
- nothing outside `internal/clock` uses `time.Now`, `time.Since` or
  `time.Until`;
- a method `Collect` in `internal/collect/...` returns `collect.Result` and
  nothing else;
- the layer order in [overview.md](overview.md#packages-and-import-rules),
  and every package is in the layer table (a new package must be placed);
- `internal/testkit/...` is imported only by tests;
- `_test.go` files that import `os/exec` exist only in `internal/redact` and
  `scripts/`.

`TestPlantedViolationsAreCaught` runs the same rules on a small module in
`internal/archtest/testdata/planted` that breaks each rule once.

## Secrets in this repository

Test vectors are built at test time from a prefix and filler
(`"ghp_" + strings.Repeat("X", 36)`), never stored whole, so secret scanners
do not flag the repository and no real-looking token is committed. The docs
write them the same way.
