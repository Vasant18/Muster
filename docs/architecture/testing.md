# Testing

Nothing in the test suite reads a real home directory or calls the network.
Every input is a fixture or a simulated world.

**One author wrote both the detection rules and the simulated worlds.** A good
score shows that the rules and the worlds agree. It does not show that Muster
finds what a stranger's machine holds.

## Layers

| Layer | What | Where |
|---|---|---|
| Unit | one function, table-driven | next to the code |
| Fixture | one tool's real file layout (structure from the real tool, fake values) through one collector | `testdata/fixtures/<tool>/<version>/` |
| Rule | a positive and a negative model per rule | `internal/analysis/testdata/rules/MS-xxx/` |
| Golden | worked examples, reports and the plan, compared byte for byte | `testdata/` of `internal/analysis`, `internal/report`, `internal/export` |
| Metric | each world through collect, import and census, scored against `truth.json` | `cmd/muster/eval_test.go`, `internal/eval` |
| Safety | secret, output, exec, net, isolation | see [security.md](security.md) |
| Fuzz | parsers, collectors, redaction, bundle reader, renderers | `Fuzz*` functions next to the code; `make fuzz` |

Golden files are rewritten only with
`go test ./internal/analysis ./internal/report ./internal/export -update` and
reviewed in the diff. The injected clock and sorted output make them stable.

## Worlds

A world is Go code in `internal/sim/worlds/` (not a file format customers see),
seeded, so the same seed writes the same bytes. `muster sim WORLD --out DIR`
writes it with seed 1.

```
DIR/
  world.json                 name, seed, weeks, tenants
  truth.json                 what is planted (schema: formats/truth.schema.json)
  tenants/<slug>/
    week-00/
      hosts/<made-up-host>/home/<user>/...      tool files as the real tools lay them out
      repos/<repo>/...                          checkouts (no .git)
      authors/<repo>.txt                        commit authors, as `git log` prints them
      owners.csv
    week-01/ ...
```

| World | Holds |
|---|---|
| `small-office` | 3 hosts and 1 repository, one of each planted kind |
| `clean-1` to `clean-5` | nothing planted; the false-positive rate |
| `lookalikes` | every benign look-alike from `DESIGN.md` next to its risky twin |
| `hostile` | escapes, HTML, Markdown, formula starts, prompt-injection text, odd names, huge and deep files, link loops |
| `secrets` | every token shape as an env value, argument, URL or header, in a comment, in prose and a hook, in base64 and split in two; a password with a space and a comma; a Basic header |
| `drift-8w` | eight weeks: agents appear, servers change, pins weaken, a mode loosens, an agent goes away, a host goes stale |
| `msp-3` | three tenants that hold the same planted secret |
| `large` | 500 hosts × 6 tools; census under 60 s |

`truth.json` lists each planted agent by where it is (tenant, week, host or
repository, user, tool, project, path), with the rules expected and forbidden,
the verdict and the owner (or "none"). For the world it lists the clean hosts,
the planted secrets, the known gaps, the hostile strings and the planted
changes. It names no record IDs, because they depend on each tenant's
collection key.

The metric tests collect, import and take a first census through the commands,
then take the scored census with `census.Take`, to census the same bundles
twice, and read repositories with `repo.Scan` and `analysis.Run`, without
redacting first. `muster eval WORLD` does all of it through the code of
`census` and `repo`; its counts for `small-office` must equal those of the
tests.

## Metrics and thresholds

Computed by `internal/eval` and asserted by `TestEvalThresholds`,
`TestNoWorldSecretAnywhere` and `TestOutputsAreInert` (`go test ./cmd/muster`):

| Metric | v0.1 threshold |
|---|---|
| discovery recall | ≥ 0.95 |
| discovery precision | ≥ 0.95 |
| planted trifectas found | all |
| planted findings found | all |
| findings or verdicts that must not appear | 0 |
| harmless agents flagged (a trifecta verdict, or a finding of medium or higher) | ≤ 1 per 100 |
| owner attribution | ≥ 0.9; shared account given an owner: 0 |
| findings (≥ medium) per clean machine | ≤ 0.05 |
| diff: planted changes reported | ≥ 0.98; changes between censuses of the same input: 0 |
| secret safety: a planted secret in anything Muster wrote, plain, base64, hex or percent-encoded | 0 (build gate) |
| output safety: a planted payload active in output | 0 (build gate) |

Recall for SaaS and network-only agents joins when those importers do.

## What the score does not cover

- Only the tools that have a collector are planted: no Gemini CLI, OpenClaw,
  SaaS or network-only agents.
- A secret split into two halves is not recognised. The halves stay in the
  bundle; `truth.json` lists them as known gaps, and the safety test allows each
  one only as a whole value inside a bundle.
- A file that is not text is reported and yields no agent.

## Mutation checks

A test suite that cannot fail proves nothing. When a security rule changes,
plant a bug in it and confirm that a test fails. `make mutation` does this for
the list below, in a copy of the tree.

| Break | Test meant to fail |
|---|---|
| redaction skips one token shape | `TestNoPlantedSecretAnywhere`, `TestShapeVectors` |
| redaction keeps a value that only starts with a placeholder | `TestNoWorldSecretAnywhere` |
| `safeout.HTML` returns its input | `TestHostileEvidenceNeutralised` |
| the walker follows links | `TestWalkNeverFollowsLinks` |
| the record hash includes `last_seen` | `TestDiffIdentity` |
| the trifecta ignores the sandbox | `TestEvalThresholds` |
| acceptances ignore `expires` | `TestAcceptanceExpiresReopens` |
| a renderer calls `Text.Raw` | `TestNoRawInRenderers` |
| the twin uses `\s` in one shape | `TestShapesPortableSubset`, `TestTwinsAgree` |
| the tenant path joins an unchecked slug | `TestTenantPathEscapeRefused` |
| a process list line with a NUL, bidi or invisible character is kept | `TestHostileTextIsRefused`, `TestJSONRefusals` |
| a process list is not cut at its line, byte or entry limit | `TestLimits` |
| a pid used twice with different content is kept | `TestDuplicatePIDs` |
| matching accepts a program with no absolute path, or an account that is not the agent's | `TestWhatDoesNotMarkAnAgent` |
| a server of two agents marks both | `TestAServerOfManyAgentsMarksNone` |
| a process list that shows nothing marks an agent running | `TestAListThatShowsNothingLeavesTheAgentUnknown` |
| the process list skips the structural pass | `TestProcessListSecretsAreRedacted`, `TestImportRedactsASecretAProcessListHid` |
| `collect` accepts a link as the process list | `TestProcessListFileIsRefusedUnlessRegular` |
| a report shows the running column with no agent marked | `TestReportsShowRunningOnlyWhereMarked` |
| the architecture test stops finding a name of the process table | `archtest.TestPlantedViolationsAreCaught` |

## Short mode

`go test -short ./...` runs the metric and safety tests over worlds on
`small-office` only, and the twin test with 150 generated files instead of
2,000. `make check` runs everything.

The one CI job, `.github/workflows/powershell.yml`, runs the `scripts` tests on
Windows, once under Windows PowerShell 5.1 and once under PowerShell 7. Nothing
else runs unless someone runs it.

## Twin test

`scripts/twin_test.go` writes the redaction corpus (every shape, every place,
plus the hostile lines), runs `collect-unix.sh`'s redaction function on it
under `sh`, and under `dash` and `bash --posix` when present, runs the Go
textual pass on it, and compares bytes. It does the same for
`collect-windows.ps1` on a machine with `pwsh`; elsewhere it says so and that
twin goes unchecked. `MUSTER_POWERSHELL` names another PowerShell, and then a
missing one fails the tests. A changed copy of the PowerShell script must fail
the comparison. Only the `sed` of the machine that runs it is covered.

On Windows the POSIX shells are left out, and so are the fixtures Windows has no
way to make: pipes, and names holding quotes, backslashes or control
characters.

`scripts/bundle_test.go` has each script and the binary collect the same made-up
home, and compares the bundles: every file byte for byte, the manifest apart
from the collector, and the census after import. It also lowers each count
limit in a copy of a script and looks for the note. With `-short` it runs only
`/bin/sh` and PowerShell. The test that another owner's file is refused needs
root or an elevated shell and is skipped otherwise. On Windows the temporary
directory must lie outside `C:\Users`, or the test projects count as part of
another user's home. Two tests change the machine and run only where it is
thrown away: one makes a user folder (`MUSTER_THROWAWAY_HOST`), one adds a
profile list entry (on a GitHub runner).
