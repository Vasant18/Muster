# Testing

Nothing in the test suite reads a real home directory or calls the network.
Every input is a fixture or a simulated world. Every output that matters is a
golden file.

## Layers

| Layer | What | Where |
|---|---|---|
| Unit | one function, table-driven | next to the code |
| Fixture | one tool's real file layout (structure from the real tool, fake values) through one collector | `internal/collect/<tool>/testdata/<version>/` |
| Rule | a positive and a negative model per rule | `internal/analysis/testdata/rules/MS-xxx/` |
| Golden | full pipeline on a world; compares snapshot, reports, plan | `testdata/golden/<world>/` |
| Metric | `muster eval` on generated worlds against `truth.json` | `internal/eval` |
| Safety | secret, output, exec, net, isolation | see [security.md](security.md) |
| Fuzz | parsers, redaction, bundle reader, renderers | `testdata/fuzz/` |

Golden files are updated only with `go test ./... -update` and reviewed in the
diff. The injected clock and sorted output make them stable;
`TestGoldenStableAcrossRuns` runs the pipeline twice with shuffled map and
file order and compares bytes.

## Worlds

`muster sim WORLD --out DIR` writes a world. A world definition is Go code in
`internal/sim/worlds/` (not a file format customers see), seeded, so the same
seed writes the same bytes.

```
DIR/
  world.json                 name, seed, weeks, tenants
  truth.json                 what is planted (schema: formats/truth.schema.json)
  tenants/<slug>/
    week-00/
      hosts/<made-up-host>/home/<user>/...      tool files as the real tools lay them out
      repos/<repo>/...                          checkouts (no .git)
      authors/<repo>.txt                        --authors input
      owners.csv
    week-01/ ...
```

Built-in worlds:

| World | Purpose |
|---|---|
| `small-office` | 3 hosts, 1 repo, one of each planted kind; the README example and the golden report |
| `clean-×5` | five worlds with nothing planted; false-positive rate |
| `lookalikes` | every benign look-alike from `DESIGN.md` next to its risky twin |
| `hostile` | escapes, HTML, Markdown, formula starts, prompt-injection text, odd paths, huge and deep files, link loops |
| `secrets` | every token shape in every place (env, args, URL, header, comment, base64, split keys) |
| `drift-8w` | eight weeks: agents appear, servers change, pins weaken, a mode loosens, an agent goes away, a host goes stale |
| `msp-3` | three tenants with the same planted secret; isolation |
| `large` | 500 hosts × 6 tools; time and memory budget (census under 60 s, under 1 GiB) |

`truth.json` lists, per planted item: kind, the record ID Muster must
produce (IDs are deterministic, so truth can name them), expected verdict,
expected rules, expected owner (or "none"), and for drift worlds the week the
change appears.

## Metrics and thresholds

From `DESIGN.md`, computed by `internal/eval` and asserted by
`TestEvalThresholds`:

| Metric | v0.1 threshold |
|---|---|
| discovery recall, host scan | ≥ 0.95 |
| discovery precision | ≥ 0.95 |
| trifecta: planted trifectas missed | 0 |
| trifecta: benign agents flagged | ≤ 1 per 100 |
| owner attribution | ≥ 0.9; shared account as owner: 0 |
| false positives (≥ medium) per clean machine | ≤ 0.05 |
| diff: planted changes reported | ≥ 0.98; spurious changes on identical input: 0 |
| secret safety: planted secret bytes anywhere | 0 (build gate) |
| output safety: planted payloads active in output | 0 (build gate) |

SaaS and network-only recall join when those importers do.

## Mutation checks

A test suite that cannot fail proves nothing. For each invariant, a
deliberately broken build must make a named test fail. These run in
`make mutation` (not in every `go test`), with build tags that switch in the
broken code:

| Break | Test that must fail |
|---|---|
| redaction skips one token shape | `TestNoPlantedSecretAnywhere`, `TestShapeVectors` |
| `safeout.HTML` returns its input | `TestHostileEvidenceNeutralised` |
| the walker follows links | `TestWalkNeverFollowsLinks` |
| the record hash includes `last_seen` | `TestDiffIdentity` |
| the trifecta ignores the sandbox | `lookalikes` golden, `TestEvalThresholds` |
| acceptances ignore `expires` | `TestAcceptanceExpiresReopens` |
| a renderer calls `Text.Raw` | `archtest` |
| the twin uses `\s` in one shape | `TestShapesPortableSubset`, `TestTwinsAgree` |
| the tenant path joins an unchecked slug | `TestTenantPathEscapeRefused` |

## Short mode

`go test -short ./...` (under 30 s on a laptop) runs unit, fixture, rule,
golden `small-office`, archtest and the secret and output safety tests on
`small-office`. It skips `large`, the eval over all worlds, the twin test on
the full corpus and fuzzing. CI runs the full suite.

## Twin test

`scripts/twin_test.go` writes the redaction corpus (every shape, every place,
plus the hostile lines), runs `collect-unix.sh`'s redaction function through
`sh` on it, runs the Go textual pass on it, and compares bytes. On machines
with `pwsh` it does the same for `collect-windows.ps1`; without it the test is
skipped with a message, and CI has `pwsh`. Both `dash`-like and `bash --posix`
shells are tried when present, and macOS `sed` and GNU `sed` are both covered
in CI.
