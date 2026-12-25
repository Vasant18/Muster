# Build plan

The parts below are sized for one builder session each (some take two). They
are grouped so that everything in a group can be built at the same time by
different builders once the group before it is merged. Each part ends with its
tests green, `go vet` clean, and the safety tests still passing.

The contract between parts is the code in `internal/model`, `internal/parse`
(the `Tree` type) and `internal/collect` (`Input`, `Result`), plus the schemas
in [formats/](formats/). Changing them after the foundation needs a note in
[decisions.md](decisions.md).

## Order

```
Foundation
   │
   ├── Parsers ───────────┐
   ├── Redaction + scripts│
   └── Storage plumbing ──┤
                          │
   ┌──────────────────────┴───────────────────────────────┐
   ├── Collectors: Claude family (Code, Desktop) + instructions
   ├── Collectors: editors and CLIs (Cursor, VS Code, Codex, Gemini, OpenClaw, services)
   ├── Repo and workflow scanner
   ├── Collect command, kit and script generation
   └── Analysis (built against synthetic records, not collectors)
                          │
   ├── Census
   ├── Reports and exports
   └── Simulator and evaluation
                          │
   └── CLI integration ── Packaging and docs ── release v0.1
```

## Parts

| Part | Builds | Done when | Needs | Sessions |
|---|---|---|---|---|
| **Foundation** | `go.mod`; `clock`, `model` (all record types, IDs, `Text`, `Evidence`), `safeout` (all formats), `catalog` loader with the data files' first versions, `archtest`, Makefile with `check` | record JSON round-trips through `census.schema.json` `$defs`; ID tests; `safeout` fuzz targets; archtest passes on the skeleton and fails on a planted `os/exec` import | — | 2 |
| **Parsers** | `parse`: `Tree`, `Limits`, JSON (jsontext), JSON5/JSONC reader, YAML adapter over yaml.v3 `Node`, TOML over go-toml/v2 with depth pre-scan, `.env`, CSV, front matter | every reader returns the same `Tree` for equivalent input; billion laughs, cycles, depth 10,000, duplicates, BOM, CRLF, invalid UTF-8 covered; four fuzz targets | Foundation | 2 |
| **Redaction and scripts** | `redact` (textual pass, structural pass, fingerprints, placeholders); token shapes and key names in the catalogue; `collect-unix.sh` and `collect-windows.ps1` redaction functions; `go generate ./scripts` | all redaction tests in [redaction.md](redaction.md); twin test green on `sh` and `pwsh`; no full token in the repo | Foundation | 2 |
| **Storage plumbing** | `walk`, `bundle` (write, bounded read, verify), `tenant` (layout, keys, `os.Root`, modes), `store` (snapshots) | link and race tests; zip-bomb and limit refusals; isolation tests that need no analysis | Foundation | 1–2 |
| **Collectors: Claude family** | `collect/claudecode`, `collect/claudedesktop`, `collect/instructions` | fixtures per supported version; scope precedence tests; MS-062 signals; unknown keys give MS-901 | Parsers, Redaction | 1–2 |
| **Collectors: editors and CLIs** | `collect/cursor`, `vscode`, `codex`, `gemini`, `openclaw`, `services` | fixtures per version; Codex sandbox and approval mapping; OpenClaw gateway fields | Parsers, Redaction | 2 |
| **Repo and workflow scanner** | `repo`: workflows (triggers, effective permissions, secrets used, agent actions, `uses` pins), dependency manifests, framework imports, repo-local agent configs; `--authors` | the risky workflow and its look-alike; permissions inheritance table; no `.git` read | Parsers, Redaction | 1–2 |
| **Collect command and kit** | `muster collect`, `--list`, bundle naming; `muster tenant init/kit/rotate-key`; script generation from the allowlist | a bundle from a fixture home verifies; kit member test; scripts match the allowlist | Storage, Redaction | 1 |
| **Analysis** | contexts, capability mapping, autonomy, trifecta, every v0.1 rule, owners, scoring, standards labels, `rules` text | every rule's positive and negative fixture; the eight worked examples in [analysis.md](analysis.md); determinism test | Foundation (uses synthetic records) | 2–3 |
| **Census** | snapshot assembly, carry-forward, record hash, diff, drift, accepted risks, registry comparison, coverage | all tests in [census.md](census.md) | Analysis, Storage | 1–2 |
| **Reports and exports** | HTML, Markdown, JSON, CSV, diff renderers; AgentShield plan | golden `small-office`; hostile world neutralised; CSP hash; plan safety tests | Analysis (snapshot values) | 1–2 |
| **Simulator and evaluation** | `sim` worlds from [testing.md](testing.md), `truth.json`, `eval` metrics | every world writes deterministically; thresholds asserted | Collectors, Analysis, Census | 2 |
| **CLI integration** | `cmd/muster` commands, exit codes, environment, output rules | CLI tests in [cli.md](cli.md) on a temporary home | everything above | 1 |
| **Packaging and docs** | Docker image, tarballs, `SHA256SUMS`, reproducible build check, README per the product standard, `docs/deploy.md`, `configure.md`, `operate.md`, `collect.md`, `threat-model.md`, changelog, security policy | `make release` on a clean checkout; two builds equal; README first census works from the tarball | CLI integration | 1–2 |

Analysis needs only the foundation, so a free builder may start it alongside
the parsers.

Estimate: 23–29 builder sessions in total; with four builders in parallel in
the middle groups, about 14–18 sessions of elapsed work.

## Release checklist for v0.1

- `make check` and `make mutation` pass.
- Standards IDs re-checked against the published OWASP Agentic, OWASP MCP and
  MITRE ATLAS lists; the catalogue's `standards.json` updated.
- Fixture versions listed in `docs/collect.md` with the tool versions they
  came from.
- Script digests in the release notes.
- The repo audit (identity, no build lingo, no paths, no secrets) passes.

## Later releases

| Release | Parts |
|---|---|
| v0.2 | SaaS importers (Entra and Google first, then Copilot Studio, Slack, GitHub, Okta) with header aliases; network importers (Zeek, proxy CSV, VEIL audit, AI domain list) and MS-040, MS-080 to MS-082; `muster msp` summary view; VEIL seed policy export |
| v0.3 | remaining editor formats; process list as an optional collector input; bundles signed and encrypted with KRYPT; a watch mode that re-collects on a schedule and writes the diff |
