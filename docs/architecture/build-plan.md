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
   ├── Collectors: editors and CLIs (Cursor, VS Code, Codex, services)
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
| **Collectors: editors and CLIs** | `collect/cursor`, `vscode`, `codex`, `services` | fixtures per version; Codex sandbox and approval mapping | Parsers, Redaction | 2 |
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

## After v0.1.0

v0.1.0 shipped every part above. The parts below finish what v0.1.0 left
undone and then add the inputs the design promises. They are built the same
way: one part per builder session, tests first, a mutation check on every
rule the part adds, one signed commit per part, and a reviewer who checks the
part in a fresh clone before it is merged.

A part marked **architecture first** has no page in this folder yet. Its first
session writes that page (formats with JSON Schemas, records, rules as
conditions, refusals, the tests that prove each security property) and stops for
review. Code starts only after the page is merged.

Update the Status column in the same commit that finishes a part.

### v0.1.1: close the gaps of v0.1.0

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| Scripts write bundles | `collect-unix.sh` and `collect-windows.ps1` write a complete bundle (manifest, digests, notes) from the allowlist, with the same redaction | a script bundle of the fixture home verifies, imports and gives the same census as the binary's bundle (only the collector field differs); the twin test compares the bundle's files byte for byte; a planted difference in either script fails it | — | 2 | built |
| PowerShell checked | a CI job on Windows that runs the twin tests under Windows PowerShell 5.1 and PowerShell 7 | both pass in CI; a planted difference in `collect-windows.ps1` fails the job; the README no longer says the script has not been run | Scripts write bundles | 1 | built; the CI job has not run yet |
| Instruction and skill files read | Cursor rules, Copilot instruction files, Codex `AGENTS.md` and skills interpreted through `collect/instructions` and skill records | fixtures per format; `MS-062` signals and skill records as for Claude Code; "collected but not parsed" gone for these kinds | — | 1 | built |
| Claude Code settings completed | `sandbox`, `autoMode` and `skillOverrides`, a plugin's own commands and agents, and the files a plugin loads from its directory | each one changes the context or autonomy as Claude Code reads it; the "not modelled" list in collectors.md is empty or each remaining item says why | — | 1 | built |
| Analysis narrowing and skill versions | a `Read(./docs/**)` allow with a deny on everything else read as narrowing to the project; `MS-061` compares declared skill versions | positive and negative fixtures for both; the eight worked examples unchanged | — | 1 | built |
| Report layout | long IDs and values wrap at safe points instead of mid-word; the golden reports updated | the HTML report rendered to an image (no browser, no server) shows no split ID; the CSP hash test still passes | — | 1 | built |
| Skill folder contents | bundles carry the names of the files in a skill folder, so "has scripts" works, Claude Code skills included | a skill with a script beside `SKILL.md` is listed as having scripts from both the binary's bundle and the scripts' bundle; hostile file names are not opened and leave only through `safeout` | — | 1 | built |
| MCP servers in Copilot agent files | the servers declared in `.github/agents/` files are read, not only counted | each becomes a server record that the server rules judge; secrets in them are redacted; the `MS-900` note for them is gone | — | 1 | built |
| Hidden text in repository instruction files | `muster repo` scans `CLAUDE.md`, `AGENTS.md`, rules and skills for hidden text | A repository with hidden text in each of those files reports it, naming the file | Instruction and skill files read | 1 | built |

### v0.2: new inputs

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| Gemini CLI and OpenClaw collectors | the two collectors in [collectors.md](collectors.md), `MS-024`, `MS-090`, `MS-091` | fixtures per version; the deferred notes removed; OpenClaw gateway exposure mutation-checked | — | 2 | built |
| SaaS importers: architecture | **architecture first**: `docs/architecture/saas.md` for exports from Entra, Google Workspace, Copilot Studio, Slack, GitHub and Okta: header aliases, records, owner sources, rules `MS-080` to `MS-082` as conditions | the page is merged | — | 1 | built |
| SaaS importers: Entra and Google | `muster import-saas` for the first two exports | each rule's positive and negative fixture; hostile CSV and JSON exports refused or noted, never trusted | SaaS importers: architecture | 2 | built |
| SaaS importers: the rest | Copilot Studio, Slack, GitHub, Okta | as above, per export | SaaS importers: Entra and Google | 2 | built |
| Network importers: architecture | **architecture first**: `docs/architecture/network.md` for Zeek `conn` and `dns` logs, proxy CSV, the VEIL audit log and the AI domain list; `MS-040` as a condition | the page is merged | — | 1 | built |
| Network importers | the four importers and `MS-040` | fixtures; hosts matched to collected hosts only by evidence; a log that names another tenant's host is refused | Network importers: architecture | 2 | built |
| Cloud inventories: architecture | **architecture first**: `docs/architecture/cloud.md` for exported inventories of AWS (Bedrock agents and AgentCore), Azure (AI Foundry agents), Google Cloud (Vertex AI agents) and Kubernetes (workloads running known agent images or frameworks): formats, records, owners, rules | the page is merged | — | 1 | built |
| Cloud inventories | the importers on that page | fixtures per provider; a hostile inventory is bounded and noted; an agent seen in the cloud and in code is one record | Cloud inventories: architecture | 2 | built |
| Low-code platforms: architecture | **architecture first**: `docs/architecture/lowcode.md` for Agentforce, Zapier and n8n exports | the page is merged | — | 1 | built |
| Low-code platforms | the importers on that page | as for the SaaS importers | Low-code platforms: architecture | 2 | built |
| Client report | an executive report an MSP hands its client: the risk summary in plain words, the trend since the last report, what changed, what to fix first, and the MSP's own name and logo from the tenant's settings | golden reports; the logo is checked as an image and never inlined from a path outside the tenant; the report still has no scripts and the CSP test passes | — | 1 | built |
| SIEM and ticket exports | findings as JSON lines and CEF for a SIEM, and a CSV that ticket systems import, one ticket per finding with its fix | each format golden-tested; hostile text neutralised per format; a finding keeps one stable ID across exports so a ticket is not opened twice | — | 1 | built |
| MSP view | `muster msp`: the per-tenant summary in [tenant-and-msp.md](tenant-and-msp.md) | the isolation tests there pass for the summary; no evidence string and no hostname leaves a tenant unless that tenant allows it | — | 1 | built |
| VEIL seed policy | an export of a starting VEIL policy from the census | the policy loads in VEIL's control plane in a test; nothing from evidence reaches it except through `safeout` | — | 1 | built |
| Field trial | the census run with consent on machines the author did not set up, and a person's review of each finding | the README's "Measured" section gives both the simulated and the field numbers, with how many machines and who chose them | v0.1.1 | owner | not started |

### v0.3: wider reach

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| More editors: architecture | **architecture first**: `docs/architecture/editors.md` for Windsurf, Cline, Roo Code, Continue, Goose, Zed and JetBrains AI Assistant: paths, fields, precedence, `MS-025` and `MS-064` as conditions | the page is merged | — | 1 | built |
| More editors: groundwork | the shared changes on [editors.md](editors.md): `${file:...}` and `${{ inputs.X }}` references, the `oauthclientsecret` key name, instruction readers and new instruction kinds, new evidence modes and the permission rank, `MS-025`, `MS-064` and the extensions to `MS-024`, `MS-030`, `MS-031`, `MS-033`, catalogue entries | each rule's positive and negative fixture; existing goldens unchanged; every new key name has a redaction test | More editors: architecture | 1 | not started |
| More editors: Windsurf | the `windsurf` collector (Devin and earlier layouts) | fixtures per layout; the shared properties and the Windsurf tests on the page | More editors: groundwork | 1 | not started |
| More editors: Cline and Roo Code | the `cline` and `roo` collectors and the `roo-cline.*` hand-over from the `vscode` collector | as above; provider key files never read for values; a reference to another file never opened | More editors: groundwork | 1 | not started |
| More editors: Continue and Goose | the `continuedev` and `goose` collectors | as above; `.env` and `secrets.yaml` give names only; `uses` blocks never opened | More editors: groundwork | 1 | not started |
| More editors: Zed and JetBrains | the `zed` and `jetbrains` collectors and the shared reader for outside (ACP) agents | as above; patterns never run on content; the JetBrains MCP gap is said per host | More editors: groundwork | 1 | not started |
| Process list input | an optional process list given to `muster collect` (never read by Muster itself from the OS) that marks agents as running | a hostile process list is bounded and noted; analysis marks `running` only from it | — | 1 | not started |
| Signed and encrypted bundles | bundles signed and encrypted with KRYPT's format to the tenant's key | `import` refuses an unsigned or wrongly signed bundle when the tenant requires signing; round trip with KRYPT's library at a tagged version | — | 2 | not started |
| Watch mode | `muster watch`: collect on a schedule given by the operator's scheduler, census, and write the diff to a folder | no network code is added; the diff is written once per run; a missed run is noted, not hidden | — | 1 | not started |

### v1.0: ready to sell

What a buyer's IT team asks before they install a security tool on their
machines. Several parts need the owner, an outside reviewer or a customer.

| Part | Builds | Done when | Needs | Sessions | Status |
|---|---|---|---|---|---|
| Signed releases | macOS archives signed and notarised, Windows binaries Authenticode-signed, every archive and checksum file signed | a fresh macOS opens the binary without a warning; `signtool verify` passes; the release notes say how to check each signature | owner (developer certificates) | 1 | not started |
| SBOM and provenance | an SPDX or CycloneDX SBOM per archive and a signed build provenance attestation from CI | the release carries both; a check rebuilds from the tag and matches the provenance | — | 1 | built |
| Every platform run | CI runs the tests and a first census on Linux, macOS and Windows, amd64 and arm64 | the README's "built but not run" note is gone | PowerShell checked | 1 | not started |
| Independent security review | an outside review of the collectors, redaction and bundle handling | the report is published with each finding's fix or reason | owner | owner | not started |
| Design partners | three to five companies or MSPs run Muster for a month | their findings, with consent, feed the field-trial numbers; what they asked for is in this plan | owner | owner | not started |
| Support and upgrade policy | `docs/support.md`: supported versions, how long, how schemas migrate, how security fixes reach customers | the page exists and matches what releases do | — | 1 | built |
| Data-handling statement | `docs/data-handling.md`: what is collected, what is never collected, where it is stored, how to delete it, for a customer's privacy review | each claim points at the code or test that makes it true | — | 1 | built |

A hosted console for many MSPs is not planned. It would be its own product.
