# Architecture overview

This folder turns [DESIGN.md](../../DESIGN.md) into something a builder can
implement without guessing. Read in this order:

| File | What it fixes |
|---|---|
| [decisions.md](decisions.md) | the choices that bind every part, with reasons |
| this file | layers, packages, import rules, data flow, trust boundaries |
| [formats.md](formats.md) and [formats/](formats/) | every file Muster reads or writes, with JSON Schemas |
| [collectors.md](collectors.md) | per tool and per file: fields read, precedence, records produced |
| [redaction.md](redaction.md) | key names, token shapes, placeholders, the shell twins |
| [analysis.md](analysis.md) | capabilities, the trifecta, every rule as a condition, scoring |
| [census.md](census.md) | snapshots, diff, drift, accepted risks, registry |
| [saas.md](saas.md) | SaaS exports: export steps, files, records, owners, rules, refusals |
| [cloud.md](cloud.md) | cloud and cluster inventories: export steps, files, records, owners, rules, refusals |
| [editors.md](editors.md) | Windsurf, Cline, Roo Code, Continue, Goose, Zed and JetBrains AI Assistant: files, fields, precedence, secrets, rules, refusals |
| [outputs.md](outputs.md) | reports and exports, escaping per format |
| [cli.md](cli.md) | commands, flags, exit codes, environment |
| [tenant-and-msp.md](tenant-and-msp.md) | tenant directories, keys, isolation |
| [security.md](security.md) | threat to control to named test; the build gates |
| [../data-handling.md](../data-handling.md) | what Muster reads, keeps and deletes, each claim tied to code or a test |
| [testing.md](testing.md) | unit, golden, simulator, metrics, fuzz, mutation checks |
| [build-plan.md](build-plan.md) | parts in order, acceptance criteria, what runs in parallel |

## Where it sits

![Where Muster sits at a customer and at an MSP](../diagrams/muster-where.png)

A customer's machines and repositories produce **bundles** with the collection
kit. The MSP, or the customer's own IT person, runs `muster` on an analyst
machine with one directory per tenant. Out come a report, a machine-readable
census, an audit CSV and plans for AgentShield and VEIL that a person applies.
Nothing flows back automatically, and Muster never connects to anything.

## The pipeline and its trust boundaries

![From bundle to report, with the trust boundaries](../diagrams/muster-pipeline.png)

| Stage | Package | Input trust | Output |
|---|---|---|---|
| collect | `walk`, `redact`, `bundle`, or one of the two collection scripts | the customer host: hostile | a bundle with redacted files and a manifest |
| ingest | `bundle` | the bundle: hostile until verified, hostile content after | verified files in the tenant's store |
| parse | `parse` | file bytes: hostile | `parse.Tree` with notes, or a refusal note |
| collect records | `collect/<tool>`, `repo` | trees: hostile strings, trusted shape | `model` records and notes; never an error for bad input |
| analyse | `analysis` with `catalog` | records | capabilities, contexts' trifecta, findings, scores |
| census | `census`, `store` | records and findings | a snapshot; a diff against the previous one |
| render | `report`, `export` through `safeout` | snapshot: strings still hostile | bytes the caller writes |

Strings from evidence stay hostile to the end. They are only escaped at the
last moment, by `safeout`, for the exact format they are written into. Nothing
decides anything from a string except as a literal key (a package name looked
up in the catalogue, a key name compared to a list).

## Packages and import rules

![Package layers and the import rules](../diagrams/muster-packages.png)

```
cmd/muster                 flags, wiring, the only main; writes files the renderers return
internal/clock             the injected clock
internal/model             records, IDs, enums, confidence; Text (a hostile string type)
internal/safeout           Term, Markdown, HTML, CSV, Shell, Attr: the one sanitiser
internal/catalog           embedded data (servers, tools, scopes, token shapes, key names,
                           AI domains, agent actions, frameworks, standards) + accessors
internal/parse             Tree, Limits, readers: json, json5, yaml, toml, env, csv, frontmatter
internal/redact            the textual pass (the twin), the structural pass, fingerprints
internal/walk              bounded lstat walker; open without following links
internal/bundle            bundle write, read (bounded tar), verify
internal/tenant            tenant layout, keys, os.Root confinement, the collection kit
internal/store             snapshots on disk, append-only
internal/ingest            one stored bundle -> the records and notes a census takes
internal/collect           registry of collectors, shared helpers
internal/collect/claudecode, claudedesktop, cursor, vscode, codex, gemini, openclaw,
                 services, instructions
internal/repo              workflows, dependency manifests, imports, repo-local configs
internal/analysis          capability model, contexts, trifecta, rules, owners, score, standards
internal/census            snapshot assembly, diff, drift, accepted risks, registry compare
internal/report            html, md, json, csv, diff renderers (return bytes)
internal/export            AgentShield plan, VEIL seed policy (return bytes)
internal/sim               world generator (writes through an FS interface)
internal/eval              metrics against ground truth
internal/archtest          the import-rule tests
internal/testkit/...       helpers imported only by tests (schemacheck: JSON Schema subset)
scripts/                   collect-unix.sh, collect-windows.ps1 (partly generated), the twin test
```

Rules (enforced by `internal/archtest`, see [decisions.md](decisions.md)):

1. **No network, no process execution** in any package built into the binary.
2. **Only the edge touches files**: `cmd/muster`, `walk`, `bundle`, `tenant`,
   `store`. `ingest` sits with them to join a read bundle to the collectors and
   the census; it opens nothing. Everything else works on values, so every analysis can be tested
   with synthetic input.
3. **One way down**: `cmd` → edge → core → base. A base package (`model`,
   `safeout`, `catalog`, `clock`) imports no other `internal/` package except
   `catalog` → `model` and `safeout` → `model` (it takes a `model.Text`). Cycles are impossible by this order; the test also
   checks the order explicitly.
4. **Renderers escape**: `report` and `export` write evidence only through
   `safeout`. `model.Text` (the type of every evidence string) has no `String`
   method, so `fmt` cannot print it raw by accident; renderers must call
   `safeout.<Format>(t)`.
5. **Collectors do not fail on bad input**: a collector's signature is
   `func(Input) Result` where `Result` holds records and notes; there is no
   error return. Only an internal bug panics, and the caller recovers it into
   a note `MS-900 internal` so one bad file cannot stop a census.

## Core types (the contract between parts)

```go
package model

type Text struct{ s string }            // hostile; no String(); safeout reads it
func T(s string) Text                   // the only constructor
func (t Text) Raw() string              // for comparisons and catalogue lookups only;
                                        // archtest forbids Raw() in report and export

type ID string                          // "agt_3f9a0c1d2e4b"
type Kind string                        // "agent", "context", "mcp-server", "skill", ...
type Confidence string                  // declared, observed, inferred, presumed
type Severity int                       // Info, Low, Medium, High, Critical

type Evidence struct {
    Source  ID     // src_ record of the file
    Path    Text   // the file path as collected
    Line    int    // 1-based; 0 when the whole file
    Pointer Text   // path into the tree, e.g. /mcpServers/fetch/command; keys come from the file
}

type Common struct {                    // embedded in every record: id, kind, tenant,
    ID ID; Kind Kind; Tenant string     // confidence, evidence, hash, first_seen,
    Confidence Confidence               // last_seen, ambiguous
    Evidence []Evidence
    // ...
}

type Record interface {                 // every record type, used by pointer
    Rec() *Common
    RecordID() ID
    RecordKind() Kind
    Conf() Confidence
    Evidences() []Evidence              // not Evidence(): that is the field's name
}

// Records: Org, Host, Agent, Context, McpServer, Skill, Hook, Credential,
// Permission, Capability, Owner, Location, Source, Finding. Fields are listed
// in formats/census.schema.json; Go structs mirror it one to one.
```

```go
package collect

type Input struct {
    Tenant  string
    Host    model.ID           // computed at ingest from the manifest
    File    bundle.FileEntry   // path, kind, mode, uid, digest, user
    Tree    *parse.Tree        // nil when the file did not parse
    Text    []byte             // redacted bytes (instruction files, workflows)
    Catalog *catalog.Catalog
}

type Result struct {
    Records []model.Record
    Notes   []model.Note       // become MS-900/901/902 findings
}

type Collector interface {
    Name() string                         // "claude-code"
    Version() string                      // bumps when parsing rules change
    Claims(f bundle.FileEntry) bool       // by file kind set at collection
    Collect(in Input) Result
}
```

```go
package analysis

func Run(records []model.Record, cat *catalog.Catalog, w Weights,
        acc census.Accepted) Output   // Output: capabilities, contexts' verdicts,
                                       // findings, scores; pure and deterministic
```

## What runs where

| Where | What runs | Data it touches |
|---|---|---|
| customer host | `muster collect`; `collect-unix.sh` / `collect-windows.ps1` to list and redact by hand | allowlisted config files of the logged-in user (and all users when run as root or administrator); `muster collect` writes one bundle file where told |
| analyst machine | `muster` | tenant directories under `$MUSTER_HOME`; bundles; reports |
| anywhere | nothing else | no daemon, no port, no network |

## Diagrams

| Diagram | File |
|---|---|
| where Muster sits at a customer and an MSP | [muster-where.png](../diagrams/muster-where.png) |
| the pipeline and its trust boundaries | [muster-pipeline.png](../diagrams/muster-pipeline.png) |
| package layers and import rules | [muster-packages.png](../diagrams/muster-packages.png) |
| the census over time | [muster-census.png](../diagrams/muster-census.png) |
| collection on a customer host | [muster-collect.png](../diagrams/muster-collect.png) |

They are generated by `muster_spec.py` in the product diagram kit and
regenerated when the architecture changes.
