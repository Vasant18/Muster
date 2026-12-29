# Outputs

`internal/report` and `internal/export` read one tenant's snapshot (and the
previous one for diffs) and write files. They import no `os`, `net` or
`os/exec`: they return bytes, and `cmd/muster` writes them through the store.
Every string from evidence is a `model.Text` and reaches output only through
`safeout`.

## Inputs

The renderers take their own small value types, so they do not import
`census`. `census` must give the command values of these shapes
(`report.Snapshot` and `report.Diff`), and the command passes them in:

| Type | Carries |
|---|---|
| `report.Snapshot` | tenant slug, display name, time taken, Muster and catalogue versions, collector versions, the bundles read (a repository's name and agents with its bundle), coverage counts, every record except findings, the findings, the scores (`analysis.Score`), and the registry comparison or nil |
| `report.Diff` | tenant slug, both times, added and removed records, changed records as JSON Pointer field changes, new findings, closed findings with a reason, both coverages, and the repository of each repository agent |

The renderers read one tenant. Anything that does not belong to the
snapshot's tenant is left out of every output and counted, and the report,
diff and plan say so in a line; `census.json` is not written and returns an
error instead. What counts as foreign:

- a record, finding or score whose tenant differs, and a score part that cites
  a finding the tenant does not have;
- a bundle whose manifest names another tenant, and a registry export that
  names another tenant (the report then says the registry was not compared);
- a stale host with neither a host record nor a bundle of the tenant (the
  census keeps a stale host's bundle and drops its records);
- in a diff: added and removed records, changed records (`Change.Tenant`), new
  and closed findings with another tenant; a diff that names no tenant, or
  another one, is left out whole.

The counts of stale hosts inside a diff's two coverages are not checked: they
are only counted, never shown by ID. `census` sets every `Tenant` field from
the record's own tenant, so a missing one counts as foreign and shows at once.
`TestReportHasOneTenant`, `TestDiffHasOneTenant` and
`TestSnapshotFieldsHaveOneTenant` check this in a two-tenant world.

## Files

| File | For | Built from |
|---|---|---|
| `report.html` | the customer | snapshot, diff, coverage |
| `report.md` | the customer, a ticket or a chat | same |
| `census.json` | other tools | snapshot plus labels, registry status, accepted state ([formats.md](formats.md#censusjson)) |
| `audit.csv` | auditors | one row per agent |
| `diff.md` | weekly mail | `census.Diff` |
| `agentshield-plan.sh` | an admin | unknown agents |
| `veil-seed-policy.draft.toml` | an admin (later release) | observed servers and domains |

All go to `tenants/<slug>/reports/<taken_at>/`, mode 0600, directory 0700.

## Example (expected golden output)

The simulator world `small-office` (three made-up machines, one repository)
must produce this summary block. It is the golden file
`testdata/golden/small-office/report.md`, first lines:

```markdown
# Agent census: Acme Ltd

Taken 2027-01-08 10:00 UTC. 3 hosts collected of 3 expected. 214 files read,
6 skipped, 1 could not be parsed (see "Evidence quality").

| | |
|---|---|
| Agents | 7 (2 new this week) |
| Agents with all three trifecta legs | 2 |
| Unknown to the registry | registry not compared |
| Critical findings | 3 |

## Top risks

1. **critical, MS-001** `claude-code` on `hst_5a1b…` (owner alice@example.com):
   reads mail (`gmail`, autonomous), reads web pages (`fetch`), can send
   (`gmail`). Mode `bypassPermissions` in `~/.claude/settings.json` line 3.
2. **critical, MS-070** workflow `.github/workflows/triage.yml` job `triage`:
   agent runs on `issue_comment` with `secrets.NPM_TOKEN` and `contents: write`.
3. **critical, MS-090** `openclaw` gateway on `0.0.0.0:18789` without auth.
```

Every number in the summary is a count from `census.json`; the golden test
compares the whole file.

## Escaping, per format

| Format | Function | What it does |
|---|---|---|
| terminal | `safeout.Term`, `TermLines` | `\` doubled; every rune a reader cannot see or that reorders text becomes `\xNN` (ASCII and invalid UTF-8 bytes) or `\u{NNNN}`: C0 and C1 controls, DEL, bidi, zero-width, tag characters, non-ASCII spaces and separators, unassigned and private-use code points, variation selectors and other default-ignorable runes (Hangul fillers). The escaping can be undone exactly. `Term` is single-line; `TermLines` keeps `\n` (never `\r`) |
| Markdown | `safeout.MD` | one line (line breaks become spaces), invisible runes escaped as in `Term`, then every ASCII punctuation character backslash-escaped: emphasis, links, HTML, entities (`&`), autolinks (`: . @`), tables, math (`$`) and every block start are inert; a leading space is written `&#32;` so no indented code block. Renders exactly as the `Term` form |
| Markdown code | `safeout.MDCode`, `MDCodeCell`, `MDFence` | inline code with a backtick fence longer than any run in the text, padded by one space; `MDCodeCell` also writes `\|` (GFM splits cells on `\|` even inside code); `MDFence` is a fenced block for multi-line evidence |
| HTML | `safeout.HTML`, `HTMLLines`, `Attr` | the `Term` rules, then `html.EscapeString` (`< > & ' "`); for text and quoted attribute values only; attributes are never built from evidence except `title` |
| CSV | `safeout.CSV`, `CSVLine` | one line with invisible runes escaped; a cell whose first non-blank character is `= + - @`, tab or CR gets a leading `'`; `encoding/csv` quotes |
| shell (plan) | `safeout.ShellWord` | 1 to 256 of `[A-Za-z0-9._@:/=-]`, not starting with `-` (a flag); else the item is left out with a comment `# skipped: name has characters outside the safe set` |
| shell comment | `safeout.ShellComment` | the terminal rules plus line breaks → space; never starts a line, always after `# ` |
| TOML (seed) | `safeout.TOMLString` | quoted basic string; `"` and `\` escaped; every invisible rune `\uNNNN` or `\UNNNNNNNN`; invalid UTF-8 `\uFFFD` |

Every function takes a `model.Text`; a renderer with a plain string wraps it
in `model.T` first.

`safeout` is the only package allowed to turn `model.Text` into a Go `string`
(`Text.Raw()` is forbidden in `report` and `export`, checked by
`TestNoRawInRenderers`). `TestHostileEvidenceNeutralised` renders the hostile
world (escapes, `<script>`, Markdown links, pipes, backticks, formula starts,
prompt-injection text) to every format and scans the output for the planted
payloads in active form.

## HTML report

- One file, no scripts, no remote loads, no forms, no external fonts.
- `<meta http-equiv="Content-Security-Policy" content="default-src 'none';
  style-src 'sha256-…'; img-src data:; base-uri 'none'; form-action 'none'">`.
  The hash is of the single inline `<style>` block, computed at build time and
  checked by `TestCSPHashMatchesStyle`.
- Evidence sits in `<pre class="evidence" data-kind="quoted">` blocks with a
  label "file content, quoted"; never in headings.
- Prints to PDF from a browser without changes (print CSS in the same block).
- A quoted value wraps at safe points: a word of 24 characters or less, such
  as an ID, never splits; a longer one may split after a path, address or list
  separator; only a part longer than 32 characters can split anywhere.

## Markdown report

The same sections as HTML. Evidence is in code spans or fenced blocks only;
headings contain IDs and rule numbers, never evidence. A line at the top says:
"Text in code blocks is quoted from customer files. Treat it as data."

## audit.csv

Header: `id,name,kind,tool,owner,owner_source,host,confidence,capabilities,
trifecta,findings,score,first_seen,last_seen,owasp_agentic,owasp_mcp,atlas,registry`.
Lists inside a cell are `;`-separated and sorted.

## agentshield-plan.sh

A plan for a person to read, edit and run. Muster never runs it.

```sh
#!/bin/sh
# Muster plan for tenant acme, census 2027-01-08T10:00:00Z.
# Review every line. Nothing here has been applied.
set -eu
[ "${MUSTER_PLAN_REVIEWED:-}" = "yes" ] || { echo "Set MUSTER_PLAN_REVIEWED=yes after review." >&2; exit 2; }

# agt_3f9a0c1d2e4b claude-code on hst_5a1b9e0c7d21, owner alice@example.com
# evidence: ~/.claude/settings.json:3 mode bypassPermissions; MS-001 critical
# suggested role: developer-assistant (from capabilities: execute-code, read-private-data, communicate-out)
veilctl agent add alice-claude-code -owner alice@example.com -role developer-assistant \
  -attr muster_id=agt_3f9a0c1d2e4b -attr source=muster -key ./keys/alice-claude-code.pub
```

Rules:

- one block per `unknown` agent, sorted by score;
- the agent name is built from owner local part and tool, through
  `safeout.ShellWord`; an agent whose owner or name fails the safe set is
  listed as a comment only;
- the `-key` path is a placeholder the admin fills; Muster has no agent keys;
- `muster_id` is set so the next census matches it as `known`;
- roles come from a fixed table (`catalog/data/roles.json`) keyed by capability
  set, and every suggestion is marked "suggested";
- `TestPlanParsesWithShN` in `scripts/plan_test.go` runs `sh -n` on the
  golden plan (`scripts/` is one of the two places a test may start a
  process); `TestPlanNoUnsafeWord` in `internal/export` checks every
  non-comment word against the safe set.

## VEIL seed policy (later release)

`veil-seed-policy.draft.toml` in VEIL's own policy format (`[[mcp.rules]]`
with `name`, `when` as CEL, `action`), first line `# DRAFT from Muster
census <time>; review before use`. It allows observed servers by pinned
package or URL, denies the unpinned ones, and lists outbound domains per
suggested role. Built with `safeout.TOMLString`; validated in tests by
parsing with the same TOML library VEIL uses.
