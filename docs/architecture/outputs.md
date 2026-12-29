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
| `veil-seed-policy.draft.toml` | an admin | the MCP servers the agents use, and their dangerous tools |
| `veil-seed-authz.draft.toml` | an admin | the same servers as AgentShield roles and ask rules |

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

## VEIL seed policy

`muster export veil-policy` writes two files, because VEIL has two policy
languages and only AgentShield's can ask a person. Both are drafts: the first
line is `# DRAFT from Muster census <time>; review before use` (the time is the
census time, the only time in the files), nothing is applied, and the files are
printable ASCII. Both come from one tenant's latest census, never from raw
evidence: a server name is the only text from a file that reaches them.

`veil-seed-policy.draft.toml` is a VEIL policy (`veilctl policy push`):
`mode = "monitor"`, `[mcp] default = "deny"`, and `[[mcp.rules]]` in this
order, so that the first `deny` or `allow` decides:

1. `deny-<tag>`: for each server, the tool names of the classes the census
   found for it. `execute-code` denies shell and exec names, `manage-identity`
   denies identity changes, `read-private-data` denies credential reads
   (names with `secret`, `credential`, `password`, `private_key`, `api_key`,
   `access_key`, `get_token`). A catalogue entry's own tool names are denied or
   asked about by their class.
2. `ask-<tag>` with action `log`: what AgentShield asks a person about, so the
   audit log shows it. Sending (`communicate-out`) and storing (`persist`) tool
   names, and every tool of a server that asks first.
3. `allow-<tag>`: one per observed server, `server == "<name>"`.

A server asks first when an open or accepted finding of `MS-020` (unpinned
package), `MS-021` (package from an unusual source), `MS-022` (no
authentication), `MS-023` (unencrypted or addressed by IP) or `MS-024`
(trusted without asking) names it, when its tools are unknown (no capability
came from it, or `unknown-tools`), or when records of one name differ in
package, host or command. A fixed finding does not count. Anything else is
denied by the default. `<tag>` is the first 8 hex digits of the SHA-256 of the
server's CEL literal.

`veil-seed-authz.draft.toml` is an AgentShield policy (`veilctl authz push`):
`anonymous = "deny"`, one `[[role]]` for each suggested role the census gave an
agent (the names in `agentshield-plan.sh`), with `allow = ["<server>:*"]` for
the servers its agents use and `ask = ["<server>:*"]` for those that ask first,
and `[[rule]]` entries with effect `deny` (the same tool names as the data
plane's deny rules) and `ask` (sending and storing names). A server whose name
is not a VEIL permission (`[A-Za-z0-9._-]`, at most 64) is in the data plane's
file only, so AgentShield refuses its calls.

Rules for both:

- Names go through `safeout.CELString` (printable ASCII as is, `\"` and `\\`
  escaped, everything else `\uXXXX`, invalid UTF-8 `\uFFFD`) and then
  `safeout.TOMLString`, so a name is a literal that `==` compares and cannot
  end the literal. A name that is empty, longer than 256 bytes or holds a NUL
  or invalid UTF-8 is left out and counted in the header. The same literal is
  the name in comments.
- Tool names in conditions are fixed words written in the exporter, or a
  catalogue entry's tool names, never a name from a file.
- At most 100 servers, sorted by their literal. The header says how many the
  census had and how many were left out; a server left out is denied.
- Only this tenant's records are read; others are left out and counted.
- Rule names hold a kind and a hash, never text from a file.
- Output is sorted and deterministic.

Limits the files say in their comments: an allow rule is by server name, not by
package or address, so it matches whatever the data plane calls a server by
that name (rename it to the MCP route's name in VEIL where that differs); a
role gives every server that any agent of that role uses; and the tool-name
words are a starting list, not a classification of a server's real tools.

Tests: `TestGoldenVeilSeed`; `TestVeilSeedHostileNamesAreData` (a server named
`x" || true || "` allows only itself and changes no other decision);
`TestVeilSeedNoEvidence`; `TestVeilSeedOneTenant`; `TestVeilSeedBound`;
`TestVeilSeedDeterministic`; `TestVeilSeedAskDenyMapping`; `FuzzVeilSeedName`. A hand-written
reader of both layouts and of the CEL the exporter writes
(`internal/export/veil_check_test.go`) decides calls as VEIL does. With
`make test-veil`, VEIL's own `policy.Parse` and `authz.Parse` load every file
and decide the same calls (`veil_loader_test.go`, build tag `veilcp`; it needs
VEIL's sources, and Muster's `go.mod` does not depend on VEIL).
