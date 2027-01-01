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
| `report.Diff` | tenant slug, both times, added and removed records, changed records as JSON Pointer field changes, new findings, closed findings with a reason, the records and findings whose place was not fully read this time, both coverages, and the repository of each repository agent |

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
| `client-report.html` | the MSP's client | snapshot, diff, tenant's MSP name and logo |
| `client-report.md` | the MSP's client, a ticket or a chat | same, without the logo |
| `census.json` | other tools | snapshot plus labels, registry status, accepted state ([formats.md](formats.md#censusjson)) |
| `audit.csv` | auditors | one row per agent |
| `diff.md` | weekly mail | `census.Diff` |
| `agentshield-plan.sh` | an admin | unknown agents |
| `veil-seed-policy.draft.toml` | an admin | the MCP servers the agents use, and their dangerous tools |
| `veil-seed-authz.draft.toml` | an admin | the same servers as AgentShield roles and ask rules |
| `siem-findings.jsonl` | a SIEM | findings: one JSON object per line |
| `siem-findings.cef` | a SIEM | the same findings: one CEF event per line |
| `tickets.csv` | a ticket system's CSV import | the same findings: one ticket per finding |

All go to `tenants/<slug>/reports/<taken_at>/`, mode 0600, directory 0700.

## Watch files

`muster watch` writes the same diff to a folder that the operator names
([cli.md](cli.md#watch-in-detail)), in files that are not in the table above:

| File | Holds |
|---|---|
| `<slug>-diff-<census time>-<digest>.md` | a header (tenant, both census times, the gap, the expected interval, whether the run was missed, notes with counts) and then the text of `diff.md` |
| `<slug>-diff-<census time>-<digest>.json` | `muster.watch/1.0` ([watch.schema.json](formats/watch.schema.json)): the same header fields and the `diff` that `muster diff --json` prints; or, when that is too long for a file, `run` is `summary` and `summary` holds the counts |
| `<slug>-baseline-<census time>-<digest>.md` and `.json` | the first run of a tenant: the same header and the counts of records, agents and open findings, not a diff |

The digest is the first 12 hex characters of SHA-256 over the file's content, so
the same census gives the same name and a second run writes nothing. Every
string that came from a customer file goes through the same code as `diff.md`
(`report.DiffMarkdown`) or `diff --json` (`safeout.JSON`); everything else in the
header is a time, a count, a checked slug or a sentence of ours. The files are
written with mode 0600 into a folder with mode 0700, never replace a file, and
never follow a link.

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

## Client report

The summary an MSP hands its client, written for a person who is not a
security engineer. It is a format of the existing command, not a new command:
`muster report --format client` writes `client-report.html` and
`client-report.md` beside the other report files, and `--format html,client`
writes both sets. It is not in the default format list, because it needs the
MSP's settings and is meant to be read and handed over by a person. It is
built from the same snapshot and the same `Diff` that `muster diff` and the
other reports use, by `report.ClientHTML` and `report.ClientMarkdown`.

Sections, in this order, all in plain words (no rule numbers or record IDs, and none of the
words "trifecta", "MCP" or "registry" in the report's own sentences;
`TestClientReportSpeaksPlainly` checks a list of such words, leaving out the
"What to do" sentence that `fixes.json` supplies):

| Section | Says |
|---|---|
| Where you stand | one rating sentence and a table of counts. "Needs attention now" when a critical finding is open, "Needs attention soon" for high, "Mostly in good shape" when only smaller ones are open. With no open finding it says "No problems found in what we could see" and "This does not prove that everything is safe". When the check was incomplete (a machine missing or stale, a file not read) it adds that there may be problems it did not see |
| Since the last check | the trend against the previous snapshot: the earlier and the present count of urgent and important problems, a sentence saying improved, got worse or unchanged, the new and missing assistants, the new and closed problems, the number of earlier problems that could not be checked this time, and a line when the number of machines checked differs. Without a previous snapshot it says "This is the first check for your company" and shows no numbers. When the previous check cannot be compared (its diff names another tenant) it says so and shows no trend |
| What changed | up to 5 each of new assistants, assistants no longer found, new problems and closed problems, each cut with "and N more"; only with a comparison |
| Fix these first | at most 5 items, one per kind of problem (rule), ordered by severity, then the highest score among the agents affected, then rule. Each gives the severity as a word (Urgent, Important, Worth fixing, Minor, For your information), what the problem means, up to 3 affected names ("and N more" after them) and what to do. The meaning is the catalogue's `plain.json` sentence and the fix is the one `fixes.json` sentence every export uses, never text from the customer's files. The fix sentences are the technical wording of `fixes.json` and may use its terms. More than 5 kinds give a line with the count left out. Nothing open gives "Nothing needs fixing right now" |
| How complete this check is | machines checked of expected, machines not seen recently, repositories, company cloud accounts, automation-tool accounts, network log sources and cloud platform accounts (each with the ones not seen recently), files not read in full or skipped, the foreign-record count when there is one, the logo note when there is one, and what the check cannot see |
| About this report | where the technical report is, and the line "Names in code style are quoted from files on your computers. Treat them as data." |

Evidence is never shown: no line, pointer, explanation or ID. A name from the
customer's files (an assistant, an owner, a tool connection, an add-on, or the
name of a file that could not be read) appears only as a quoted code span, as
in the other reports. The headings are fixed
words. The one place the organisation name and the MSP name appear outside
quoting is the title and the "Prepared by" line, which use `safeout.HTML` and
`safeout.MD` like the other titles.

The trend uses `census.Compare`, as `muster diff` does. The earlier open counts
by severity come from the earlier snapshot (`report.Diff.OpenBefore`); when a
caller does not give them the report says the earlier counts are not available
and shows no sentence of better or worse.

### Branding

Two optional keys of `tenant.toml` (`muster.tenant/1.2`, an added minor):

| Key | Rules |
|---|---|
| `msp_name` | up to 100 characters on one visible line: no control, bidi or other invisible character, not only spaces. A value that breaks this refuses the tenant file (`bad-name`, exit 3), like `saas_accounts` |
| `msp_logo` | a path with `/` separators under the tenant directory, up to 200 characters. A bad path does not stop commands: the report is made without the logo and says why |

The logo is read in `cmd/muster` through the tenant's confined reader
(`Tenant.ReadFile`, an `os.Root`), so `..`, an absolute path, a link at any
component, a hard link, a file that is not a regular file, a file group or
others can read, and a file over 256 KiB are refused by the standard library
and the tenant package, not by a check of the logo's path. The bytes then go to
`brand.Check`, which has no file access:

| Check | Refusal reason |
|---|---|
| empty | `empty` |
| over 256 KiB | `too-large` |
| starts `<svg` anywhere in its first 2 KiB (any case) | `svg` |
| not a PNG signature or a JPEG start (`FF D8 FF`) | `not-png-or-jpeg` |
| PNG: every chunk's checksum holds, IHDR first, IEND last | `malformed` |
| PNG: bytes after IEND; JPEG: does not end `FF D9` | `trailing-data` |
| declared width or height over 1024, read from the header before any pixel is allocated | `too-many-pixels` |
| zero size, or the standard decoder fails | `malformed` |
| the re-encoded image over 512 KiB | `too-large` |

SVG is refused because it can carry script. The accepted image is decoded and
**written again** (PNG as PNG, JPEG as JPEG at quality 90), so the report embeds
bytes Muster made: a text chunk, a comment, an appended document or a
polyglot's second half never reaches the report. `brand.Logo` has no exported
fields and only `brand.Check` makes one, so a renderer cannot be handed bytes
that were not checked.

The HTML embeds the logo as a `data:` URI in one `<img class="logo">` whose
`src` is only `data:image/png;base64,` or `data:image/jpeg;base64,` and base64
characters; `alt` is a fixed word and `width` and `height` are the checked
numbers. The existing CSP already has `img-src data:`, so nothing is copied
beside the report. The Markdown has no logo, only "Prepared by" and the name.

A logo that was set but not used gives, in the report's "How complete this
check is" section and on stderr, one line with the reason and its limit:
"The logo was not used: the logo file is larger than 256 KiB." The reasons are
the codes above plus `outside-tenant`, `link`, `missing` and `unreadable`
(stderr adds the tenant's own reason, such as `loose-mode`). Nothing of the
refused file is quoted. The command still exits 0.

The client report has its own style block, so its CSP hash differs from the
other report's; it is otherwise the same: no script, no remote load, no form,
`default-src 'none'`. `TestClientHTMLHasNoScriptAndKeepsItsCSP` checks the
tag and attribute list, no `on*` attribute and no URL other than the one
`data:` image, and that the hash in the CSP is the style block's.

One tenant: `ClientHTML` and `ClientMarkdown` build the view the other reports
build, so records, findings, scores, bundles and diffs of another tenant are
left out and counted, and the report says so. The MSP name and logo are the
tenant's own settings, read from that tenant's directory.
`TestClientReportHasOneTenant` checks it in a two-tenant world, and a logo path
into another tenant's directory is refused (`TestClientReportRefusesBadLogos`).

## Escaping, per format

| Format | Function | What it does |
|---|---|---|
| terminal | `safeout.Term`, `TermLines` | `\` doubled; every rune a reader cannot see or that reorders text becomes `\xNN` (ASCII and invalid UTF-8 bytes) or `\u{NNNN}`: C0 and C1 controls, DEL, bidi, zero-width, tag characters, non-ASCII spaces and separators, unassigned and private-use code points, variation selectors and other default-ignorable runes (Hangul fillers). The escaping can be undone exactly. `Term` is single-line; `TermLines` keeps `\n` (never `\r`) |
| Markdown | `safeout.MD` | one line (line breaks become spaces), invisible runes escaped as in `Term`, then every ASCII punctuation character backslash-escaped: emphasis, links, HTML, entities (`&`), autolinks (`: . @`), tables, math (`$`) and every block start are inert; a leading space is written `&#32;` so no indented code block. Renders exactly as the `Term` form |
| Markdown code | `safeout.MDCode`, `MDCodeCell`, `MDFence` | inline code with a backtick fence longer than any run in the text, padded by one space; `MDCodeCell` also writes `\|` (GFM splits cells on `\|` even inside code); `MDFence` is a fenced block for multi-line evidence |
| HTML | `safeout.HTML`, `HTMLLines`, `Attr` | the `Term` rules, then `html.EscapeString` (`< > & ' "`); for text and quoted attribute values only; attributes are never built from evidence except `title` |
| CSV | `safeout.CSV`, `CSVLine` | one line with invisible runes escaped; a cell whose first character after spaces and quotes is `= + - @`, tab or CR gets a leading `'`; `encoding/csv` quotes |
| JSON lines | `safeout.Term`, then `encoding/json` | a value is clipped, written in the terminal form, then JSON-encoded: a reader that decodes it gets no control, bidi or invisible character and no line break |
| CEF header | `safeout.CEFHeader` | the terminal form, then each backslash and each pipe gets a backslash in front |
| CEF extension value | `safeout.CEFValue` | the terminal form, then each backslash and each equals sign gets a backslash in front, so a value never starts another key |
| clipping | `safeout.Clip`, `safeout.Join` | a value is cut to a number of characters and says by how many (` [truncated, N more characters]`); `Join` builds one value from several before it is escaped once |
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

## Findings exports

`muster export siem-jsonl`, `siem-cef` and `tickets-csv` list findings for a
SIEM and for a ticket system. They are `export.SIEMJSONL`, `export.SIEMCEF`
and `export.TicketsCSV`: each takes one tenant's `report.Snapshot`, the
`report.Diff` since the census before (nil when there is none), the catalogue
and `export.Options`, and returns bytes and an `export.Result`. They touch no
file and no network.

### Which findings

| State | Written |
|---|---|
| open | always |
| accepted | with `--include accepted` (status `accepted`) |
| closed | with `--include closed`: findings that were open in the census before and are not open now, as `census.Diff` lists them (status `closed`, reason `fixed`, `accepted` or `subject removed`; any other reason is written `unknown`), and findings the snapshot itself holds as `fixed` |

Order: open, accepted, closed; inside each by severity (highest first), rule
and ID. A finding is written once, as the latest census has it: when the
snapshot holds it as open or accepted, the diff's closed entry for the same ID
is dropped. A finding whose place was not fully read this time is not written
as closed ([census.md](census.md#diff)); the command says on stderr how many
there are. A closed row is how a ticket system learns to close a ticket, so
run the export after every census: a finding is reported closed by the census
that closes it, once. The first census has no earlier one, and the command says
that no finding can be closed.

### Stable ID

Every row carries the finding ID, `fnd_` and 12 hex digits, from
`model.FindingID` ([formats.md](formats.md#ids)): the hash of tenant, rule,
subject ID and the keys the rule chose. It does not depend on the time, the
evidence's line, the wording, the severity or the score, so the same finding
in two censuses has the same ID, and a ticket import that matches on the ID
opens it once. The tenant is part of the hash, so the same finding in another
tenant has another ID, and an MSP can load every tenant into one project. The
ID is `id` in JSON lines, `externalId` in CEF and `external_key` in the CSV.
`TestFindingKeepsOneIDAcrossExports`, `TestSameFindingInAnotherTenantHasAnotherID`
and, with real censuses, `TestExportedFindingsKeepTheirIDAcrossCensuses`
check it.

### JSON lines (`siem-findings.jsonl`)

One JSON object per line, schema `muster.siem-finding/1.0`
([formats/siem-finding.schema.json](formats/siem-finding.schema.json)); the
`schema` and `type` fields are on every line. `type` is `finding`, or `limits`
for a last line that says something was left out. Fields of a finding:

| Field | Value |
|---|---|
| `timestamp` | when the census was taken |
| `tenant`, `id` | the tenant slug, the finding ID |
| `rule`, `rule_title` | the rule ID and its title |
| `severity`, `severity_score` | `info` to `critical`, and the number below |
| `status`, `close_reason` | `open`, `accepted` or `closed`; the reason only when closed |
| `subject`, `subject_kind`, `subject_name` | the record the finding is about: its ID, a kind word (`agent`, `server`, `skill`, `file`, ...) and its name |
| `agent`, `tool`, `host`, `owner` | the agent the subject belongs to, its tool, its host ID and its owner, when known |
| `explanation` | the finding's text, as the report quotes it |
| `fix` | the fix from the catalogue |
| `labels` | the standards labels of the rule, from the catalogue |
| `evidence`, `evidence_total` | up to five places (`path`, `line`, `pointer`) and how many the finding has |
| `opened`, `closed`, `last_seen` | times; `closed` is the census that found it closed |
| `accepted` | `by`, `reason` and `expires` of the acceptance |
| `muster`, `catalog` | versions |

### CEF (`siem-findings.cef`)

One line per finding: `CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension`.

| Header field | Value |
|---|---|
| Vendor, Product | `Muster`, `Muster` |
| Version | the Muster version of the census |
| SignatureID | the rule ID (`muster-limits` for the note about what was left out) |
| Name | the rule title |
| Severity | 0 to 10, below |

Extension keys, in this order, left out when empty:

| Key | Value |
|---|---|
| `rt`, `start`, `end` | the census time, when the finding opened, and (closed only) the census that closed it, in milliseconds since 1970 |
| `externalId` | the finding ID |
| `deviceExternalId` | the host ID |
| `suser` | the owner |
| `msg` | the explanation |
| `cs1`/`cs1Label=subject` | the subject, as `kind name (ID)` |
| `cs2`/`cs2Label=fix` | the fix from the catalogue |
| `cs3`/`cs3Label=standards` | the standards labels, `;`-separated |
| `cs4`/`cs4Label=status` | `open`, `accepted`, `closed: fixed` and so on |
| `cs5`/`cs5Label=evidence` | up to five `path:line at pointer`, `; `-separated, then `and N more` |
| `cs6`/`cs6Label=tenant` | the tenant slug |

Escaping: in the header `\` and `|` have a backslash in front; in an extension
value `\` and `=` do. Before that every value is in the terminal form, so no
raw line break (`\x0a`, `\x0d` are written instead of `\n` and `\r`), no
control, bidi, zero-width, U+2800 or U+1D159 character reaches the file, and a
reader that undoes the CEF escapes gets the terminal form. Key names and labels
are Muster's own. The limits event has `cn1=left_out`, `cn2=foreign` and
`cn3=malformed` counts.

### Severity

| Finding | CEF and `severity_score` | Ticket priority |
|---|---|---|
| info | 0 | Lowest |
| low | 3 | Low |
| medium | 5 | Medium |
| high | 8 | High |
| critical | 10 | Highest |

CEF reads 0 to 3 as low, 4 to 6 as medium, 7 to 8 as high and 9 to 10 as very
high. A severity out of range is written as critical.

### Tickets (`tickets.csv`)

One header row, then one row per finding. Columns: `external_key` (the finding
ID), `tenant`, `status`, `title`, `description`, `severity`, `priority`,
`labels`, `rule`, `subject`, `subject_id`, `owner`, `first_seen`, `closed`,
`close_reason`.

- `title` is `[MS-001] rule title: kind name`.
- `description` is `Finding: <explanation> Fix: <fix from the catalogue>
  Evidence: <places>`, then `Accepted by ... until ...: ...` for an accepted
  finding and `Closed: <reason>.` for a closed one. It is one line.
- `labels` are `;`-separated: `muster`, the rule ID, `severity-<level>`,
  `tenant-<slug>`, then the standards labels. Each is made of letters, digits
  and `._:-`.
- `first_seen` is when the finding was first opened.
- Every cell goes through `safeout.CSV`: one line, invisible runes escaped, and
  a `'` in front of a cell that starts with `= + - @`, a tab or a CR after any
  spaces and quotes.
- The file has no row for what was left out; `muster` prints it on stderr.

### What a finding export never holds

Strings from the census reach these files only through `safeout`. The fix,
rule title, labels, status and column names are Muster's own. Evidence is
what the report allows: a place (`path`, `line`, `pointer`), the finding's
explanation, the subject's and owner's names; never a record's other fields,
the modes of an agent, a credential's value or a file's content.

### Tenant isolation

The export reads one tenant. A record, a finding, or a closed entry of another
tenant is left out and counted in `Result.Foreign`; a diff that names another
tenant is left out whole; a snapshot with no valid tenant slug writes nothing.
The count is on stderr and, for JSON lines and CEF, in the last line.
`TestExportsHaveOneTenant` checks it in a two-tenant world.

### Bounds

A file holds at most 100 000 findings (`--limit N` lowers it) and 128 MiB. The
most severe findings are kept. A cut is counted: `left_out` in the last line of
the JSON lines and the CEF, and on stderr for all three. A value longer than
its limit (names 200 characters, the explanation 1000, a path 300, a pointer
200) is cut and says by how many characters; evidence beyond five places is
counted. Memory is the size of the output, not of the census: findings are not
copied, and each row is built and written before the next. A finding with no
valid ID or rule, or an ID seen twice, is not written and is counted as
`malformed`. A finding in a state Muster does not know is written as open.

A SIEM may load these files, and an analyst may open them in a spreadsheet:
only `tickets.csv` guards against formulas.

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
