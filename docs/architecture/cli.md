# Command line

One binary, `muster`. `cmd/muster` parses flags with the standard `flag`
package (one `FlagSet` per command), opens the tenant through `internal/tenant`,
calls the pure packages, and writes through `internal/store`. Nothing else in
the program reads flags, the environment or the clock.

## Commands

| Command | Does | Reads | Writes |
|---|---|---|---|
| `muster collect [--key FILE] [--seal-to FILE --sign-key FILE] [--out DIR] [--home DIR]… [--projects DIR]… [--processes FILE] [--list]` | scan this machine, write one bundle, sealed when both key files are given | allowlisted files under the homes, and the process list that `--processes` names ([collectors.md](collectors.md#process-list)) | `DIR/<tenant>-<hostname>-<time>.muster.tgz` (`.muster.sealed` when sealed) and `.sha256` |
| `muster scan` | `collect` then `census` on the same machine, for a first look | as above | a one-off tenant `local` under `$MUSTER_HOME` |
| `muster repo PATH [--authors FILE]` | scan a checkout for agent workflows and frameworks | files under PATH (no `.git` internals) | a repo bundle in the tenant |
| `muster verify BUNDLE` | check digests and limits; print the manifest summary; for a sealed bundle, check its structure and print its header (the tenant's keys are needed to check the signature, so `import` does that) | the bundle and its `.sha256` | nothing |
| `muster import BUNDLE…` | verify, run the structural pass, copy into the tenant | bundles | `bundles/<host>/` |
| `muster census` | read the newest bundle of each host, analyse, write a snapshot | `bundles/`, `accepted.toml`, latest snapshot | `snapshots/` |
| `muster diff [OLD] [NEW]` | compare two snapshots (default: the last two) | snapshots | stdout or `--out` |
| `muster report [--format html,md,json,csv,client]` | render the latest snapshot; `client` writes the client report | snapshot, previous snapshot, `tenant.toml`, the logo | `reports/<time>/` |
| `muster export agentshield-plan` | write the plan | snapshot | `reports/<time>/agentshield-plan.sh` |
| `muster export veil-policy` | write a starting VEIL policy: data plane rules and AgentShield roles | snapshot | `reports/<time>/veil-seed-policy.draft.toml`, `veil-seed-authz.draft.toml` |
| `muster export siem-jsonl\|siem-cef\|tickets-csv [--include accepted,closed] [--limit N]` | write the findings for a SIEM or a ticket system ([outputs.md](outputs.md#findings-exports)) | the latest snapshot, and the one before it with `--include closed` | `reports/<time>/siem-findings.jsonl`, `siem-findings.cef` or `tickets.csv` |
| `muster watch --out DIR [--expect-every DURATION] [--format md,json] [--collect] [--inbox DIR] [BUNDLE…]` | one scheduled run: import what is given, take a census, write what changed to DIR ([Watch, in detail](#watch-in-detail)) | what `import` and `scan` read, `--inbox`, the latest snapshot | `snapshots/`, `watch/lock`, and `DIR/<tenant>-diff-<time>-<digest>.md` or `.json` (`baseline` for the first run) |
| `muster registry FILE` | load an AgentShield agent list | the file | `registry.json` |
| `muster accept RULE SUBJECT --reason TEXT --by EMAIL --days N` | add an acceptance | `accepted.toml` | `accepted.toml` (rewritten through a temp file and rename) |
| `muster tenant init SLUG --name NAME` | create a tenant | — | `tenants/<slug>/`, new key |
| `muster tenant kit [--signed] [--out DIR]` | build the collection kit; with `--signed`, also the tenant's recipient public key and a new signing key for sealed bundles | tenant key, release binaries next to `muster` | `kit-<slug>-<time>/`, and with `--signed` the tenant's recipient key and the signing key's public half |
| `muster tenant rotate-key` | new key; old key kept as `collection.key.<keyid>` for reading old bundles; the same for the recipient key of sealed bundles, and the kit signing keys are retired | keys | keys, `rotations.log` |
| `muster msp [--format table\|json\|md \| --json]` | one summary per tenant, for an MSP ([tenant-and-msp.md](tenant-and-msp.md)) | every tenant's latest two snapshots and `tenant.toml` | stdout |
| `muster rules [ID]` | list rules with conditions and labels | built-in catalogue | stdout |
| `muster sim WORLD --out DIR` | write a synthetic world | — | DIR |
| `muster eval WORLD [--out FILE]` | run the whole pipeline on a world and print metrics against truth | built-in world | stdout, or FILE with `--out` |
| `muster version` | version, commit, date, catalogue and collector versions (`muster --version` prints the first three on one line) | — | stdout |

`muster import-cloud PROVIDER --account ID KIND=FILE... [--location PLACE]...
[--exported-at TIME] [--partial]` ([cloud.md](cloud.md)) reads an export of a
cloud account or cluster into a stored import.

Later releases add `muster net KIND FILE`,
`muster import-saas VENDOR --account ID KIND=FILE...` ([saas.md](saas.md)) and
`muster import-lowcode PLATFORM --account ID KIND=PATH... [--exported-at TIME] [--partial] [--complete] [--column FIELD=HEADER]...`
([lowcode.md](lowcode.md)).

Every command except `collect`, `scan`, `verify`, `msp`, `rules`, `sim`, `eval` and
`version` needs a tenant: `--tenant SLUG` or `MUSTER_TENANT`. With one tenant
only, it is used.

## Census, in detail

`census` takes the newest stored bundle of each host that it can use. A bundle is named on
stderr and left out when its digest is not the one recorded at import, when it
was collected more than a day ahead of the clock, or when it is older than what
the last snapshot holds for that host. The snapshot is still written and the
exit code is 3. With no usable bundle nothing is written.

Each file goes to the collector that claims its kind; a file none claims is
reported as not parsed (MS-900). Skipped entries and the collector's remarks
become MS-902, at most 1000 of each per bundle plus one note with the count of
the rest. A secret that import removed becomes MS-903.

`census` also takes the newest stored bundle of each repository, by the same
rules; a tenant with repositories and no host still gets a snapshot. The
summary line counts hosts and repositories apart.

The census also reads, when present, `weights.toml`, `owners.csv`,
`registry.json` and `registry-map.toml` from the tenant. If one of them cannot
be read as what it claims to be, nothing is written and the exit code is 3.
Columns of `owners.csv` that are ignored, and rows that need a look, are named
on stderr without quoting a cell.

`registry FILE` checks the export, and the map when there is one, before it
stores a copy of the export as `registry.json` and the time in
`registry.loaded`. That time is what `registry_stale_days` counts from.

## Scan, in detail

`scan` creates the tenant `local` when it is not there, collects the homes
with that tenant's collection key, imports the bundle and takes a census. The
bundle is kept only under the tenant. It prints the findings; the report is
`muster report --tenant local`. It does not look at `MUSTER_TENANT`.

## Failing on findings

`census`, `scan`, `repo` and `report` take `--fail-on LEVEL`, one of `info`,
`low`, `medium`, `high`, `critical` or `none` (the default). The exit code is 1
when an open finding is at or above the level; accepted and fixed findings do
not count. A refused input gives 3 even when findings would give 1.

## Diff, report and plan

`diff` takes snapshot names as `census` prints them; one name is compared with
the latest. It prints the weekly Markdown, or with `--json` the changes by
record ID, and `--out FILE` replaces FILE instead of printing. `report` writes
the formats asked for into `reports/<census time>/`, with `diff.md` beside
`report.md` once there is an earlier snapshot, and prints each path. `export
agentshield-plan` writes to the same directory. `--format client` adds
`client-report.html` and `client-report.md` ([outputs.md](outputs.md#client-report));
the default formats do not include it. A logo that cannot be used is named on
stderr (`logo not used: svg`) and the report is made without it. In `--json`
output invisible characters are written as `\uNNNN`.

`export siem-jsonl`, `siem-cef` and `tickets-csv` write the open findings of
the latest census; `--include accepted,closed` adds the accepted findings and
the ones the census closed since the one before. A finding whose place the
latest census did not fully read is not written as closed; its count is on
stderr. `--limit N` writes at most N findings (1 to 100 000). Whatever a limit or a check left out is
named on stderr with its count. The exit code is 0 when the file was written.

## Watch, in detail

`watch` is one run. The operator's scheduler (cron, launchd, a Windows task, a
systemd timer) starts it again; Muster never loops, sleeps, forks or schedules
itself, opens no network connection or port, and starts no process. A run does
these things in this order. A refusal in steps 1 to 3 and 6 to 8 ends the run
(nothing in step 4 happens after a refusal in step 1 to 3):

1. Takes the tenant's lock (`tenants/<slug>/watch/lock`). A run that finds it
   held ends with exit code 6 and does nothing else.
2. Opens the output folder `--out DIR`: it is made with mode 0700 when it is
   absent (its parent must exist). A link, a file, a folder that group or others
   can use, and a folder inside another tenant's data or inside this tenant's
   own data other than `reports/` are refused (exit code 3).
3. Refuses when the latest snapshot is dated after the clock of this machine.
4. Brings in what it is given. `--collect` collects this machine as `scan` does
   (the tenant's key, the default homes). `--inbox DIR` imports the bundle files
   (`.muster.tgz` and `.muster.sealed`) directly inside DIR, at most 1000 a run. Those whose name is not imported yet
   come first: one for each machine named in them before any machine gets a
   second. The machine that starts, and every other pick of a machine's own
   bundles, change with the time; the picks between are its newest. So bundles
   refused in every run do not hold the places. A name dated after this
   machine's clock comes last. A link, a folder or
   other file with a bundle's name is skipped and counted; a folder of more than
   100 000 entries is read only up to that point. Each cut is said on stderr and
   in the file, and leaving out a bundle that is not imported makes the exit code
   3. Each `BUNDLE` argument is imported as `import` does. A bundle that is
   refused, or that cannot be stored, makes the exit code 3 or 4, and the run
   goes on with the census. For a tenant that
   requires signed bundles, a plain bundle left in DIR is refused in every run,
   and so is an older bundle that was never imported: take them out. Nothing else is
   collected: a process list, other homes, SaaS and cloud exports are brought in
   with `collect` and the `import` commands first.
5. Takes the census as `census` does, but does not store it yet.
6. Compares it with the newest stored snapshot that sorts before it, and builds
   the file: a baseline when there is no such snapshot (the first run), else the
   header and the same changes that `diff` prints (`--format md`, the default), or
   `muster.watch/1.0` JSON (`--format json`). `--format md,json` writes both. When
   a file would be over 32 MiB it holds the header, the size and the counts of the
   changes instead of the list, and the exit code is 3. The census is still
   stored, so the next run has only its own changes to cover; `diff --out FILE`
   writes the whole list.
7. Writes each file once, under `<tenant>-diff-<census time>-<digest of the
   content>.<ext>` (`baseline` instead of `diff` for the first run). A file with
   that name and the same content is "nothing new" and is left alone; a file with
   that name and other content is refused; nothing is ever replaced. The file is
   written to a temporary name and linked into place, with mode 0600, so the
   folder must allow hard links.
8. Stores the snapshot. The file comes first so that a run that cannot write its
   file leaves the next run to cover the same changes.

`--expect-every DURATION` (1m to 8784h, such as `25h` or `90m`) says how often
the scheduler should run. When the time since the previous snapshot is longer, the
run is **missed**: stderr says so before anything is imported, so that no later
failure can hide it; the header of the file says so with both times, the
diff covers the whole gap (nothing is filled in), and the exit code is 5 when
nothing worse happened. Choose a value a little longer than the schedule. Without
`--expect-every` the header says that a missed run is not checked. A first run has
no gap.

The tenant is named with `--tenant` (or `MUSTER_TENANT`, or it is the only one);
one run reads and writes one tenant, and the file names carry its slug.

Exit codes of `watch` are those in the table below. Code 6 means the run did
nothing. A run that is both missed and refused (3) says both and exits 3; code 5
is given only when nothing worse happened.

## Accept

`accept` adds one `[[accept]]` table with today's date as `created` and N days
later as `expires`, and `severity` and `findings` (what it accepts) when the
latest census holds the finding; what is already in the file stays. An entry a census would
ignore (unknown rule, not a record ID, more days than `accept_max_days`) is a
usage error and nothing is written. A file that cannot be read is refused.

## Repo, in detail

`repo` reads the files the scanner knows, skips `.git`, `node_modules`,
`vendor` and virtual environments, and lists links without following them.
Every file is redacted with the tenant's collection key before it is scanned.
The redacted files and the authors of those files go into
`tenants/<slug>/repos/` as a bundle of kind `repo`; the remote and the commit
are left out, since `.git` is not read. A file too large for a bundle is
scanned but not stored, and every file not read is named on stderr.

The findings are printed with the most severe first, each with the subject that
`accept` takes. `weights.toml`, `owners.csv` and `accepted.toml` apply as in a
census. The next `census` takes the stored bundle, so the repository's agents
and findings are in the snapshot, the diff and the report. Repo-local agent
configs are only recorded as present. Instruction, rule and skill files are
scanned for hidden text ([collectors.md](collectors.md#repository-scan)).

## Sim and eval, in detail

A WORLD is one of the worlds in [testing.md](testing.md), built with seed 1.
`sim` wants DIR absent or empty. With `SOURCE_DATE_EPOCH` set, the files and
directories it writes carry that time; links keep their own.

`eval` writes the world into a temporary directory, runs every week of every
tenant through the code of `collect`, `import`, `census` and `repo` with a
`MUSTER_HOME` of its own, and removes the directory. It does not read this
machine's homes or `$MUSTER_HOME`. It prints the counts and whether the
thresholds are met, with up to 60 misses on stderr. The exit code is 0 when the
world was scored, whether or not the thresholds are met. One author wrote both
the detection rules and the worlds, and the output says so.

## Collect, in detail

```
muster collect --list           # print every path it would read, read nothing
muster collect                  # uses ./collect.key next to the binary if present
muster collect --key FILE       # key file from the kit; never a key on the command line
muster collect --processes FILE # also keep the process list you made, to show which agents ran
```

`collect` prints the paths before reading them (as the scripts do), writes the
bundle with mode 0600 and prints its path and SHA-256. It never sends
anything anywhere; it has no network code.

Without `--tenant` or `MUSTER_TENANT`, the tenant is taken from the kit
directory the key sits in (`kit-<slug>-<time>`), else `local`. `--list`
prints one line per path, `kind`, `scope`, `content` or `metadata`, and the
path; the scripts print the same lines for the same homes and projects.

`--seal-to FILE` and `--sign-key FILE` name the two files of a signed kit
(`bundle-recipient.pub`, `bundle-signing.key`); they are also found through
`MUSTER_SEAL_TO` and `MUSTER_SIGN_KEY` (paths, never keys) or next to the
binary. With both, `collect` writes `<tenant>-<host>-<time>.muster.sealed`, and
no plain bundle ([security.md](security.md#signed-and-encrypted-bundles)). With
only one, the exit code is 2; with a file it cannot use (a link, a loose mode on
the private key, a wrong kind of key, over 8 KiB), 3. It never falls back to a
plain bundle. Redaction is done before sealing.

`--processes FILE` names a process list that the operator made with `ps` or
PowerShell ([collectors.md](collectors.md#process-list) gives the format and the
limits). Muster never reads the process table itself and starts no process. The
file must be a regular file; a link, a folder or a missing file ends the command with
exit code 3 before anything is collected. The list goes into the bundle as one
redacted file, and what was cut is said on stderr. `--list` and `--processes` do
not go together (exit code 2). The collection scripts do not take the option.

## Import, in detail

`import` reads each bundle within the bundle limits, checks its `.sha256`
when present, checks its tenant and collection key id, and runs the
structural pass over every file. A bundle the pass does not change is stored
byte for byte. When the pass replaces a value, the stored copy is written
again: the file's `redactions.structural` count grows, `notes.txt` gains an
`MS-903 <path> line <n>` line and the digest of the bundle as sent, and the
command prints the `MS-903` warning. These lines share 4 MiB; where the paths
do not fit, the line is `MS-903 file <number> line <n>`, with the place of the
file in the manifest (from 1), so that each file keeps its own finding. A file holding a secret that cannot be
located keeps its manifest entry with empty content and a `skipped` entry
`dropped at import: …`. A property list that cannot be read is emptied the same
way, without `MS-903`. Census raises `MS-903` from those notes.

A sealed bundle (`.muster.sealed`) is verified and decrypted first, as
[security.md](security.md#signed-and-encrypted-bundles) lists, and then goes
through everything above as the plain bundle it holds; the stored copy is that
plain bundle, and the output line ends with `signed by <key id>`. A tenant with
`require_signed_bundles = true` refuses a plain bundle (`unsigned`), and takes
the bundles of one command in the order of their collection times. A sealed
bundle that fails verification is refused whether or not the tenant requires
signing. A tenant that does not require signing imports a plain bundle as it
always did.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | done; no finding at or above `--fail-on` (default: none, so always 0) |
| 1 | done; findings at or above `--fail-on LEVEL` (`info`…`critical`), for CI use |
| 2 | usage error (unknown flag, missing argument, no tenant) |
| 3 | input refused (bundle digest mismatch, limit exceeded, newer schema major, path outside the tenant, wrong tenant in the manifest, a sealed bundle that does not verify, an unsigned bundle where signing is required). The reason is the word after `refused:` on stderr |
| 4 | internal error (a bug; the message asks for a report with `muster version`) |
| 5 | `watch` only: the run was done, and the time since the last census is longer than `--expect-every` (a missed run) |
| 6 | `watch` only: another run of the tenant holds its lock; this one did nothing |

A collector problem is never an exit code: it is a note and an MS-9xx finding.

## Environment

| Variable | Meaning |
|---|---|
| `MUSTER_HOME` | root for tenants; default `~/.muster` (Windows `%LOCALAPPDATA%\muster`) |
| `MUSTER_TENANT` | default tenant slug |
| `MUSTER_COLLECT_KEY` | **path** to a collection key file (never the key itself) |
| `MUSTER_SEAL_TO`, `MUSTER_SIGN_KEY` | **paths** to the recipient public key and the kit signing key for a sealed bundle |
| `NO_COLOR` | no colour in terminal output |
| `SOURCE_DATE_EPOCH` | used by `sim` and tests only, through the injected clock |

## Output rules

- All terminal text goes through `safeout.Term`.
- Progress goes to stderr; results to stdout; `--json` on `diff`, `rules`,
  `verify` and `version` prints JSON instead.
- No colour when stdout is not a terminal or `NO_COLOR` is set.
- Error messages name the file and the rule that refused it, never file
  content.

## Tests

`cmd/muster` tests run each command against a temporary `MUSTER_HOME` with
the simulator's `small-office` world: exit codes per row above, golden stdout
for `rules`, `verify`, `diff --json`, and `TestCLINoKeyOnArgv` (no flag accepts
key bytes).
