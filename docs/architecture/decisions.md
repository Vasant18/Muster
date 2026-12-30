# Decisions

Each decision names the topic, what was chosen, the alternatives and why.
They bind the builders; changing one means editing this file in the same
commit as the code.

## Language and dependencies

**Chosen.** Go 1.27.4, module `github.com/Vasant18/muster`, everything under
`internal/` except `cmd/muster`. Standard library first. Three third-party
modules, all pinned in `go.mod` and vendored in release builds:

| Module | Version | Used for |
|---|---|---|
| `go.yaml.in/yaml/v3` | v3.0.4 | GitHub workflow files, Continue configs, skill front matter |
| `github.com/pelletier/go-toml/v2` | v2.4.3 | Codex `config.toml`, Muster's own TOML files |
| `github.com/Vasant18/krypt` | v0.1.1 | the signed and encrypted bundle: its `suite`, `kem`, `sign` and `stream` packages only |

**Why.** YAML and TOML are large grammars; writing our own readers for hostile
input invites the parser-differential bugs a census must not have. Both
modules are widely used and maintained. `go-toml/v2` is already a dependency
of VEIL, so the platform carries one TOML reader. KRYPT is the sibling backup
product; a sealed bundle uses its signature, key-wrapping and stream formats
instead of cryptography made here, at a tag and never a local `replace`. Only
the four library packages are imported, and an architecture test refuses any
other package of KRYPT in the binary (the server and store packages hold
network and disk code). No other dependency is allowed without a new entry
here.

## Reading JSON

**Chosen.** `encoding/json/jsontext` (standard library since Go 1.25, no
experiment flag in 1.27) as a token stream, with
`AllowDuplicateNames(true)` and `AllowInvalidUTF8(true)`, feeding the bounded
tree builder. Duplicates and invalid UTF-8 are then recorded by our code as
notes on the tree instead of failing the file.

**Why.** Rejecting a file because of a duplicate key would let an attacker
hide a configuration from the census with one extra key. Recording it and
analysing every value (see "Ambiguity") keeps the file visible.

## Reading YAML

**Chosen.** Decode only into `yaml.Node`, never into Go values. Our adapter
then walks the node tree into the bounded tree and does alias expansion,
merge keys and duplicate detection itself, under a budget.

Checked by a spike on v3.0.4 (December 2026):

| Input | `yaml.Node` decode | Decode into `any` |
|---|---|---|
| 480-byte "billion laughs" (10 levels × 10 aliases) | 122 nodes, 90 alias nodes, 0.3 ms: aliases are **not** expanded | refused: "excessive aliasing" |
| `a: &a [*a]` (an alias inside its own anchor) | accepted, no error | — |
| 9,000 nested flow sequences | accepted (library limit is 10,000) | — |
| duplicate mapping keys | accepted silently | refused |
| merge key `<<: *b` | kept as a key with an alias value | — |

So the library is safe to *parse* with (linear in input) but leaves four
things to us: alias expansion with a node budget, cycle detection (an alias
that points at one of its own ancestors), our own depth limit (64, far below
the library's 10,000), and duplicate keys.

## Reading TOML

**Chosen.** `pelletier/go-toml/v2` decoding into `map[string]any`, after a
pre-scan of the raw text that counts bracket and brace nesting outside strings
and comments and refuses depth over 64 before the library runs.

Checked by a spike (December 2026):

| Input | pelletier v2.4.3 | BurntSushi v1.6.0 |
|---|---|---|
| array nesting 5,000 | accepted, 12 ms | accepted, 3 ms |
| array nesting 200,000 | **refused**, 7 ms | accepted, 135 ms |
| duplicate key | refused (TOML forbids it) | refused |

TOML has no aliases. Duplicate keys are a syntax error in TOML, so a refused
file becomes finding `MS-900` with the parser's message, and the file is still
listed.

The pre-scan also adds the root table, table header segments and dotted-key
segments to the depth. The library returns no positions, so TOML nodes have
line 0.

## Reading JSON5 and JSONC

**Chosen.** Our own reader in `internal/parse` (`json5.go`), about 500 lines, for
OpenClaw (`openclaw.json`, JSON5), VS Code and Zed settings (JSONC: comments
and trailing commas). It accepts comments, trailing commas, unquoted
identifier keys, single-quoted strings, hexadecimal numbers, leading or
trailing decimal points, `Infinity` and `NaN`, and line continuations. It
builds the same `parse.Tree` under the same budget as the JSON reader; any
file the JSON reader accepts gives an equal tree (checked by
`FuzzParseJSON5`).

**Why.** JSON5 is small; the maintained Go readers are thin and unbounded, and
we need the same limits and notes as for JSON.

## One bounded tree

**Chosen.** Every reader produces `parse.Tree`: nodes of kind map, list,
string, number (kept as text), bool and null, each with a line and column,
plus `Notes` (duplicates, invalid UTF-8, truncation, alias use, comments
seen). Collectors only ever see `parse.Tree`, never a library type.

Limits enforced by every reader, before or during parsing, from one
`parse.Limits` value:

| Limit | Default | When exceeded |
|---|---|---|
| file size | 2 MiB config, 8 MiB workflow, 64 KiB instruction file read for scanning | not parsed; note `too-large`; finding `MS-902` |
| depth | 64 | parse stops; `MS-900` with `depth` |
| nodes per file | 200,000 (after alias expansion) | stop; `MS-900` with `budget` |
| aliases expanded per file | 1,000 | stop; `MS-900` with `aliases` |
| string length | 1 MiB | the string is cut and marked; note `cut` |
| time per file | 2 s (checked between tokens) | stop; `MS-900` with `time` |
| structure characters (YAML, TOML) | the node limit | not handed to the library; `MS-900` with `budget` |

yaml.v3 and go-toml build their whole tree before ours can count it: an
8 MiB workflow of short list items cost about 1 GiB in yaml.v3. So the YAML
and TOML readers first count the characters that start values (`[ { , - : ?
*` and newlines for YAML; `, = [ { .` outside strings for TOML) and refuse a
file with more of them than the node limit; the worst file that passes
allocates about 120 MiB. JSON, JSON5, CSV and `.env` build
our nodes directly and need no guard.

## Ambiguity resolves to the riskier reading

**Chosen.** When a file is ambiguous (a duplicate key, a key given both in
camel and snake case where the tool accepts both, a value that two tools read
differently), the collector keeps every candidate value, marks the record
`ambiguous`, and the analysis takes the riskiest one (the loosest permission,
the unpinned version, the remote URL).

**Why.** Which value the tool uses can depend on its parser. A census that
picks the safe-looking one can be steered by an attacker.

## Muster's own files

**Chosen.** TOML for files people edit (`tenant.toml`, `accepted.toml`,
`weights.toml`, `catalog.local.toml`, `registry-map.toml`); CSV for
`owners.csv` (it usually comes from an HR or directory export); JSON for files
machines write (bundle manifest, snapshot, `census.json`); gzipped tar for
bundles.

**Why.** TOML has comments, no aliases, no implicit typing surprises, and the
reader is already a dependency. YAML was in the first design for
`accepted.yaml` and `tenant.yaml`; it is replaced so that no file Muster
trusts is YAML.

## Package layout and import rules

**Chosen.** The layout in [overview.md](overview.md). A test in
`internal/archtest` reads every non-test Go file with `go/parser` (no
external tool) and fails when a rule is broken:

| Rule | Packages |
|---|---|
| no package compiled into the binary imports `os/exec`, `plugin`, `net/http`, `net/rpc`, `net/smtp`, `crypto/tls`, `net`, `syscall/js` | all non-test |
| only these may import `os`, `io/fs` for real files, or `syscall` | `cmd/muster`, `internal/walk`, `internal/bundle`, `internal/tenant`, `internal/store` |
| no import of `os` at all | `model`, `safeout`, `parse`, `redact`, `collect/...`, `repo`, `catalog`, `analysis`, `census`, `report`, `export`, `sim` (it writes through an interface), `eval` |
| `report` and `export` import `safeout` and may not call `Text.Raw` | checked by an AST test; `fmt` cannot leak a `model.Text` either, because its `Format` method prints only `model.Text(len=N)` for every verb |
| `model` imports nothing from `internal/` | — |

**Refinement of the brief.** The brief said nothing imports `os/exec`
anywhere. Production code never does. Test files may (`_test.go`), because
the differential test of the redaction must run the shell and PowerShell
twins. The import test checks `GoFiles`, not `TestGoFiles`, and a second test
fails if any `_test.go` that imports `os/exec` is outside `internal/redact`
and `scripts/`.

## Determinism

**Chosen.** Time comes from `clock.Clock` passed down from `cmd`; nothing
calls `time.Now` outside `internal/clock`. Every map is iterated through
sorted keys. Every list in an output is sorted by record ID, then by a stable
secondary key. IDs follow `DESIGN.md`. Golden files are
regenerated only with the `-update` flag of the package that owns them, and
reviewed in the diff.

## Fingerprints and the collection key

**Chosen.**

- A tenant has one **collection key**: 32 random bytes in
  `tenants/<slug>/keys/collection.key` (mode 0600, directory 0700). Its key id
  is the first 16 hex of `SHA-256("muster key id\0" ‖ key)`.
- A secret's fingerprint is the first 12 hex of
  `HMAC-SHA256(key, "muster-fp-v1\0" ‖ secret)`.
- The key reaches customer machines inside a **collection kit** that the MSP
  builds per tenant (`muster tenant kit`): the binary for each OS, the two
  scripts, `collect.key`, and a README. Host IDs are **not** computed on the
  customer machine: they are computed at ingest from the manifest, so they
  need no key on the host.
- Without a kit key, collection still runs. It draws a random **bundle salt**,
  uses it for the fingerprints and throws it away, so fingerprints link places
  inside one bundle only and are marked `b`. An unkeyed hash is never written,
  because a plain hash of a short password can be guessed.

**The twins.** `muster collect` (the binary) is the primary collector. The
scripts are the readable fallback for customers who will not run a binary.
They must produce byte-identical redacted files for the same input (tested).
The HMAC in the scripts is built from SHA-256 and shell arithmetic, so the key
is never on a command line where `ps` can see it:

| Script | SHA-256 from | HMAC |
|---|---|---|
| `collect-unix.sh` (macOS, Linux, BSD; POSIX `sh`) | `sha256sum`, else `shasum -a 256`, else `openssl dgst -sha256 -r` | inner and outer pads built with `$(( 0x.. ^ 0x36 ))` and `printf` octal escapes; values passed through `printf '%s'` (a builtin) on a pipe |
| `collect-windows.ps1` (Windows PowerShell 5.1 and PowerShell 7) | .NET | `System.Security.Cryptography.HMACSHA256` |

If no SHA-256 tool exists, the script redacts the value, writes `none` as the
fingerprint, and says so in `notes.txt`.

**Trade-offs written down.**

- The kit key sits on customer machines. It protects fingerprints in a bundle
  that leaks on its own; it does not protect them from someone who also holds
  the kit. The secrets themselves are on those machines anyway.
- Rotating the key (`muster tenant rotate-key`) changes every fingerprint.
  The diff compares credentials by place and key name, so a rotation shows
  once as "fingerprint changed" on every credential, with a note that the
  key rotated.

## Two redaction passes

**Chosen.** A **textual pass**, line by line, identical in Go, `sh` and
PowerShell (the twins), runs on every file before it is written into a
bundle. The binary then runs a **structural pass**: it parses the redacted
text, and any string still found under a secret-like key or matching a token
shape is replaced in the text too. Script bundles have only the textual pass;
at ingest the structural check runs on them, and a secret found there is
redacted in the stored copy and raises `MS-903` (a secret reached a bundle),
so the customer knows that bundle is sensitive.

**Why.** A shell script cannot parse JSON reliably, but the line pass catches
token shapes and `key = value` forms anywhere. The structural pass catches
what spans lines (YAML block scalars, split JSON).

## Portable patterns

**Chosen.** Token shapes and secret-key patterns use only the subset that
POSIX ERE (`grep -E`, `sed -E` on GNU, BSD and BusyBox), .NET regex and Go
`regexp` read the same way: literals, bracket classes of ASCII ranges, `*`,
`+`, `?`, `{n,m}`, `|` between whole alternatives, and groups. No `\d`, `\w`,
`\s`, no anchors inside a pattern, no backreferences, no lookaround, no case
flags (case is spelled out in classes). Every pattern must match the same way
under leftmost-first and leftmost-longest rules: a test compares Go's
`regexp.Compile` and `regexp.CompilePOSIX` on the vectors and on fuzzed text.

## Placeholders

**Chosen.** A redacted value becomes `MUSTER-REDACTED-<len>-<fp>`, using only
`A–Z a–z 0–9 -`, so it is a valid plain scalar or string in JSON, JSON5, YAML,
TOML and `.env` files and never needs quoting. `<len>` is a length class
(`l8`, `l16`, `l32`, `l64`, `l128`, `lx` for longer), not the exact length.
`<fp>` is 12 hex, `b`-prefixed 11 hex for a bundle-salted fingerprint, or
`none`. A placeholder never matches a token shape (tested).

## Schema versions

**Chosen.** Every file Muster writes starts with
`"schema": "muster.<kind>/<major>.<minor>"`. A reader accepts its own major
and any minor (unknown fields of a newer minor are ignored and listed), and
refuses a newer major with: `this <kind> was written by a newer Muster
(schema <major>.x); upgrade Muster to read it` (exit code 3). An older major
is read through a migration if one exists, else refused the same way.

Unknown fields of a newer minor are ignored only where the reader says so: a
bundle manifest (the unknown top-level fields are counted), a snapshot's top
level, and `tenant.toml`. A record in a snapshot, a stored import, a built-in
data file and the TOML files other than `tenant.toml` refuse a field they do not
know. [support.md](../support.md#every-schema-and-what-reads-it) lists each
file.

## Records gain a context

**Chosen.** A new record, **Context** (`ctx_`): one agent working in one
place (the user scope, or one project). Claude Code, Codex and Gemini load
different servers and permissions per project, so the trifecta is evaluated
per context and an agent's verdict is its worst context's. `DESIGN.md` is
updated.

## Filesystem confinement

**Chosen.** All tenant I/O goes through `os.Root` (Go 1.24 and later), opened
on the tenant directory, so no path, link or `..` can reach outside it. The
walker on a customer host opens each file with `O_NOFOLLOW` where the OS has
it, then compares the open file with its `lstat` (`os.SameFile`); on Windows,
where there is no `O_NOFOLLOW`, the comparison alone is used. Symlinks are
recorded, never opened.

`os.Root` keeps a path inside the root but still follows a link whose target
stays inside it, even with `O_NOFOLLOW` on the final component. So every
reader `lstat`s each path component through the root and refuses a link at
any of them, opens with `O_NOFOLLOW|O_NONBLOCK` (a FIFO then opens without
blocking), and requires the open handle to be the same regular file as the
final `lstat`. A link swapped in between the two is refused as "changed".

## The collector contract

**Chosen.** `internal/collect` holds the contract: `Input` (one file with its
tree or bytes and the other files of the bundle as `Related`), `Result`
(records and notes) and `Collector` (`Name`, `Version`, `Claims`, `Collect`).
Collectors are pure and never fail on bad input; callers run them through
`collect.Run`, which turns a panic into an MS-900 note (`internal`) and a
refused Source so one bug cannot hide the other files. `collect.ProjectRoot`
derives a project file's project; `collect.ShapeNote` reports a value of the
wrong kind (MS-901, `unexpected-shape`). `internal/collect/mcpconf` reads MCP
server entries for every tool that writes them: `Read` (a map of servers) and
`ReadOne` (a single entry) always return the notes about what they capped or
could not read, so a limit cannot be forgotten by a caller.

**Rules every collector keeps.** A cap reports itself; a value of the wrong kind
in a key that is read is reported, never dropped; anything a file wrote that
goes into a record is a `model.Text` (plain string fields hold constants:
`testkit/collecttest.Check` fails a test when one holds file text); an
ambiguous or unreadable setting resolves to the riskier reading.

## What runs where

**Chosen.** Muster never needs network access and opens no listening port.
v0.1 has no server. If a report server is ever added, it uses ports
18120–18129 (see the product skill).
