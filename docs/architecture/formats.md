# Formats

Every file Muster writes carries `"schema": "muster.<kind>/<major>.<minor>"`
(versioning rules in [decisions.md](decisions.md)). The JSON Schemas in
[formats/](formats/) are the contract; tests validate every golden file
against them (`TestGoldenFilesMatchSchemas`). For TOML files the schema
applies to the decoded data.

| File | Kind | Schema | Written by | Read by |
|---|---|---|---|---|
| `bundle.json` inside a bundle | `muster.bundle/1.1` | [bundle-manifest](formats/bundle-manifest.schema.json) | collectors | `bundle` |
| `<name>.muster.sealed` | `muster.sealed/1.0` | [Sealed bundle](#sealed-bundle) below (binary: no JSON Schema) | `muster collect` with a signed kit | `muster import`, `muster verify` |
| `keys/bundle-recipient.key`, `keys/signers/<id>.pub`, kit `bundle-recipient.pub` and `bundle-signing.key` | PEM blocks | [Key files](#key-files-for-sealed-bundles) below | `muster tenant kit --signed`, `muster tenant rotate-key` | `tenant`, `collect` |
| `snapshots/<ts>-<d>.json.gz` | `muster.snapshot/1.5` | [snapshot](formats/snapshot.schema.json) | `store` | `census`, `report` |
| `census.json` | `muster.census/1.0` | [census](formats/census.schema.json) | `report` | other tools, Inquest |
| `tenant.toml` | `muster.tenant/1.2` | [tenant](formats/tenant.schema.json) | `muster tenant init`, people | `tenant` |
| `accepted.toml` | `muster.accepted/1.0` | [accepted](formats/accepted.schema.json) | `muster accept`, people | `census` |
| `weights.toml` | `muster.weights/1.0` | [weights](formats/weights.schema.json) | people | `analysis` |
| `catalog.local.toml` | `muster.catalog/1.0` | [catalog](formats/catalog.schema.json) | people | `catalog` (merged over the built-in one) |
| `registry-map.toml` | `muster.registry-map/1.0` | [registry-map](formats/registry-map.schema.json) | people | `census` |
| `owners.csv` | CSV, header row | below | people (HR or directory export) | `analysis` |
| `registry.json` | AgentShield's `GET /v1/agents` answer | AgentShield's | `curl` or `veilctl` | `census` |
| `muster msp --json` output | `muster.msp/1.0` | [msp](formats/msp.schema.json) | `muster msp` | MSP tooling |
| `muster watch --format json` file | `muster.watch/1.0` | [watch](formats/watch.schema.json) | `muster watch` | a person or a script |
| `agentshield-plan.sh` | shell | [outputs.md](outputs.md) | `export` | a person |
| `veil-seed-policy.draft.toml` | VEIL policy TOML | VEIL's | `export` | a person |
| `veil-seed-authz.draft.toml` | AgentShield policy TOML | VEIL's | `export` | a person |
| `siem-findings.jsonl` | `muster.siem-finding/1.0`, one line each | [siem-finding](formats/siem-finding.schema.json) | `export` | a SIEM |
| `siem-findings.cef` | CEF:0 | [outputs.md](outputs.md#cef-siem-findingscef) | `export` | a SIEM |
| `tickets.csv` | CSV, header row | [outputs.md](outputs.md#tickets-ticketscsv) | `export` | a ticket system's import |
| `veil-seed-policy.draft.toml` | VEIL policy TOML | VEIL's | `export` (later release) | a person |
| `lowcode/<ts>-<platform>-<d>.json.gz` | `muster.lowcode-import/1.0` | [lowcode-import](formats/lowcode-import.schema.json) | `muster import-lowcode` | `census` |
| `saas/<ts>-<vendor>-<d>.json.gz` (later release) | `muster.saas-import/1.0` | [saas-import](formats/saas-import.schema.json) | `muster import-saas` | `census` |
| `cloud/<ts>-<provider>-<d>.json.gz` | `muster.cloud-import/1.0` | [cloud-import](formats/cloud-import.schema.json) | `muster import-cloud` | `census` |
| `network/<ts>-<d>.json.gz` | `muster.network-import/1.0` | [network-import](formats/network-import.schema.json) | `muster import-network` | `census` |
| `network-clients.csv` | CSV, header `client,host` | [network.md](network.md) | people | `census` |
| process list (`--processes FILE`) | text, or JSON lines | [process-record](formats/process-record.schema.json), [collectors.md](collectors.md#process-list) | people (`ps`, PowerShell) | `collect`; kept in the bundle as the file `process-list` |
| `code-links.csv` | CSV, header `agent,repo` | [cloud.md](cloud.md) | people | `census` |
| `truth.json` (simulator) | `muster.truth/1.0` | [truth](formats/truth.schema.json) | `sim` | `eval` |

## IDs

```
ID = prefix "_" lowercase-hex( SHA-256( tenant "\0" kind "\0" locator ) )[:12]
```

| Record | Prefix | Locator (all parts joined with `\0`, every path in canonical form) |
|---|---|---|
| Org | `org_` | tenant slug |
| Host | `hst_` | `HMAC-SHA256(collection key, "muster-host-v1\0" + machine-id or else lowercase hostname)` as hex: the host ID is keyed so that the MSP view cannot be joined to other data; the label keeps it apart from secret fingerprints made with the same key |
| Agent | `agt_` | host ID, tool, OS user, scope root (`user` or the managed path) |
| Context | `ctx_` | agent ID, project path (empty for the user context) |
| McpServer | `mcp_` | transport, then for stdio: command and args with placeholders kept as is; for remote: scheme, host, port, path (no query, no fragment, no userinfo) |
| Skill | `skl_` | agent ID, skill directory, SHA-256 of `SKILL.md` |
| Hook | `hok_` | context ID, event, matcher, handler kind, handler text |
| Credential | `crd_` | agent ID, place kind, file or object path, key name |
| Permission | `prm_` | context ID, scope file, decision, rule text |
| Capability | `cap_` | context ID, class, evidence record ID |
| Owner | `own_` | lowercase principal (email or account) |
| Location | `loc_` | host ID, path |
| Source | `src_` | SHA-256 of the file's redacted bytes |
| Finding | `fnd_` | rule ID, subject record ID, sorted evidence IDs |

A locator part that holds a NUL or a backslash (both can come from a file) is
escaped first (`\` to `\\`, NUL to `\0`), so `["a\0b"]` and `["a", "b"]`
cannot give the same ID. `model` has one constructor per row (`AgentID`,
`ContextID`, `McpStdioID`, `McpRemoteID`, ...); nothing else calls `NewID`.

**Canonical path.** Forward slashes; the user's home replaced by `~user/`
where `user` is the OS account; no trailing slash; Windows drive letters
lowercased (`c:/users/alice/...`). Path text is not otherwise normalised: a
`..` stays in the locator, so two spellings are two locations (and a finding
may point that out).

**Stability tests.** `TestIDsStableAcrossRuns` (same input, same IDs);
`TestIDsIgnoreVolatileFields` (changing `mtime` or `collected_at` does not
change an ID); `TestIDsDifferPerTenant` (the same locator in two tenants gives
two IDs).

## Bundle

A bundle is `<tenant>-<host-hint>-<UTC yyyymmddThhmmssZ>.muster.tgz`, a
gzipped POSIX tar with exactly these members, in this order:

```
bundle.json        the manifest (below)
notes.txt          human-readable: what was skipped and why; collector warnings
files/000001       redacted file contents, numbered in manifest order
files/000002
...
```

A second file next to it, `<same name>.sha256`, holds the SHA-256 of the tgz,
so the customer can send the digest by a different channel.

**Reading a bundle is bounded.** `bundle.Read` refuses: a member that is not a
regular file (links, devices, directories other than `files/`); a name not in
the list above; a member larger than its manifest size or than 8 MiB; more than
20,000 members; a total over 512 MiB; a manifest over 16 MiB; a gzip ratio
over 100:1 (a "zip bomb"). Each refusal is exit code 3 with the reason.

**Manifest fields** (full list in the schema):

```json
{
  "schema": "muster.bundle/1.1",
  "tenant": "acme",
  "collector": {"kind": "binary", "version": "0.1.0",
                "catalog": "2026.12.1", "redaction": "textual+structural/1"},
  "collection_key_id": "9c41a7d03e5b8f21",
  "collected_at": "2027-01-08T09:12:44Z",
  "host": {"hostname": "alice-mbp", "machine_id_present": false,
           "os": "darwin", "arch": "arm64", "users": ["alice"], "ran_as": "alice"},
  "limits": {"max_file": 2097152, "max_files": 5000, "max_depth": 12},
  "files": [
    {"n": 1, "path": "~alice/.claude/settings.json", "kind": "claude-code/settings",
     "scope": "user", "user": "alice", "sha256": "…", "size": 1204,
     "orig_size": 1240, "mode": "0644", "uid": 501, "mtime": "2027-01-07T16:02:10Z",
     "redactions": {"textual": 1, "structural": 0}, "truncated": false}
  ],
  "links": [{"path": "~alice/.cursor/mcp.json", "target": "/Users/shared/mcp.json"}],
  "skipped": [{"path": "~alice/.codex/auth.json", "reason": "credential-file: metadata only"}],
  "credential_files": [{"path": "~alice/.codex/auth.json", "mode": "0600", "uid": 501,
                        "size": 412, "mtime": "2027-01-02T10:00:00Z",
                        "json_keys": ["OPENAI_API_KEY", "tokens"]}]
}
```

`kind` is set at collection from the allowlist in [collectors.md](collectors.md)
(the one file that is not on the allowlist is the operator's process list, kind
`process-list/list`, path `process-list`; it is the only file `collect` reads that
no allowlist entry names, because the operator named it):
the collector that claims a file is chosen by `kind`, never by guessing from
content. `credential_files` lists auth files whose content is **never**
copied; only metadata and the top-level key names are recorded.

## Sealed bundle

A bundle can be sealed: signed with a key from the tenant's kit and encrypted
to the tenant's recipient key, with the formats of KRYPT, the sibling backup
product (`github.com/Vasant18/krypt`, library packages `suite`, `kem`, `sign`
and `stream`, at tag v0.1.1). The design and the reasons are in
[security.md](security.md#signed-and-encrypted-bundles). The file is named
`<tenant>-<host-hint>-<UTC yyyymmddThhmmssZ>.muster.sealed`, with a `.sha256`
file beside it that holds the SHA-256 of the whole file. Only `muster collect`
writes one. The collection scripts cannot do KRYPT's cryptography and write
`.muster.tgz` bundles only.

The inside is the bundle above, byte for byte. Sealing is done after
redaction, never before. The encoding is KRYPT's: fixed-width big-endian
integers, no optional field, nothing left over after the last field.

```
magic           8   "MUSTSEAL"
major           1   1
minor           1   0
sig suite       2   KRYPT suite.Sig:  0x0201 ML-DSA-65 and Ed25519 together
kem suite       2   KRYPT suite.KEM:  0x647a MLKEM768-X25519
aead suite      2   KRYPT suite.AEAD: 0x0001 AES-256-GCM in 64 KiB segments
tenant length   1   1 to 40
tenant          n   the tenant slug
signer id      16   KRYPT key ID of the signing key
recipient id   16   KRYPT key ID of the recipient key
sealed at       8   Unix seconds, from the clock of the machine that sealed
plain size      8   bytes of the .muster.tgz inside
wrapped length  2   1 to 2048
wrapped key     n   kem.Wrap of a random 32-byte data key to the recipient key
cipher size     8   bytes of the stream that follows the signature
cipher sha256  32   SHA-256 of that stream
extension len   2   0 to 4096
extension       n   empty in 1.0
signature       n   sign.SignatureSize(sig suite) bytes; signs every byte above
ciphertext      n   KRYPT stream.Writer output of the .muster.tgz
```

- **Signature.** `sign.PrivateKey.Sign("muster sealed bundle", header)`, where
  `header` is every byte from `magic` to the end of `extension`. KRYPT's
  composite signature signs the scheme and the purpose with the message, so a
  signature of another purpose or scheme does not verify.
- **Data key and binding.** `context` is every byte from `magic` to the end of
  `plain size`. `bind` is the SHA-256 of `"muster sealed context v1\0"` and
  `context`. The data key is wrapped with `info` set to
  `"muster sealed key v1\0"` and `bind`, and the stream is bound to `bind`, so
  neither can be moved to another header.
- **Sizes.** The ciphertext is exactly `stream.EncryptedSize(plain size)`
  bytes, and `cipher size` must say so. The whole file is
  `header + signature + cipher size` bytes with nothing after it.
- **What is in the clear.** The tenant slug (it is also in the file name), two
  key IDs, three suite IDs, the time it was sealed and the size of the bundle.
  The host name, every path and every file are inside the encrypted part. The
  file name still carries the host hint that `bundle.Name` builds, as it does
  for a plain bundle.
- **Versions.** The schema is `muster.sealed/1.0`. A reader accepts major 1
  and any minor. A newer minor may put fields in `extension`, which the
  signature covers; the importer does not read them and says how many bytes it
  left unread. A newer major is refused (`newer-schema`).
- **Limits** (each refusal gives its counts): `plain size` is at most 512 MiB,
  the limit for a whole bundle; the file is at most the encrypted size of that
  plus 64 KiB for the header and the signature; every length field is checked
  against its own limit and against the bytes that remain before anything is
  allocated for it. What is inside is read under the bundle limits above, so a
  decompression bomb is refused with the same counts as a plain bundle.

### Key files for sealed bundles

All are PEM blocks of one block each, with no headers and nothing after the
block. The bytes inside are KRYPT's own encodings (`Bytes` and `Parse` of the
`kem` and `sign` packages), so a key is the same value in Muster and in KRYPT.

| File | PEM type | Holds | Mode |
|---|---|---|---|
| `keys/bundle-recipient.key` (tenant) | `MUSTER BUNDLE RECIPIENT KEY` | the tenant's KRYPT recipient private key | 0600 |
| `keys/bundle-recipient.key.<id>` (tenant) | the same | a recipient key rotated out, kept to open old sealed bundles | 0400 |
| `keys/signers/<id>.pub` (tenant) | `KRYPT SIGNING PUBLIC KEY` | the public key of one kit's signing key | 0600 |
| `bundle-recipient.pub` (kit) | `KRYPT RECIPIENT PUBLIC KEY` | the tenant's recipient public key | 0600 |
| `bundle-signing.key` (kit) | `MUSTER KIT SIGNING KEY` | this kit's signing private key | 0600 |

`<id>` is a KRYPT key ID in 32 lowercase hexadecimal characters. A kit never
holds the tenant's recipient private key (`TestKitNeverCarriesThePrivateKey`).

## Snapshot

One file per `muster census` run:
`snapshots/<UTC yyyymmddThhmmssZ>-<first 12 hex of content digest>.json.gz`.

```json
{
  "schema": "muster.snapshot/1.5",
  "tenant": "acme",
  "taken_at": "2027-01-08T10:00:00Z",
  "muster": "0.1.0",
  "versions": {"catalog": "2026.12.1", "collectors": {"claude-code": "3", "codex": "2"}},
  "inputs": [{"bundle": "acme-alice-mbp-20270108T091244Z.muster.tgz", "sha256": "…",
              "host": "hst_5a1b…", "collected_at": "2027-01-08T09:12:44Z"}],
  "coverage": {"hosts_expected": 12, "hosts_collected": 9, "stale_hosts": ["hst_…"],
               "files_read": 214, "files_skipped": 6, "files_unparsed": 1},
  "records": [ { "id": "agt_…", "kind": "agent", "hash": "…", "…": "…" } ],
  "findings": [ { "id": "fnd_…", "rule": "MS-001", "…": "…" } ],
  "scores": [ {"subject": "agt_…", "score": 64, "parts": [ … ] } ]
}
```

`hash` per record is the SHA-256 of the record's canonical JSON without the
volatile fields (`first_seen`, `last_seen`, `collected_at`, `seen_running`,
`evidence[].source`). The diff uses
it (see [census.md](census.md)). Snapshots are written once, mode 0400, and
never edited.

## census.json

The public export: the latest snapshot plus scores, standards labels,
registry status and the accepted state of each finding. It is the stable
contract for other tools (Inquest ingests it as evidence). Field reference:
[formats/census.schema.json](formats/census.schema.json), whose `$defs` also
define every record type.

## tenant.toml

```toml
schema = "muster.tenant/1.2"
name = "Acme Ltd"
slug = "acme"                 # [a-z0-9-]{1,40}; the directory name
created = 2027-01-02T09:00:00Z
host_stale_days = 30          # a host not re-collected for this long is "stale"
registry_stale_days = 30      # MS-042 after this many days unseen
accept_max_days = 365         # longest allowed acceptance
expected_hosts = 12           # optional; coverage line uses it
require_signed_bundles = false       # when true, `import` takes only sealed bundles signed by a key of this tenant's kits
show_hostnames_in_msp_view = false   # lets `muster msp` show this tenant's stale hostnames
msp_share_names = false              # lets `muster msp` show this tenant's agent, repository and account names
msp_name = "Northwind IT"     # optional; the MSP's name on the client report
msp_logo = "branding/logo.png" # optional; PNG or JPEG under the tenant directory
saas_accounts = ["google:acme.example"]   # vendor:account; import-saas takes only these
lowcode_accounts = ["n8n:automation.acme.example"]   # platform:account; import-lowcode takes only these
network_sources = ["zeek:hq-sensor"]     # import-network takes only these
network_scope = ["10.20.0.0/16", ".corp.acme.example"]   # addresses and name suffixes that are the tenant's own
network_shared = ["10.20.0.53"]          # resolvers and NAT gateways: traffic is shared, never joined to a host
network_window_days = 30                 # how far back network usage counts (1 to 90)
network_address_days = 1                 # how long a recorded address is evidence of a host (1 to 7)
cloud_accounts = ["aws:123456789012"]     # provider:account; import-cloud takes only these
```

## accepted.toml

```toml
schema = "muster.accepted/1.0"

[[accept]]
rule = "MS-060"                      # required
subject = "skl_7c2d91e04b11"         # a record ID; or use `match` below
reason = "Internal skill, reviewed in ticket form"
by = "alice@example.com"
created = 2027-01-08
expires = 2027-04-08                 # required; at most accept_max_days after created

[[accept]]
rule = "MS-031"
match = { tool = "claude-code", rule_text = "Bash(npm test:*)" }
reason = "Allowed test command"
by = "bob@example.com"
created = 2027-01-08
expires = 2027-07-08
```

`match` keys are a fixed set (`tool`, `agent_name`, `server_package`,
`rule_text`, `repo`, `workflow`) compared exactly. An entry that matches
nothing is reported as a stale acceptance.

## weights.toml

```toml
schema = "muster.weights/1.0"
[points]                # by rule and severity; missing entries use the built-in table
"MS-001.critical" = 40
"MS-001.high" = 30
"MS-020.stdio" = 12
[modifiers]
autonomous_outbound = 1.2
sandboxed_no_network = 0.6
```

## owners.csv

UTF-8, comma-separated, header row required, other columns ignored and
listed:

| Column | Aliases accepted | Meaning |
|---|---|---|
| `account` | `user`, `username`, `login`, `sam_account_name` | OS account or SaaS principal as it appears in evidence |
| `owner` | `email`, `mail`, `upn`, `person` | the person's email or name |
| `team` | `department`, `group` | optional |
| `shared` | `is_shared` | `true` marks a shared account; never an owner |

A cell that starts with `=`, `+`, `-`, `@`, tab or carriage return is read as
text (never evaluated) and flagged in the report.

## registry-map.toml

```toml
schema = "muster.registry-map/1.0"
[map]
"agt_3f9a0c1d2e4b" = "finance-agent"   # census agent → AgentShield agent name
```

## catalog.local.toml

Not read by this release; this is the planned format.

The same structure as the built-in catalogue entries
([formats/catalog.schema.json](formats/catalog.schema.json)): extra MCP
servers with their capability classes, extra AI domains, extra agent
actions, extra skill sources on the allow list. Local entries win over
built-in ones with the same key; every override is listed in the report's
"configuration" section.

## Built-in data files

Embedded from `internal/catalog/data/` and checked when they load (unknown
fields refused, schema major 1 only):

| File | Schema | Shape |
|---|---|---|
| `catalog.json` | `muster.catalog/1.x` | [formats/catalog.schema.json](formats/catalog.schema.json); a match value may name one server only, and a server's `per_tool` classes must be among its `classes` |
| `standards.json` | `muster.standards/1.x` | `rules`: rule ID → `owasp_agentic`, `owasp_mcp`, `mitre_atlas` label lists |
| `fixes.json` | `muster.fixes/1.x` | [formats/fixes.schema.json](formats/fixes.schema.json); `rules`: rule ID → what to do about it, printable ASCII, 1 to 400 characters; read by the findings exports ([outputs.md](outputs.md#findings-exports)); a rule with no entry gets a stand-in sentence |
| `plain.json` | `muster.plain/1.x` | `rules`: rule ID → what a finding means in plain words for a client, printable ASCII, 1 to 400 characters, no jargon; read by the client report ([outputs.md](outputs.md#client-report)); every rule has an entry |
| `roles.json` | `muster.roles/1.x` | `roles`: ordered list of `name`, `all` (classes that must be present), `none` (classes that must be absent); the first match wins and the last role matches everything; names are shell-safe words |

A later release adds `scopes.json`, `muster.scopes/1.x`
([formats/scopes.schema.json](formats/scopes.schema.json)): SaaS permission
names mapped to capability classes ([saas.md](saas.md)). It also adds
`cloud-permissions.json`, `muster.cloud-catalog/1.x`
([formats/cloud-catalog.schema.json](formats/cloud-catalog.schema.json)): cloud
and cluster actions mapped to the same classes ([cloud.md](cloud.md)). This
release adds `ai-domains.json`, `muster.ai-domains/1.x`
([formats/ai-domains.schema.json](formats/ai-domains.schema.json)): the names AI
services use, each with the vendor page it comes from ([network.md](network.md));
it replaces the `ai_domains` member of `catalog.json`.

Token shapes and key names (Redaction) and `allowlist.json` (collection) are
added by the parts that own them.
