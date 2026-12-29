# Network evidence

A network team exports what its sensors, proxies and AI gateway logged, and
`muster import-network` reads those files. Muster never reads a live interface,
never queries a log server and never calls a vendor's API: the export steps below
are run by the customer's administrator, with the administrator's own tools and
sign-in.

Network evidence shows **traffic, not agents**. A lookup of an AI service shows
that some program on a machine asked for it. It does not show which program, that
the program is an agent, or what it did. Muster therefore files it as an
observation with confidence `observed`, joins it to a collected host only when
the evidence says it is that host, and raises `MS-040` only when no agent that
Muster knows about explains the traffic.

The logs are also the most hostile input Muster reads. A person outside the
company can put bytes into them: a DNS query name, a user agent and a URL are
chosen by whoever sent the packet. So one bad row never refuses a file, and no
string from a log is stored except under the rules of [What is stored](#what-is-stored).

The importers, the AI domain list and `MS-040` are built. Host addresses are
not: a collector writes them in a later release, so until then the address kind
of evidence finds nothing. Vendor pages were read on 2026-12-29; they change, so
a name marked **unconfirmed** has to be checked on a real export before its
parser is trusted.

## The command

```
muster import-network --tenant SLUG --source ID KIND=FILE [KIND=FILE...]
       [--tz ZONE] [--covers FROM..TO] [--filter-scope] [--partial]
       [--column FIELD=HEADER]...
```

| Kind | What it is | Allowed together with |
|---|---|---|
| `zeek-dns` | Zeek `dns.log`, TSV or JSON, plain or gzip | `zeek-conn` |
| `zeek-conn` | Zeek `conn.log`, TSV or JSON, plain or gzip | needs `zeek-dns` in the same command |
| `proxy-csv` | a proxy, secure web gateway, DNS filter or firewall URL log exported as CSV with a header row | nothing |
| `veil-audit` | VEIL audit lines, one JSON object per line | nothing |

- The kind is given by the operator and never guessed from the content or the
  file name. A file that does not look like its kind is refused (`wrong-kind`).
- `--source` names the sensor, proxy or VEIL plane the files came from. It is
  `zeek:NAME`, `proxy:NAME` or `veil:PLANE` and must match the kinds: `zeek:`
  for the Zeek kinds, `proxy:` for `proxy-csv`, `veil:` for `veil-audit`.
- All files of one command are one **import set** from one source. The set is
  imported whole or not at all. Pages of one kind may be given more than once.
- `zeek-conn` is refused alone because a connection log names no domain. Its
  bytes are attributed only through the lookups in `zeek-dns` (see
  [Zeek](#zeek-dnslog-and-connlog)).
- `--tz` is the time zone for CSV times that carry none (`UTC` or an IANA name).
  Without it, such a time is refused (`time-zone-unknown`); Muster does not
  assume one. Zeek and VEIL times are absolute and need no zone.
- `--covers FROM..TO` states the window the operator meant to export (RFC 3339
  times). The importer compares it with the rows it found (see
  [Time windows](#time-windows-and-partial-logs)). A time in the future is
  refused.
- `--filter-scope` lets the import drop rows from clients outside the tenant's
  scope without refusing the set (for one sensor that sees several tenants).
- `--partial` accepts a set that is cut short (see
  [Time windows](#time-windows-and-partial-logs)).
- `--column FIELD=HEADER` maps a field to a CSV header that is not in the alias
  table, or picks one of two headers that both fit a field. It names a header; it
  cannot change how a value is read.

The AI domain list is not a command. It is a built-in catalogue file, read by
the importers and the census ([The AI domain list](#the-ai-domain-list)).

Exit codes are those of the other importers: 2 for a usage error, 3 for a
refused set, nothing written.

## Tenant binding

One customer's logs must never enter another customer's census. `tenant.toml`
gains optional fields, an addition that raises the tenant schema to `muster.tenant/1.2`:

```toml
network_sources = [
  "zeek:hq-sensor",
  "proxy:zscaler",
  "veil:ci-runners",
]
network_scope = [
  "10.20.0.0/16",              # addresses of this tenant
  "2001:db8:20::/48",
  ".corp.acme.example",        # name suffixes of this tenant, with the leading dot
]
network_shared = [
  "10.20.0.53",                # a resolver, a NAT gateway, a proxy's own address, a VPN pool
  "203.0.113.7",
]
network_window_days = 30       # optional; how far back usage counts, at most 90
network_address_days = 1       # optional; how long an address is evidence, at most 7
```

A tenant file in `tenants/<slug>/network-clients.csv` (header `client,host`) holds
the operator's own evidence for clients that carry no recorded name or address
(see [Which host is it](#which-host-is-it)).

The checks, in this order. Any failure exits 3 and reads nothing more.

1. `--source` must be in `network_sources` of this tenant, and its prefix must fit
   the kinds. An unlisted source is refused (`unlisted-source`).
2. `network_scope` must not be empty (`no-scope`). A tenant that imports network
   logs says which addresses and names are its own.
3. Every client in a row is checked against `network_scope`. An address outside
   every listed network, and a name whose suffix is not listed, is **out of
   scope**: the row is dropped and counted by reason `out-of-scope` and never
   stored. A name with no dot (a short host name) cannot be checked; it is kept
   and counted as `unscoped-name`.
4. If more than 10 percent of the rows that have a client are out of scope, or no
   row is in scope, the whole set is refused (`wrong-tenant`) and the message
   gives the counts and the first five clients, escaped. With `--filter-scope`
   the operator says the sensor is shared: rows are dropped and counted and the
   set is not refused for that reason, but a set with no row in scope is still
   refused.
5. A client in `network_shared` is kept as a **shared client**: it is never
   matched to a host and never raises `MS-040` (see
   [Which host is it](#which-host-is-it)).

This is the whole control. Two limits follow, and the import output says both:

- Private address plans overlap between customers, so a log from another
  customer may look "in scope" by address. For logs with names only the suffix
  check is stronger; for Zeek logs the operator's choice of `--tenant` and
  `--source` is the control.
- A VEIL audit line names no host and no plane. The plane in `--source` is the
  operator's claim, and `veilctl audit -plane` is how the export is limited to it
  (see [VEIL audit log](#veil-audit-log)).

A client that an import names is a string of that tenant's census and nothing
else. The census of tenant A never reads a file of tenant B
(`TestNetworkTenantIsolation`).

## What is stored

The original files are **not** kept. Logs hold every site a person visited, user
names, user agents and URL paths with tokens in them. What the census needs is
small, and a copy of the log would be a copy of everything else.

Each import writes one file,
`tenants/<slug>/network/<UTC time>-<digest>.json.gz`, mode 0400, format
`muster.network-import/1.0`
([formats/network-import.schema.json](formats/network-import.schema.json)):

- a **manifest**: tenant, source, kinds, import time, the observed window and the
  stated one, whether the set is partial and why, the version of the AI domain
  list used, and for each input file its kind, SHA-256, size, expanded size, line
  and row counts, the dropped rows by reason, and the names of fields that were
  present and not read (at most 100 names, each cut at 200 characters, token
  shapes redacted);
- the **counts**: rows read, rows that matched the AI domain list, names that did
  not match it (a number, never the names), and the dropped rows by reason;
- the rules that could not be evaluated from these files, and why;
- the **clients** (below), and the **usage** and **governed** aggregates.

**Clients.** One per distinct source, identified by a key:

| Key | Client | Stored label |
|---|---|---|
| `addr:<address>` | an IP address, in its canonical form | the address |
| `name:<name>` | a host name from the log | the name, lower case, no trailing dot |
| `plane:<name>` | a VEIL data plane | the name |
| `invalid:<12 hex>` | a source whose text is not a valid address or name | nothing; the first 12 hex digits of the SHA-256 of the raw text |

A name is valid when it is 1 to 253 bytes of `a-z 0-9 - _ .` (and, for a user
or device name taken from a proxy, `@` and `\`) after lower-casing, with every
label 1 to 63 bytes. Anything else (control characters, escape sequences, bidi
controls, spaces, a different script, a string over 253 bytes) becomes an
`invalid:` client. The raw text is never stored, printed or used.

A client also has `shared` (it is in `network_shared`), and:

- `users`: `none`, `one` (and the one user, lower case, valid as above) or
  `many`. At most two distinct users are tracked per client; the third makes it
  `many` and no name is stored;
- `ua_products`: for rows that matched the list, the user agent's product token
  (the text before the first `/` or space, `A-Za-z0-9._-`, at most 40
  characters, with its version when it is a short plain one), with a count. The
  16 tokens with the smallest SHA-256 are kept and `ua_truncated` says more
  existed. Choosing by hash makes the result the same whatever the row order.

**Usage.** One row per client, AI domain entry, UTC day and kind of evidence
(`via`): `dns-lookup`, `connection`, `proxy-request`:

| Field | Meaning |
|---|---|
| `category`, `shared` | the entry's category and shared flag when the import was read |
| `events` | lookups answered or unanswered, connections, or requests |
| `nxdomain` | lookups that the resolver answered with no such name; these are **not** events |
| `blocked` | requests that the proxy or DNS filter blocked; they are events |
| `bytes_out`, `bytes_in` | client to service and back, when the log has them |
| `first_seen`, `last_seen` | to the second, UTC |

The entry is the AI domain list's key, not the name the client asked for. A
query for `abc123.openai.azure.com` is stored as the entry `azure-openai`. No
other name is stored: the log's names that are not on the list are counted in
`names_not_in_list` and are gone. A name added to the list later is therefore
not found in an old import; import the logs again.

**Governed.** From a VEIL audit log, one row per plane, agent name (or empty),
UTC day: `calls`, `refused`, `redacted`, `monitor_only`, the API formats
(`anthropic`, `openai`), up to 16 model names, up to 16 MCP server names, and the
kinds of findings with counts. The key fingerprint, the path, the tool arguments
and notes are not read.

**Never stored:** a URL path or query, a request or response header other than
the user agent token, a user agent in full, the names of other sites, a query
name that is not an AI entry, a free-text field of any log. A value that is kept
passes the structural redaction of [redaction.md](redaction.md) before it is
written, and notes carry fixed codes and counts, never text from the input
(`TestNetworkImportStoresOnlyAggregates`, `TestNetworkURLPathNeverStored`).

**Limits of an import.** A set that would hold more than 100,000 clients,
4,000,000 usage rows or 100,000 governed rows is refused, and the message says
which limit and how many. [Reading the files](#reading-the-files) lists the input
limits.

The stored file is read back with the same bounds and checked against its
schema; the major version must be 1.

## Reading the files

**Accepted.** UTF-8 text. Plain, or gzip: a file is gzip when its first two bytes
are `1f 8b`, whatever its name. Zeek logs are written in TSV or JSON; a proxy
log is CSV with a header row; VEIL writes JSON lines.

**Limits.** Network logs are large, so the limits are high and everything is read
in a stream:

| Limit | Value |
|---|---|
| file as given | 512 MiB |
| file after decompression | 2 GiB |
| expansion of a gzip file | 100 times, checked once 16 MiB have come out |
| gzip members in one file | 16 |
| files and total size per command | 32 files, 4 GiB expanded |
| lines per command | 50,000,000 |
| one line | 64 KiB |
| distinct clients per import | 100,000 |
| usage rows per import | 4,000,000 |
| addresses remembered to join connections to lookups | 1,000,000 |
| answers read from one lookup | 64 |

**Refused** (exit 3, the whole set, nothing stored; the message names the file
and gives the counts):

| Condition | Code |
|---|---|
| over a size, expansion, member, file, line-total, client, usage-row or address limit | `too-large` |
| a gzip stream that is cut short, corrupt, or expands past its limit | `too-large` or `malformed` |
| UTF-16 (a byte order mark, or NUL bytes in the first KiB) | `encoding` |
| a tar, zip, 7z, xz, bz2, zstd or other archive | `not-an-export` |
| HTML, an error page, or a vendor error response | `not-an-export` |
| a Zeek TSV `#path` that is not the kind, or a file in which no row has the kind's required field | `wrong-kind` |
| a required column missing, or the header cut off | `missing-field` |
| a CSV header with a repeated name, or two columns that both fit one field | `ambiguous-header` |
| a CSV time with no zone and no `--tz` | `time-zone-unknown` |
| more than half of the lines unreadable | `mostly-unreadable` |
| more than 1 percent of the rows dated in the future | `clock-fault` |
| a stated window in the future, or `FROM` after `TO` | `bad-window` |
| a window that overlaps one already imported from the same source | `overlap` |
| the source not listed, or no scope, or the wrong tenant | see [Tenant binding](#tenant-binding) |
| the set is cut short and `--partial` was not given | `partial` |

**Dropped, not refused.** One hostile or damaged row must not block a month of
logs, and anyone on the network can send one. The row is dropped, counted by
reason in the manifest and in the output, and the first five line numbers per
reason are printed. Reasons: `bad-json`, `bad-field-count`, `line-too-long`,
`bad-encoding`, `bad-time`, `future-time`, `bad-address`, `bad-name`,
`out-of-scope`, `no-client`, `no-name`. A `bad-name` row still counts: its client
is kept (as `invalid:` when its own text is bad), and the name is counted in
`names_not_in_list`. A dropped row never creates or hides a client or an event.

**Not dropped.** A cell that starts with `=`, `+`, `-`, `@`, tab or carriage return
is text; no cell is stored except through the rules above, and `safeout`
neutralises every string in every output. A URL anywhere in a log is text. It is
never fetched, and its path is never read beyond the host.

**Order.** Rows may arrive in any order, files in any order. Nothing in the result
depends on it (`TestNetworkOrderIndependent`).

### Time windows and partial logs

Every import has an **observed window**: the earliest and the latest time of the
rows with a valid time (rows outside the tenant's scope count; they still show
what the log covered). It is the only period the import says anything about.

A set is **partial** when it may be cut short:

- a Zeek TSV file without its closing `#close` line (a log still being written,
  or one that was cut), and a gzip file that ends early;
- a JSON or CSV file whose last line is not complete;
- a stated `--covers` window that the rows end well inside: the last row is more
  than 10 minutes before `TO`, or the first more than 10 minutes after `FROM`;
- a VEIL file of exactly 1,000 lines (what `veilctl audit` returns when no limit
  is given) or exactly 100,000 lines (the most it returns), or with a line whose
  `audit_dropped` is not zero.

A CSV export carries no sign of being cut short. The import says so, and without
`--covers` it can only report the window it saw.

A partial set is refused unless `--partial` is given, as for the other importers.

A network import never proves absence:

- the census only ever **adds** observations from imports. A later import with no
  AI traffic from a client removes nothing; an earlier import stays what it was;
- a client or domain that an import does not show is "not seen in this window",
  never "stopped" or "does not use";
- the report states, for each source, the window it covers. A host with no
  traffic in the report is "not seen in the covered windows", and a source with no
  import in the last `host_stale_days` is stale and listed as such;
- `MS-040` fires on presence only. It has no condition that a missing log line can
  satisfy.

Two imports of one source must not cover the same time, or every count in the
overlap would be doubled. A window that overlaps the window of an import already
stored for the same source is refused (`overlap`); the rows' own window and the
stated `--covers` window both count and the message gives both
windows. Windows that touch (the second starts after the first ended) are fine.
An import of exactly the same files again (same digests) is a no-op with the
note "already imported". An import that is older than the newest import of its
source is accepted if it does not overlap, so that a gap can be filled later.

The census reads the usage days that fall inside `network_window_days` of the
snapshot time. Older days are ignored when `MS-040` is evaluated and are not shown
as current; the files stay on disk.

## The AI domain list

`internal/catalog/data/ai-domains.json`, format `muster.ai-domains/1.0`
([formats/ai-domains.schema.json](formats/ai-domains.schema.json)), is a list of
the names that AI services use, one entry per service, each with the vendor page
the name comes from. It replaces the `ai_domains` member of `catalog.json`: the
entries that are there move into the new file, and the next release removes the
old member and points `Catalog.AIDomain` at the new list.

An entry has:

| Field | Meaning |
|---|---|
| `key` | a stable ID such as `anthropic-api`, `[a-z0-9-]`, never reused |
| `match` | `exact`, `suffix` or `pattern`, with `domain` |
| `provider` | the company or platform, lower case |
| `category` | `model-api`, `agent-platform`, `coding-assistant`, `mcp-server`, `model-hub`, `chat-app` |
| `shared` | the name also serves things that are not AI (a website, a hub), so one lookup says little |
| `tools` | catalogue tool keys that call this endpoint by default (`claude-code`, `codex`, `gemini`, `openclaw`); empty when unknown |
| `source` | an `https` page of the vendor that names this host |
| `confirmed` | the host was read on that page |
| `retired` | no longer matches new imports; kept so that old imports still resolve their key |

**Matching** is on whole labels and never by substring, after lower-casing and
removing one trailing dot:

- `exact`: the name equals `domain`. `x.api.openai.com` is not `api.openai.com`.
- `suffix`: the name equals `domain` or ends with `.` and `domain`.
  `openai.azure.com` matches `res1.openai.azure.com` and does not match
  `openai.azure.com.evil.example` or `notopenai.azure.com`.
- `pattern`: `*` stands for part of one label only (`bedrock-runtime.*.amazonaws.com`,
  `*-aiplatform.googleapis.com`). It never crosses a dot.

**Which categories count.** `MS-040` is about software on a machine, so it counts
`model-api`, `agent-platform`, `coding-assistant` and `mcp-server` that are not
`shared`. `chat-app` (a person in a browser) and `model-hub` (a download site)
are listed in the report as informational use of AI and never raise `MS-040`. A
`shared` entry is counted and shown but is never the only reason for a finding.
`github.com` is not an entry: a name on no entry is not AI.

**The loader refuses a list that would match too much.** A `suffix` or `pattern`
entry, once a built-in set of shared apexes is removed from it (`amazonaws.com`,
`googleapis.com`, `azure.com`, `windows.net`, `cloudfront.net`, `github.com`,
`githubusercontent.com`, `herokuapp.com`, `vercel.app`, `workers.dev`,
`pages.dev`, `netlify.app`), must keep at least one label with four or more
literal characters (`bedrock-runtime`, `-aiplatform`, `openai`). A lone `*`
label, a second `*`, a `*` that is a whole label of an `exact` entry, an entry
under a public suffix, a name over 253 bytes or a repeated key refuses the file
(`TestAIDomainsRefuseBroadEntries`). The list has at most 2,000 entries.

**Versions.** `schema` is `muster.ai-domains/<major>.<minor>`; a new optional
field raises the minor and a change that breaks a reader raises the major. The
`version` of the data (`2026.12.1` style: year, month, counter) rises with every
change to an entry. The import stores the data version it used, and the snapshot
lists it in `versions` beside `catalog`. An entry that is changed keeps its key; a
removed entry is set `retired` and never deleted, so an old import's keys resolve.
The census looks every key up in the current list: category, `shared` and `tools`
come from the current entry; a key that is not in the list at all keeps the values
stored in the import, with a note. This follows the cloud and SaaS pages: the
catalogue is applied when the census is built.

Local extras go in `catalog.local.toml` (not read by this release) in the same
entry shape; a local entry wins over a built-in one with the same key and is
listed in the report's "configuration" section.

**Release check.** Before each release every entry is compared with its page; an
entry still marked `confirmed: false` fails the release checklist
(`TestAIDomainsAllConfirmed`, run with the release checks, not in the short
tests). Seed entries that were read for this page are marked below.

| Key | Match | Category | Shared | Source read |
|---|---|---|---|---|
| `anthropic-api` | exact `api.anthropic.com` | `model-api` | no | yes: [API overview](https://platform.claude.com/docs/en/api/overview) |
| `openai-api` | exact `api.openai.com` | `model-api` | no | **unconfirmed** |
| `gemini-api` | exact `generativelanguage.googleapis.com` | `model-api` | no | **unconfirmed** |
| `vertex-ai-global` | exact `aiplatform.googleapis.com` | `model-api` | no | yes: [Vertex AI REST reference](https://docs.cloud.google.com/vertex-ai/docs/reference/rest) |
| `vertex-ai-regional` | pattern `*-aiplatform.googleapis.com` | `model-api` | no | yes: same page |
| `azure-openai` | suffix `openai.azure.com` | `model-api` | no | yes: [Azure OpenAI reference](https://learn.microsoft.com/en-us/azure/foundry/openai/reference) |
| `azure-ai-foundry` | suffix `services.ai.azure.com` | `agent-platform` | no | **unconfirmed** |
| `bedrock-runtime` | pattern `bedrock-runtime.*.amazonaws.com` (and `-fips`) | `model-api` | no | yes: [Bedrock endpoints](https://docs.aws.amazon.com/general/latest/gr/bedrock.html) |
| `bedrock-agent-runtime` | pattern `bedrock-agent-runtime.*.amazonaws.com` (and `-fips`) | `agent-platform` | no | yes: same page |
| `bedrock-agentcore` | pattern `bedrock-agentcore.*.amazonaws.com` | `agent-platform` | no | **unconfirmed** |
| `perplexity-api` | exact `api.perplexity.ai` | `model-api` | no | yes: [Perplexity docs](https://docs.perplexity.ai/) |
| `mistral-api` | exact `api.mistral.ai` | `model-api` | no | **unconfirmed** |
| `cohere-api` | exact `api.cohere.com` | `model-api` | no | **unconfirmed** |
| `groq-api` | exact `api.groq.com` | `model-api` | no | **unconfirmed** |
| `deepseek-api` | exact `api.deepseek.com` | `model-api` | no | **unconfirmed** |
| `xai-api` | exact `api.x.ai` | `model-api` | no | **unconfirmed** |
| `openrouter` | exact `openrouter.ai` | `model-api` | yes | **unconfirmed** |
| `github-copilot` | suffix `githubcopilot.com` | `coding-assistant` | no | yes: [Copilot network settings](https://docs.github.com/en/copilot/managing-copilot/managing-github-copilot-in-your-organization/configuring-your-proxy-server-or-firewall-for-copilot) |
| `github-copilot-proxy` | exact `copilot-proxy.githubusercontent.com` | `coding-assistant` | no | yes: same page |
| `cursor-api` | exact `api2.cursor.sh` | `coding-assistant` | no | **unconfirmed** |
| `chatgpt-app` | exact `chatgpt.com` | `chat-app` | yes | **unconfirmed** |
| `claude-app` | exact `claude.ai` | `chat-app` | yes | **unconfirmed** |
| `huggingface` | exact `huggingface.co` | `model-hub` | yes | **unconfirmed** |

The entries of `catalog.json` carry over (Anthropic, OpenAI, Gemini, Vertex AI,
Azure OpenAI, Mistral, Cohere, Groq, DeepSeek, xAI, OpenRouter). Its Vertex AI
entry is a suffix of `aiplatform.googleapis.com`, which does not match a regional
host such as `us-central1-aiplatform.googleapis.com`; the `vertex-ai-regional`
pattern does. The list is a seed and is not complete.

## From log to client

A row gives a **client**: the machine or user the traffic is from.

| Source | Client | Where it comes from |
|---|---|---|
| `zeek-dns` | `addr:` | `id.orig_h` |
| `zeek-conn` | `addr:` | `id.orig_h` |
| `proxy-csv` | `name:` when the log has a device name, else `addr:` | the client name column, else the client address column |
| `veil-audit` | `plane:` | `--source` |

**Addresses** go through one parser (Go's `netip`) and are stored in canonical
form, so that every spelling is one client:

- IPv6 is compressed and lower case, whatever the log wrote
  (`2001:0DB8:0:0:0:0:0:1` and `2001:db8::1` are one client);
- an IPv4-mapped IPv6 address (`::ffff:10.1.2.3`) becomes the IPv4 address;
- a zone (`fe80::1%eth0`) is refused as a client address (`bad-address`): a
  link-local address means nothing outside its link;
- an IPv4 address with a leading zero in an octet (`010.1.1.1`), a port
  (`10.1.1.1:443`), a bracket, a prefix length, a name where an address is
  expected, `0.0.0.0`, `::`, a multicast or a loopback address is `bad-address`.
  A proxy column that holds `address:port` or `[address]:port` is split first,
  and then the address is checked;
- link-local and unspecified addresses are never usable as evidence of a host
  (see below), even when they parse.

**Names** are matched to the list as described under
[The AI domain list](#the-ai-domain-list). Before matching they are lower-cased,
one trailing dot is removed, and a name that is not 1 to 253 bytes of
`a-z 0-9 - _ .` with labels of 1 to 63 bytes, or that contains `*`, a percent
sign, a backslash, a space or any control character, is `bad-name` and matches
nothing. A Zeek TSV escape such as `\x00` is text, not an escape that Muster
decodes.

### Which host is it

A client is joined to a collected host **only by evidence**. The evidence is one
of three things, tried in this order, and the first kind that answers wins unless
two kinds disagree:

1. **Name.** The client is a name, and the name equals a collected host's
   recorded `hostname`, ignoring case, in whole. The name also matches when it
   equals the recorded `hostname` followed by one of the tenant's `network_scope`
   suffixes (`alice-mbp` and `.corp.acme.example` give `alice-mbp.corp.acme.example`).
2. **Address.** The client is an address that a collected bundle recorded for the
   host. A usage day is inside the address window when the day, from 00:00 to
   24:00 UTC, comes within `network_address_days` of the bundle's collection time. `Host` gains an optional list `addresses`: the unicast, non-loopback,
   non-link-local addresses of the interfaces that were up, at most 32, written
   at collection (an additive change to the bundle and snapshot formats, made by
   the collectors in a later release; until a collector writes them, this kind
   finds nothing). The address counts only for usage days within
   `network_address_days` of that bundle's collection time, because an address is
   leased, not owned. Outside that window the client stays unattributed, and the
   output says "address evidence out of date".
3. **Map.** A row of `network-clients.csv` names the client (`addr:...`, `name:...`
   or `plane:...`) and the host by its ID. The operator wrote it, as with
   `owners.csv`. A row whose host is not a collected host of this tenant is
   ignored with a note. A row never applies to a shared client.

The result for a client is one of:

| Result | When |
|---|---|
| matched | exactly one host by one kind of evidence, or by several kinds that agree |
| **unattributed** | no evidence, or the evidence is out of date |
| unattributed with a **conflict** | two hosts match, or two kinds of evidence name different hosts. Nothing is chosen and both are named in the detail |
| **shared** | the client address is in `network_shared`; evidence is not looked up at all |

**What is never evidence.** A guess is not evidence, and none of these is used:
a prefix or a short form of a name (`alice` for `alice-mbp`), a name that only
looks alike, a reverse DNS lookup (Muster makes none), the same subnet, the
same last octet, the same user name, a MAC address, the order of hosts in a
bundle list, or the host that was collected on the same day
(`TestNetworkHostMatchOnlyByEvidence`).

An **unattributed** client is a named client. It appears in the census as an
`observed-client` agent with no host, called by its address or its name (escaped),
and the report says it was not matched. It is not a host: it is not counted in host
coverage, it has no OS, no OS user and no bundle, and Muster does not invent one
(`TestNetworkUnattributedIsNotAHost`). A **shared** client is reported the same
way, marked shared, because a resolver or a NAT address stands for many machines.

A client is matched when the census is built, not when the log is read, so a host
collected after the import claims its earlier traffic. A host whose newest data is
over `host_stale_days` old is stale, and the census does not evaluate `MS-040` for
it (see [Rules](#rules)).

## Records

| Record | From network evidence |
|---|---|
| Agent | `agent_kind` `observed-client`; `tool` `network`; `name` the client label; no OS user; `host` is the matched host, else empty; confidence `observed`; ID `AgentID(tenant, host or "", "network", "", client key)` |
| Context | none |
| Permission, Capability, Credential, McpServer, Skill, Hook | none |
| Owner | see [Owners](#owners) |
| Source | one per stored import file, from the SHA-256 of its normalised rows; evidence entries point at it with a pointer to the usage row |

`observed-client` is an existing value of `agent_kind`. Its settings are in the
agent's modes: `user.net_providers` (provider names, one per line),
`user.net_entries` (the list keys), `user.net_first_seen`, `user.net_last_seen`,
`user.net_events`, `user.net_bytes_out`, `user.net_bytes_in`, `user.net_via`
(kinds of evidence), `user.net_sources`, `user.net_client` (`address`, `name`,
`shared`, `invalid`), `user.net_match` (`name`, `address`, `map`,
`unattributed`, `conflict`), `user.net_users` (`none`, `one`, `many`),
`user.net_ua` (the product tokens), `user.net_governed`
(the VEIL planes that saw it), `user.net_window` (the covered windows), `user.net_user` (the one user, when
`user.net_users` is `one`), `user.net_match_detail` (why a client is unattributed,
in words with counts) and `user.net_evidence_omitted` (usage rows not cited,
when a record holds its limit of 20 evidence entries). Each `user.net_entries`
line is `<key> <category> <shared or -> <events> <nxdomain>`: the analysis reads
it, so `MS-040` is decided from the model alone.
The ID follows from the client key, so a client keeps its ID across imports and
two tenants never share one (`TestNetworkIDsStable`).

**Attach or observe.** The census works out, for each client that matched a
host and for each provider it talked to, whether the provider is **explained**:

- A provider is explained on a host when the host has an enabled agent whose
  catalogue tool is in the entry's `tools` (Claude Code explains
  `anthropic-api`), or whose `agent_kind` is `framework-app`, `workflow-agent`,
  `local-assistant` or `ci-agent` (these call any provider and Muster cannot say
  which one from a log), or when the VEIL audit shows, for a plane that the map
  names for the host, an agent calling through VEIL (`user.net_governed`).
- **Explained traffic attaches.** It creates no record. The explaining agents get
  an evidence entry that names the entry key and the window, and `seen_running`
  becomes true when the traffic is a `connection`, a `proxy-request` or a VEIL
  call (a lookup alone does not show a program ran).
- **Unexplained traffic is an observation.** It becomes the host's
  `observed-client` agent, with the unexplained providers in its modes.
- A client with no host is always an observation, since nothing can explain it.
- Traffic in the categories `chat-app` and `model-hub`, and traffic to `shared`
  entries alone, makes no record. It is counted in a note and listed in the report
  as informational.

A VEIL audit's `agent` name joins to a census agent only through the registry
comparison of [census.md](census.md#registry-comparison): a registry entry whose
`attrs.muster_id` is an agent ID, or a line of `registry-map.toml`. A name alone
never joins two records. A name with no registry entry stays in the `governed`
rows and the report.

**In the census.** Each source is a scope, like a repository or a SaaS account:
`HostID(tenant, "network:" + source)`. The census takes every import that has a
usage day inside the window as an input, listed with its file name, SHA-256 and
window, with an optional `network` member naming the source (a minor addition to
the snapshot format, set by the code that reads it). A source whose newest window
ended over `host_stale_days` ago is stale. A network scope is not a host and does
not count in host coverage. The report has a section "Network evidence" with the
windows, the counts, the dropped rows, the clients that were not matched and the
rules that could not be evaluated.

## Owners

An `observed-client` is an observation, not an accountable agent, so `MS-100`
does not apply to it (`MS-040` is its finding). The owner is still worked out for
the report, from the first source that answers:

1. a row in `owners.csv` whose `account` is `network:<client key>`;
2. for a client matched to a host: the owner of the host's other agents, when they
   agree on one person, else the host's one non-shared OS user mapped as in
   [analysis.md](analysis.md#owners);
3. the user a proxy log named for the client, only when exactly **one** user was
   seen for it (`users` is `one`), recorded as `network-user`, the lower-case user
   name or e-mail as `own_...`;
4. none.

`network-user` is a new value of the census `owner_source`, an additive change.
A shared client, a client with many users and a name such as `admin`, `root`,
`svc...`, `noreply` or a device name is never an owner. A user seen in a log is
not proof of who ran a program; the report says "seen in the proxy log".

## Rules

| Rule | Condition (on the model) | Severity | Cites | Negative case (must not fire) |
|---|---|---|---|---|
| `MS-040` AI traffic without a known agent | an `observed-client` agent exists whose unexplained providers include at least one entry in the category `model-api`, `agent-platform`, `coding-assistant` or `mcp-server` that is not `shared`, with at least one event inside the window that is not `nxdomain` only, and the client is not shared. The host, if matched, is not stale | medium when the client is matched to a host; low when it is not | ASI10, MCP09 | see below |

`MS-040` is evaluated per `observed-client`: once for a host, with all its
unexplained providers listed, and once for each unattributed client. The
evidence is the usage rows (entry, day, kind of evidence, counts) and, for a host,
the list of agents that were looked at. The score is the existing default for the
severity (6 for medium, 0 for low) on the observed-client agent.

```
ms040(client):
  if client.shared:                           not raised            # resolver, NAT, proxy address
  if client.host is stale:                    not evaluated, noted  # its agents were dropped
  P = { entry in usage(client, window)
        where entry.category in {model-api, agent-platform, coding-assistant, mcp-server}
          and not entry.shared
          and (events - nxdomain) > 0 }
  U = { entry in P where not explained(client.host, entry) }
  if U is empty:                              not raised
  raise MS-040 (medium if client.host else low), evidence = usage rows of U
```

A positive fixture and a negative fixture exist for each of these:

| Case | Result |
|---|---|
| a collected host with only Claude Code and Codex, 40 lookups of `api.deepseek.com` | raised, medium |
| a collected host with no agent, connections to `api.anthropic.com` | raised, medium |
| an address with no evidence, lookups of `api.openai.com` | raised, low, as an unattributed client |
| a host with Claude Code and lookups of `api.anthropic.com` | not raised; Claude Code gets the evidence |
| a host with a `framework-app` agent and lookups of `api.mistral.ai` | not raised (explained) |
| lookups of `chatgpt.com` or `huggingface.co` only | not raised; listed as informational |
| lookups of `openrouter.ai` only | not raised (`shared`) |
| only NXDOMAIN answers for `api.openai.com` | not raised |
| lookups of `github.com`, which is on no entry | not raised |
| lookups by a resolver address in `network_shared` | not raised; reported as shared |
| a host whose bundle is older than `host_stale_days` | not evaluated; the report says so |
| usage older than `network_window_days` | not counted |
| a VEIL audit for a mapped plane, with a call through VEIL by an agent | not raised for that provider (explained) |
| two collected hosts with the same recorded name | client unattributed with a conflict, raised low |
| a host name that is only a prefix of the client's name | unattributed, never joined |
| a name such as `api.openai.com.evil.example` | not a match, nothing counted |

A host whose collection skipped files (`MS-902`) can have an agent that was not
read. `MS-040` still fires, since the riskier reading stands, and the finding's
detail says how many files were skipped.

`MS-040` replaces nothing. The rules about the agent itself (`MS-001` and the
rest) need a configuration and never run on an observation.

**What cannot be evaluated.** Every import records the rules it could not
evaluate, and the report prints them, so that no finding is not read as safe:

| Source | `MS-040` |
|---|---|
| `zeek-dns` | yes, for lookups; connections only through `zeek-conn` |
| `zeek-dns` and `zeek-conn` | yes, with bytes |
| `proxy-csv` | yes, for requests and blocked requests |
| `veil-audit` | not raised by itself: it names no domain. It only explains traffic |
| no import in the window | not evaluated: "no network source covers this period" |
| encrypted DNS (DoH, DoT) and traffic that bypasses the sensor | not visible; the report says a log shows only what it sees |

## Zeek dns.log and conn.log

The two logs of the open source network monitor Zeek. A DNS lookup is the main
signal; a connection adds bytes.

### Export steps

The administrator copies the finished logs of the period; Muster never reads a
live log.

```sh
# a folder for the copy; only the person running this can read it
umask 077 && mkdir network-export && cd network-export

# rotated logs, one file per hour; gzip is accepted as it is
cp /path/to/zeek/logs/2027-01-07/dns.*.log.gz  .
cp /path/to/zeek/logs/2027-01-07/conn.*.log.gz .
```

The folder of rotated logs and the names of the files depend on the installation
(the layout above is the one a zeekctl install uses; **unconfirmed** for other
setups). Do not use the `current` folder: its files are not closed and the set is
then partial. Give one file per kind per command, or several of the same kind (the
hour files of one day). Delete the folder once the import has succeeded.

### Files and fields

Zeek writes either tab-separated text or JSON. Field names are those of the
[`conn.log`](https://docs.zeek.org/en/master/logs/conn.html) and
[`dns.log`](https://docs.zeek.org/en/master/logs/dns.html) pages.

| Kind | Field | Name | Required |
|---|---|---|---|
| both | time | `ts` | yes |
| both | client address | `id.orig_h` | yes |
| `zeek-dns` | query name | `query` | yes |
| | answer code | `rcode_name` | no |
| | answers | `answers` | no |
| | answer lifetimes | `TTLs` | no |
| | rejected | `rejected` | no |
| `zeek-conn` | responder address | `id.resp_h` | yes |
| | bytes from client | `orig_bytes` | no |
| | bytes from responder | `resp_bytes` | no |
| | protocol | `proto` | no |

**TSV.** The header lines start with `#`. `#separator` is read as written
(`\x09`), `#set_separator`, `#empty_field` and `#unset_field` are read and used,
`#path` must be `dns` or `conn` for the kind, and `#fields` names the columns.
Several header blocks in one file (logs joined with `cat`) each start a new block;
a block with a different `#fields` line changes the columns from there. The file
is complete when it ends with `#close`. An unset field (`-` by default) and an
empty one are "absent". A row with a different number of cells than its `#fields`
is `bad-field-count`.

**JSON.** One object per line, as Zeek writes with `LogAscii::use_json`. The
connection ID is the flat names `"id.orig_h"`, as the Zeek pages show; a nested
`"id": {"orig_h": ...}` is also read (**unconfirmed** for current Zeek). A
member that appears twice in one line makes the line `bad-json`.

**Time.** `ts` is epoch seconds with a fraction (the default, `TS_EPOCH`),
milliseconds (`TS_MILLIS`) or an ISO 8601 string (`TS_ISO8601`). A value that is
not finite, negative, before 2015-01-01 or more than a day after the import is
`bad-time` or `future-time`.

### Records and joining

- A DNS row gives an event for the entry that `query` matches. A row whose
  `rcode_name` is `NXDOMAIN` or whose `rejected` is true counts only as
  `nxdomain`. A query that got no answer is an event: the client asked.
- **Connections** carry no name, so they join to lookups. A connection counts for
  an entry when the **same client** looked up a name of that entry and the answer
  held the connection's responder address, and the connection started no more
  than `max(TTL, 300 s)` after the lookup, at most 3600 s. When the same client
  and address were also answered for a name that is not on the list, or for two
  entries, the address is ambiguous (a shared front end) and the connection is not
  attributed: its bytes go into `bytes_unattributed`, a number in the manifest.
  Only the first 64 answers of a lookup are read, and only address answers;
  a name in the answers (a CNAME) is skipped, since the lookup's own query name
  is the name the client asked for.
- A client address in `network_shared` is a shared client, as in the rule above.
  A DNS log taken behind a recursive resolver shows only the resolver as client;
  list it in `network_shared` and the traffic is reported as shared.
- Bytes are `orig_bytes` and `resp_bytes`; an unset one is zero and counted as
  `bytes-unknown`.

### Hostile and partial logs

A TSV file with `#close` missing is partial. A gzip member that stops early is
partial or `malformed`. A `#fields` line of 10,000 columns, a header that repeats
10,000 times, a `\x`-escaped name, a name of 100,000 bytes and a JSON line of
deeply nested arrays are all bounded by the line limit and dropped as described
above. A `query` such as `a.b.c...` with 120 labels is `bad-name`. A log of
another tenant's sensor is caught by the scope check, as far as addresses allow.

### Tests

| Test | Proves |
|---|---|
| `TestZeekTSVHeaderBlocks` | several header blocks, a changed `#fields`, a changed separator and unset markers read correctly |
| `TestZeekJSONFlatAndNested` | both shapes give the same rows; a repeated member drops the line |
| `TestZeekTimeForms` | epoch, milliseconds and ISO 8601 agree; NaN, negative and huge values are dropped |
| `TestZeekUnterminatedIsPartial` | no `#close`, or a truncated gzip, is partial and refused without `--partial` |
| `TestZeekWrongPathRefused` | a `conn` file given as `zeek-dns` is refused |
| `TestZeekConnJoinNeedsSameClientAndWindow` | another client's lookup, a later connection and an old lookup attribute nothing |
| `TestZeekConnSharedAddressUnattributed` | an address that also served a name not on the list is not attributed |
| `TestZeekNXDomainIsNotTraffic` | NXDOMAIN and rejected lookups give no event |
| `TestZeekAnswersBounded` | 10,000 answers in one lookup stay bounded |

## Proxy CSV

URL and DNS logs of proxies, secure web gateways, DNS filters and firewalls,
exported as CSV. Each product names its columns differently, so Muster reads
the header and maps it with an alias table. It never reads a file without a
header row.

### Export steps

The administrator uses the product's own report or log export, picks the columns
below, the time range and the CSV form, and saves the file as UTF-8. In Windows
PowerShell `>` writes UTF-16, so use `Export-Csv -Encoding utf8`. Each product
names a setting for the time zone of its times; the operator gives that zone with
`--tz` when the export does not write one. Products that write space- or
tab-separated lines (a Squid `access.log`, a W3C extended log) are not CSV and are
refused (`not-an-export`); export them again with a comma-separated format that
has a header row.

### Fields and header aliases

Headers are compared ignoring case, spaces, `_`, `-` and `.`. A header that
matches no alias is not read; its name is listed in the manifest. "Source" says
where the name was read: a vendor page that was opened for this page, or
**unconfirmed**.

| Field | Accepted headers | Required |
|---|---|---|
| time | `time` (Zscaler, [NSS web log fields](https://help.zscaler.com/zia/nss-feed-output-format-web-logs): date and time, no zone), `datetime` (Cloudflare Gateway DNS, [dataset](https://developers.cloudflare.com/logs/logpush/logpush-job/datasets/account/gateway_dns/): ISO 8601, UTC), `receivetime` (Palo Alto Networks, [traffic log fields](https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-admin/monitoring/use-syslog-for-monitoring/syslog-field-descriptions/traffic-log-fields): format and zone **unconfirmed**), `timestamp` (**unconfirmed**), `generatedtime` (**unconfirmed**) | yes |
| client address | `cip` (Zscaler), `sourceaddress`, `sourceip` (Palo Alto Networks 11.1 and 8.1), `srcip` (Cloudflare Gateway: the public source address), `clientip` (**unconfirmed**), `internalip` (**unconfirmed**) | one of client address or client name |
| client name | `devicehostname` (Zscaler), `devicename` (Cloudflare Gateway) | one of client address or client name |
| destination name | `host` (Zscaler), `queryname` (Cloudflare Gateway), `domain` (**unconfirmed**), `destinationhost` (**unconfirmed**) | one of destination name or URL |
| URL | `url` (Zscaler: no `http://` prefix), `requesturl` (**unconfirmed**), `urlfilename` (Palo Alto Networks URL log, **unconfirmed**) | one of destination name or URL |
| bytes to the service | `reqsize` (Zscaler), `bytessent` (Palo Alto Networks: client to server), `sentbyte` (**unconfirmed**) | no |
| bytes from the service | `respsize` (Zscaler), `bytesreceived` (Palo Alto Networks), `rcvdbyte` (**unconfirmed**) | no |
| user | `login` (Zscaler: an e-mail address), `sourceuser` (Palo Alto Networks), `email` (Cloudflare Gateway), `user`, `username` (**unconfirmed**) | no |
| user agent | `ua` (Zscaler), `useragent` (**unconfirmed**) | no |
| action | `action` (Zscaler, Palo Alto Networks, Cloudflare Gateway: values such as allowed and blocked) | no |

Some common headers are **deliberately not aliases** because they mean different
things in different products: `hostname` (a client in one product, the destination
in another), `identity` and `mostgranularidentity` (a user or a device), `src` and
`dst`, `bytes` and `totalsize` (totals that cannot be split). They are used only
with `--column`, and the output names the header that was used.

- A destination name wins over a URL's host when both are present; if they
  differ, the row counts for both, as the riskier reading.
- A URL is reduced to its host before anything else: its scheme, userinfo, port,
  path and query are dropped and never read further. A host of the form
  `host:port` or `[ipv6]:port` is split, and an IP address as host is not a name
  and matches nothing.
- Times: ISO 8601 with a zone or `Z`; epoch seconds or milliseconds; Zscaler's
  `Mon Jun 20 15:29:11 2022`; `YYYY/MM/DD HH:MM:SS`. A time with no zone is
  read in `--tz`. A local time that does not exist or occurs twice at a clock
  change is read as its first instant and counted in a note. These forms beyond
  the first are **unconfirmed** until checked on a real export.
- Action: a value that reads as blocked, denied or dropped counts in `blocked`
  and is still an event; any other value, or none, is an event. The agent that
  was blocked is still there.
- A client address in `network_shared` is a shared client. A proxy's own address
  as the client (a chained proxy) must be listed there.
- A cell is read only for a field in the table. All other cells are dropped
  unread.

### Records

Per [Records](#records). The client is the device name when the log has one, else
the address. A `user` fills `users`. A user agent fills `ua_products`.

### Hostile and partial exports

A header cell with a formula (`=cmd`), with a control character or longer than
200 characters is listed by a cleaned and cut name and never used as an alias.
Two headers that fit one field refuse the set (`ambiguous-header`) unless
`--column` picks one. A row with more cells than the header is `bad-field-count`.
A user agent or user with an escape sequence or a bidi control is stored as
`invalid` or dropped to its token (`TestNetworkHostileStringsEscaped`). A CSV
with no row after the header is an empty import: it is stored with zero events
and says so.

### Tests

| Test | Proves |
|---|---|
| `TestProxyAliasesPerProduct` | the Zscaler, Palo Alto Networks and Cloudflare Gateway header sets each read to the same fields |
| `TestProxyAmbiguousHeaderRefused` | two aliases for one field refuse the set; `--column` resolves it |
| `TestProxyUndecidedHeadersNotAliases` | `hostname` and `identity` are read only with `--column` |
| `TestProxyURLReducedToHost` | path, query, port and userinfo are never stored; an IP host matches nothing |
| `TestProxyTimeZoneRequired` | a time with no zone is refused without `--tz`, read in it with it |
| `TestProxyBlockedIsStillAnEvent` | a blocked request counts and is marked |
| `TestProxyFormulaHeaderNeverAlias` | a formula or control character in a header is not an alias and is not echoed raw |
| `TestProxyNotCSVRefused` | a Squid access line, a W3C log without commas and an HTML page are refused |

## VEIL audit log

VEIL, the AI firewall of the same family, writes one JSON line for each model
call and each MCP message. A line says what VEIL did, and for which agent when
AgentShield is on. It names **no host and no domain**, so it never raises
`MS-040`. It shows which agents go through VEIL, and it explains traffic the
other logs show.

### Export steps

From the control plane, for one plane:

```sh
umask 077 && mkdir network-export && cd network-export
veilctl audit -plane ci-runners -since 24h -limit 100000 > veil-audit.jsonl
```

The control plane returns 1,000 lines when no limit is given, at most 100,000, and
does not say if more exist. Muster therefore treats a file of exactly 1,000 or
exactly 100,000 lines as partial.
From a data plane, copy the file that its `audit` setting names. The data plane
file holds every line of that process. Give one plane per command: the lines carry
no plane name, so the plane in `--source` is the operator's claim.

### Fields

| Field | Name | Used for |
|---|---|---|
| time | `ts_ms` (milliseconds since the epoch) | the window and the day; required |
| outcome | `action` (`forwarded`, `redacted`, `refused`, `limited`, `blocked`, `held_back`, `shield_denied`, `shield_held`, `unchecked`, and the `would_...` forms) | `calls`, `refused`, `redacted`, `monitor_only`; required |
| kind | `kind` (`mcp`, or absent for a model call) | which fields follow |
| API format | `format` (`anthropic`, `openai`) | `formats` |
| model | `model` | `models`, cut at 100 characters |
| MCP server | `server` | `servers`, cut at 100 characters |
| agent | `agent` (AgentShield) | the `governed` row's agent name |
| findings | `findings[].kind`, `findings[].count` | kinds of findings and counts |
| dropped lines | `audit_dropped` | marks the window as having gaps |

The `would_...` actions (monitor mode) count in `monitor_only`, not in
`refused`. `key`, `path`, `args`, `note`, `rule` and `decided_by` are not read.
A line that is not a JSON object, has no `ts_ms` or has no `action` is dropped.
The agent name is a name as defined above; one that is not valid is dropped to
empty.

### Records

A `governed` row records that a plane saw calls on a day. For the census:

- the plane is a client `plane:NAME`; it is joined to a host only through the map
  file (`plane:NAME,hst_...`), because VEIL records no host. A plane with no map
  row is reported and explains nothing;
- an agent name is joined to a census agent only through the registry comparison;
- a call through VEIL that a mapped host shows makes the host's providers
  explained for the formats it used: `anthropic` for `anthropic-api` and the other
  entries of provider `anthropic`, `openai` for provider `openai`. A route
  that VEIL sends to another provider is not known to Muster, so no other
  provider is explained.

### Hostile and partial logs

`audit_dropped` above zero, or a file of exactly 1,000 or 100,000 lines, is partial. A
line with a huge `findings` list, a model name of 10 MB and an `agent` full of
escape sequences is bounded by the line limit and the name rule. A forged line
from another plane cannot name a host and so cannot attach to one; it can only add
to the plane the operator named, which is why a mismatched export is the
operator's error and is noted in the output.

### Tests

| Test | Proves |
|---|---|
| `TestVeilAuditFieldsRead` | model and MCP lines of the shapes in VEIL's docs give the rows |
| `TestVeilAuditNeverReadsPathsOrArgs` | a canary in `path`, `args` and `note` is nowhere under `MUSTER_HOME` |
| `TestVeilAuditDroppedLinesPartial` | `audit_dropped` above zero, and files of exactly 1,000 or 100,000 lines, are partial |
| `TestVeilAuditPlaneNeedsMap` | a plane with no map row is reported and explains nothing |
| `TestVeilAuditAgentNeedsRegistryEntry` | an agent name joins only through the registry comparison |
| `TestVeilAuditMonitorModeNotCounted` | `would_...` lines are `monitor_only` |

## Hostile inputs

| Input | What happens |
|---|---|
| a log far over the limits | `too-large` with the count; memory is bounded by the limits, not by the file |
| a gzip bomb (a few KiB that expand to gigabytes) | expansion over 100 times or 2 GiB refuses at the point it is crossed |
| a tar, zip or other archive | `not-an-export` |
| newlines, carriage returns, ANSI escapes, bidi controls or a NUL in a host name, user or user agent | the client becomes `invalid:`, a user or token is dropped; no raw text is stored; every output goes through `safeout` |
| a CSV header cell that is a formula or holds control characters | never an alias; shown cleaned and cut |
| a name with 120 labels, 100,000 bytes, a `*`, or a look-alike (`api.0penai.com`, `api.openai.com.evil.example`) | `bad-name` or no match; matching is on whole labels |
| a wildcard-heavy list entry | the loader refuses it |
| a timestamp in the future, before 2015, NaN, or negative | the row is dropped and counted; over 1 percent in the future is `clock-fault` |
| IPv6 in any spelling, IPv4-mapped, zoned, with a port or brackets | one canonical form, or `bad-address` |
| millions of distinct clients | the client limit refuses the set; clients outside scope were dropped before they were counted |
| the same row repeated a million times | it counts a million events and still raises one finding; no rule has a threshold that a repeat can cross, because one event is enough |
| a log that names another tenant's addresses or names | out-of-scope rows dropped; over 10 percent refuses (`wrong-tenant`) |
| a header repeated or a `#fields` line changed halfway | read as a new block (Zeek) or refused (CSV) |
| a file given as the wrong kind | `wrong-kind` |

## Security properties and their tests

These run for every source.

| Property | Test |
|---|---|
| only aggregates are stored; a canary in a query name, user agent, URL path, user or free-text field is nowhere under `MUSTER_HOME` or in output | `TestNetworkImportStoresOnlyAggregates` |
| a URL path, query, port or userinfo is never stored | `TestNetworkURLPathNeverStored` |
| a source that the tenant does not list is refused | `TestNetworkUnlistedSourceRefused` |
| rows outside the tenant's scope are dropped and counted, never stored | `TestNetworkOutOfScopeDropped` |
| a log mostly from outside the scope is refused; `--filter-scope` drops instead | `TestNetworkForeignLogRefused` |
| one tenant's import never appears in another's census or report | `TestNetworkTenantIsolation` |
| a client is joined to a host only by a name, a recorded address or a map row | `TestNetworkHostMatchOnlyByEvidence` |
| two hosts, or two kinds of evidence that disagree, leave the client unattributed | `TestNetworkConflictingEvidenceUnattributed` |
| an address is evidence only inside the address window | `TestNetworkAddressEvidenceExpires` |
| a shared address is never matched to a host and never raises `MS-040` | `TestNetworkSharedAddressNeverMatched` |
| an unattributed client is named and is not a host | `TestNetworkUnattributedIsNotAHost` |
| a partial set is refused without `--partial` | `TestNetworkPartialRefused` |
| a partial or later import removes no observation, owner or agent | `TestNetworkPartialNeverProvesAbsence` |
| a missing log line never causes a finding or closes one | `TestNetworkAbsenceNeverFires` |
| an overlapping window from the same source is refused; the same files again is a no-op | `TestNetworkOverlapRefused` |
| every limit refuses and reports its count | `TestNetworkLimitsRefused` |
| a decompression bomb is refused where it crosses the limit | `TestNetworkDecompressionBombRefused` |
| an archive, an HTML page and UTF-16 are refused whole | `TestNetworkMalformedRefused` |
| a damaged or hostile row is dropped and counted, and the rest is read | `TestNetworkBadRowsDropped` |
| hostile names, users and user agents are escaped or dropped in every output | `TestNetworkHostileStringsEscaped` |
| a future, ancient or non-finite time is dropped, and over 1 percent in the future is refused | `TestNetworkFutureTimeDropped`, `TestNetworkClockFaultRefused` |
| every spelling of an address is one client | `TestNetworkAddressForms` |
| domain matching is on whole labels, case-insensitive, one trailing dot | `TestNetworkDomainMatchIsLabelBounded` |
| an NXDOMAIN lookup is not traffic | `TestNetworkNXDomainIsNotTraffic` |
| usage older than the window is not counted | `TestNetworkWindowExcludesOldUsage` |
| file, row and page order change nothing, including the kept user agent tokens | `TestNetworkOrderIndependent` |
| IDs are stable across imports and differ per tenant | `TestNetworkIDsStable` |
| a shared client, a client with many users and a shared account are never owners | `TestNetworkOwnerNeedsOneUser` |
| `MS-040` fires for each positive fixture and for none of the negative ones | `TestMS040Fixtures` |
| `MS-040` is not evaluated for a stale host, and the report says so | `TestMS040StaleHostNotEvaluated` |
| a provider is explained only by a tool in the entry's `tools`, or an agent kind that calls any provider, or VEIL | `TestMS040ExplainedProviders` |
| the AI domain list refuses wildcard-heavy, repeated and over-long entries | `TestAIDomainsRefuseBroadEntries` |
| the AI domain list follows its schema, and the version is recorded in the import | `TestAIDomainsSchema`, `TestNetworkImportRecordsListVersion` |
| a retired or removed key still resolves an old import | `TestAIDomainsRetiredKeyResolves` |
| every entry has been read on its page (release check) | `TestAIDomainsAllConfirmed` |
| the importers open no network connection and start no process | `internal/archtest` |

**Fuzz targets**, each with a seed corpus of the fixtures and the hostile cases
above: `FuzzZeekTSV`, `FuzzZeekJSON`, `FuzzProxyCSV`, `FuzzVeilAudit`,
`FuzzGzipStream`, `FuzzAddressParse`, `FuzzDomainMatch`, `FuzzAIDomainsLoad`,
`FuzzNetworkImportDecode`. A target must never panic and never run past the limits above.

Each rule has a positive and a negative fixture, and a planted mistake in each
condition must make a test fail. Fixtures are written by hand from the documented
shapes, hold no real data, and build any secret-shaped canary at run time. The
new parser package, `internal/network`, gets a row in the layer table of the
architecture test: it may import `model`, `catalog`, `redact`, `safeout` and
`tenant`, and no network or process package.

## Schemas and their tests

Two schemas are added in [formats/](formats/):
[network-import.schema.json](formats/network-import.schema.json) for the stored
import, and [ai-domains.schema.json](formats/ai-domains.schema.json) for the
list. `TestEveryFormatSchemaCompiles` in `internal/testkit/schemacheck` already
compiles every schema in that folder, so both are checked to use only the
keywords the checker knows. No test yet validates a document against either of
them; `TestAIDomainsSchema` and `TestNetworkImportSchema` are added with the code
that reads and writes the files, as for `saas-import.schema.json`. The rows of a
stored import are checked for the key sets and bounds that the schema states, and
the loader additionally checks what a schema cannot say (unique keys, the
wildcard rules above).
