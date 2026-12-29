# Low-code platforms

An administrator exports what a low-code platform knows about its workflows and
agents, and `muster import-lowcode` reads those files. Three platforms are
covered: n8n, Zapier and Salesforce Agentforce. Muster never calls a platform's
API: the export steps below are run by the customer's administrator, with the
administrator's own tools and sign-in.

Every file is hostile input. It may be edited, cut short, from another account,
or built to break a parser or a report. A workflow is also a program: it can
hold code, expressions, webhook addresses and secrets that a person typed into a
field. Muster reads such a file as data and never runs, evaluates or fetches
anything in it.

Nothing here is built yet. Vendor pages were read on 2026-12-29; they change, so
a name marked **unconfirmed** has to be checked on a real export before its
parser ships. A name is also marked **unconfirmed** when the only description of
it is not from the vendor. The vendor pages that this page relies on are listed
with each platform. The Salesforce developer pages refused an automatic fetch;
their field names were read from indexed copies of the same pages, and each one
is checked against the live page before the parser ships.

## The command

```
muster import-lowcode PLATFORM --tenant SLUG --account ID KIND=PATH [KIND=PATH...]
       [--exported-at TIME] [--partial] [--complete] [--column FIELD=HEADER]...
```

| Platform | Account ID | Required kinds | Optional kinds |
|---|---|---|---|
| `n8n` | host name of the instance | `n8n-workflows` | `n8n-users` |
| `zapier` | a name the operator chooses | `zapier-zaps` or `zapier-agents` or `zapier-mcp` | `zapier-connections`, `zapier-members` |
| `agentforce` | the organisation ID | `sf-org`, `agentforce-metadata` | `agentforce-agents`, `salesforce-users`, `salesforce-permissions` |

- The kind is given by the operator and never guessed from content or file name.
  It must belong to the platform.
- `PATH` is a file. The one exception is `agentforce-metadata`, whose `PATH` is
  the folder that `sf project retrieve start` wrote (see
  [Agentforce](#agentforce)).
- All paths of one command are one import set for one account, imported whole or
  not at all. A kind given twice means more pages of the same thing.
- A missing optional file means "not examined", never "none".
- `--column` maps a field to a CSV header when the platform's header is not in
  the alias table, as for `import-saas`. It names a header; it cannot change how
  a value is read.
- `--exported-at` defaults to the oldest file modification time. A time in the
  future is refused.
- `--partial` allows a set that a file says is cut short. `--complete` is the
  operator's statement that a Zapier Zap export holds every user's Zaps (see
  [Zapier](#zapier)). Neither flag changes how a value is read.

**Why a new command and not a vendor of `import-saas`.** The SaaS importers join
tables of grants, apps and owners by ID. These exports are graphs: a workflow is
nodes joined by connections, a Zap is steps, an Agentforce agent is a set of
metadata files that name each other. What the agent can do comes from node,
step and action types, and who can start it comes from a trigger, not from a
grant. Header aliases and `--column` mean little for most of the files. The
stored format, the catalogue, the account check and three of the four rules
differ. What the two commands share is the discipline: account binding, one set
imported whole, partial exports never proving absence, one scope per account in
the census, and the same redaction and output rules. The code reuses the shared
packages and not the SaaS row model.

## Account binding

One customer's export must never enter another customer's census. `tenant.toml`
gains a list of the accounts this tenant owns, as `saas_accounts` and
`cloud_accounts` do:

```toml
lowcode_accounts = [
  "n8n:n8n.acme.example",                    # host name of the instance
  "zapier:acme",                             # a name the operator chooses
  "agentforce:00D000000000000EAA",           # organisation ID, 15 or 18 characters
]
```

`--account` must be listed for the platform, or the command exits 3 and reads
nothing. `lowcode_accounts` is an added optional field of `muster.tenant/1.1`;
the tenant schema changes with the code that reads it.

| Platform | Checked in the files | Result |
|---|---|---|
| `agentforce` | `sf-org` must hold exactly one organisation, and its ID must equal `--account` on the first 15 characters, which are case-sensitive (the last three characters of an 18-character ID are a case-insensitive checksum, so they decide nothing) | a different ID refuses the set |
| `n8n` | nothing: the files carry no instance identifier | the operator's `--tenant` and `--account` are the only control |
| `zapier` | nothing: no account identifier is documented in any export | the same |

For the last two the import output says so. For Zapier, an owner address in
`zapier-connections` whose domain differs from the domains of the other owner
addresses in the same files is noted and not refused, because an account can
hold several domains.
Sandbox and production organisations have different IDs and are listed
separately; `user.lowcode_sandbox` records which one `sf-org` says it is.

## What is stored

The original files are **not** kept. An n8n credentials export, a Zap that holds
an API key in a header, a webhook address and a Salesforce access token are all
secrets, and a copy of the export would be a copy of them.

Each import writes one file,
`tenants/<slug>/lowcode/<UTC time>-<platform>-<digest>.json.gz`, mode 0400, in
the format `muster.lowcode-import/1.0`
([formats/lowcode-import.schema.json](formats/lowcode-import.schema.json)):

- a manifest: tenant, platform, account, export and import times, whether it is
  partial, and for each input file its kind, SHA-256, size, row and page counts
  and the **names** of fields that were present and not read (at most 100 names,
  each cut at 200 characters, token shapes redacted); for the metadata folder
  also how many files were read and how many were ignored;
- the rules that could not be evaluated from these files, and each limit that
  cut a reading short, with its count;
- normalised rows, each pointing at its input file (files sorted by kind and
  digest, so the argument order changes nothing).

| Rows | Hold |
|---|---|
| `agents` | stable ID, kind, name, state, agent type, audience, run-as identity, project or folder, the reasons it is an agent, times |
| `nodes` | agent, node or step ID and name, type, role, disabled, resource and operation, whether the model chooses to run it, endpoint, whether the endpoint holds a literal credential, approval, called workflow or invocation target, names of fields that held an expression |
| `triggers` | agent, node, kind, authentication, IP allowlist, methods, the shape of the path (generated, custom, empty, dynamic) |
| `credential_refs` | agent, node, credential type, name and ID, as the file gives them |
| `literals` | agent, node, the path inside the node, guessed kind, length class and fingerprint under the tenant's collection key |
| `owner_links`, `users`, `connections`, `grants` | the owner fields, the platform's users, Zapier connections, Salesforce permission sets of the agent users |

**Never stored.** Prompts, system messages and instructions; the text of code
nodes and code steps; pinned data and static data; execution data; credential
values of any kind; the path of a webhook (its shape is stored, not the path);
parameter values that the importer does not read. Kept values pass the structural
redaction pass of [redaction.md](redaction.md). A parameter path or a header name
that comes from the file is itself redacted, because a secret can sit in a map
key. Maps keyed from the file are stored as arrays of pairs.

The catalogue is applied when the census is built, not when the files are read,
so a newer Muster reads an old import with what it knows now. The stored file is
read back with the same bounds it was written with and checked against its
schema; the major version must be 1.

## Reading the files

**Accepted.** UTF-8 JSON or CSV, with or without a byte order mark. A CSV has a
header row; names are compared ignoring case, spaces, `_` and `-`. For
`agentforce-metadata`, XML files and `.agent` files below the folder (see
[Agentforce](#agentforce)). A JSON file may hold one document, or several one
after another when a shell loop wrote them. Member names are matched exactly.

**Limits.** 32 MiB per file, 128 MiB and 32 files per command, 100,000 rows,
4,000,000 JSON values and 64 levels of nesting per file. For n8n: 20,000
workflows per set, 2,000 nodes per workflow, 8 levels of called workflows. For
the metadata folder: 20,000 files, 4 MiB per file, 256 MiB in all, 12 levels of
folders. A string over 64 KiB (a code node, a prompt) is dropped with a note
and the element is kept: a long value that is not read is no reason to refuse.

**Refused** (exit 3, nothing from the set is imported; the message names the file
and the reason):

| Condition | Message includes |
|---|---|
| over a size, row, value, nesting, workflow, node or file limit | `too-large` and the count |
| UTF-16 or bytes that are not UTF-8 | `encoding` and how to export as UTF-8 |
| not JSON or CSV, or cut short; XML with a document type that declares entities; a row with more cells than the header | `malformed` and the position |
| a required member or column missing from every element | `missing-field` and the names found |
| the same CSV header twice, or two aliases of one field with different values | `duplicate-header` and both names |
| HTML, an error response, an archive, an ordinary document | `not-an-export` and what was found |
| a credentials export (see below) | `credentials-file` |
| an account value different from `--account` | `account-mismatch` and the two values, escaped |
| a folder that is not a folder, or a path that leaves it | `unsafe-path` |
| older than the newest import of the same account | `older-than-imported` and both times |

**A credentials export is refused and never read further.** The n8n
`export:credentials` command writes items with `type` and `data` and no `nodes`.
The importer recognises that shape by member names only, stops, names the file,
and tells the administrator to delete it and to run no command with
`--decrypted`. No value from it is stored or printed. The same applies to a
`sf org display` result, which holds an access token: the export steps use a
query instead, and a file with an `accessToken` member is refused.

**Not refused.** Dropping these would hide an agent:

- A value of the wrong kind (a number where an authentication setting belongs,
  an expression where a boolean `disabled` belongs): the element is kept, a note
  is raised, and the riskier reading is taken: authentication `none`, node
  enabled, capability `unknown-tools`.
- A member that appears twice in one JSON object: the riskier of the readings is
  taken, with a note. Order decides nothing.
- Two workflows, steps or agents with one ID: the union of their nodes and
  triggers; `disabled` only when both say so.
- A workflow that calls another workflow that is not in the set: kept, with a
  note and `unknown-tools`.
- A cell that starts with `=`, `+`, `-`, `@`, tab or carriage return: text,
  flagged. `safeout` neutralises it in every output.
- A URL, a path or a host name anywhere in an export: text. It is never fetched
  and never resolved.
- Anything that looks like code or an expression (`{{ ... }}`, `={{ ... }}`,
  `${...}`, a code node, an Apex class name): text. It is never evaluated.

**Partial exports.** A set is partial when a file says more results exist and
no file in the set completes it:

| Platform | Marker of a further page |
|---|---|
| `n8n` | a non-empty `nextCursor` ([paging](https://docs.n8n.io/connect/n8n-api/pagination)) |
| `zapier` | none is documented; see Zapier |
| `agentforce` | `done` false, or `totalSize` larger than the number of records, in a query result (the member names are **unconfirmed**) |

Several pages of one kind are joined when exactly one of them has no next marker;
the output says "joined from N pages; a missing middle page cannot be detected".
A partial set is refused unless `--partial` is given. CSV files, the n8n
command-line export and the metadata folder carry no sign of being cut short;
the import says so for each. An export older than the newest stored import of
the account is refused, and a census that already read a newer import leaves an
older one out.

A partial import **never proves absence**. The census joins it with the last
complete import of the same account, keeps each agent, trigger, node and owner
that one had and this one lacks, marks the agent `lowcode_carried`, and says how
many were carried. No owner is called departed because a partial or absent users
export lacks them.

## From node, step and action to capability

A built-in file `internal/catalog/data/lowcode.json`, format
`muster.lowcode-catalog/1.0`
([formats/lowcode-catalog.schema.json](formats/lowcode-catalog.schema.json)),
says what a node type, a Zapier step or an Agentforce action type lets an agent
do. The classes are the ones the SaaS scope table and the cloud catalogue use
(`read-private-data`, `ingest-untrusted`, `communicate-out`, `execute-code`,
`write-data`, `manage-identity`, `persist`). Each entry names the vendor page it
comes from and says whether the identifier itself is named on a vendor page
(`confirmed`).

- An entry is keyed by platform and match. A trailing `*` matches by prefix; an
  exact entry wins. The match is on the whole type string: `@n8n/n8n-nodes-langchain.agent`
  and a custom node `agent` from a community package are different types.
- An integration node can list classes per `operation`. A node whose operation is
  not listed, or is an expression, gets `unknown-tools`.
- An entry has a `role` (agent, tool, trigger, code, MCP client, MCP server,
  called workflow, model, memory, other). The role decides what a node means for
  the rules below; the classes decide what it can do.
- An entry may be marked `admin` (it administers the platform or an identity
  system) or `secrets`. An entry may have no class, such as a node that formats
  text.
- A node or action with no entry is `unknown-tools`, and the report lists the
  types.
- The catalogue also holds `ai_hosts` (model API host names), `ai_steps` (Zapier
  steps that call a model) and `system_permissions` (Salesforce permissions that
  make a user highly privileged).

Each node becomes a permission with the rule text `lowcode:<how>:<type>` plus the
operation when there is one, and the tool pattern is the node's name. `how` is
`tool` (the model chooses when to run it), `step` (it runs when the workflow
reaches it), `identity` (a permission of the user the agent runs as) or
`action` (an Agentforce action). No rule written for coding-tool permission
patterns matches that prefix.

**What the model chooses.** In n8n a node on an `ai_tool` connection is run when
the AI Agent node decides to. That is the node's `how` `tool`, and its autonomy
is `autonomous` unless the file says that approval is asked. Nodes on `main`
connections run when the workflow reaches them: `how` `step`, `autonomous` for a
workflow that starts without a person, `unknown` when its trigger is manual. The
other platforms say it as follows: Zapier "Require approval before running" per
tool; Agentforce `isConfirmationRequired` per action.

## Which things become agents

Most workflows are not agents. A workflow that moves rows between two
applications is automation, and Muster counts it in an informational note
without listing it.

| Found | Confidence |
|---|---|
| an n8n workflow with an AI Agent node, an agent tool, an MCP client node or an MCP Server Trigger | observed |
| a Zapier agent, or a Zapier MCP server | observed |
| a Zap with an AI step | observed |
| an Agentforce agent (Bot or agent definition) | observed |
| a workflow with an HTTP request node whose URL host is in the catalogue's `ai_hosts` | inferred; the host is shown as the reason |
| a workflow that is called as a tool by an agent | not an agent; its nodes count for the caller |

The last row of the table matters: an n8n sub-workflow used as a tool is part of
the agent's reach. The importer follows a called workflow by ID inside
the set, up to 8 levels, ends a loop, and counts every node of it for each caller.
A custom node or a model node from a package that is not in the catalogue does
not make a workflow an agent, and is listed.

## Records

| Record | From a low-code export |
|---|---|
| Agent | `agent_kind` `workflow-agent`; `tool` one of `n8n`, `zapier`, `agentforce`; no host, no OS user; ID from `AgentID(tenant, "", tool, "", account + ":" + the platform's stable ID)` |
| Context | one per agent, project path empty |
| Permission | one per node, step or action that has a catalogue entry or is unknown: scope `managed`; decision `allow`, or `ask` when the file says approval is asked; rule `lowcode:<how>:<type>[:<operation>]` |
| Capability | derived by analysis from the permissions through the catalogue; `derived_from` the permission; reach `account` |
| Credential | one per credential reference (`place` `platform-reference`: type, name, never a value) and one per secret-looking literal (`place` `config-literal`: key name, guessed kind, length class and fingerprint, never the value) |
| McpServer | one per MCP client node, one per Zapier MCP server: the endpoint address with secrets redacted, the transport, whether authentication is set |
| Owner | see [Owners](#owners) |
| Source | one per input file, from the SHA-256 of that file's normalised, redacted rows |

No Skill or Hook records come from these exports. `platform-reference` is a new
value of the census credential `place`, and `lowcode-declared` and
`lowcode-creator` are new values of `owner_source`: additive changes.

The stable ID is: for n8n the workflow `id`; for Zapier `zap:<id>`, `agent:<id>`
or `mcp:<id>`; for Agentforce the agent's developer name in lower case (the
organisation-unique API name, the same in every sandbox copy). A name is never
the ID of an n8n workflow or a Zap, because names change and repeat.

The agent's modes carry what has no record of its own: `user.lowcode_state`,
`user.lowcode_trigger` (the loosest authentication of its triggers),
`user.lowcode_exposure` (`anonymous`, `url-secret`, `authenticated`, `internal`),
`user.lowcode_run_as` (`agent-user`, `invoking-user`, `owner`,
`connection-owner`, `unknown`) and `user.lowcode_run_as_user`,
`user.lowcode_audience`, `user.lowcode_sandbox`, `user.lowcode_calls` (called
workflows), `user.lowcode_unmapped` (node types not in the catalogue),
`user.lowcode_dynamic` (read fields that held an expression), `user.lowcode_carried`.

A disabled workflow, an inactive Zap or an agent whose version is not active is
listed with autonomy `deny`, and the low-code rules do not fire for it. An
unknown state counts as enabled. A workflow that is inactive can be switched on
by anyone who can edit it, so the report shows inactive workflows that hold a
credential in a note.

**In the census.** Each platform account is a scope,
`HostID(tenant, "lowcode:" + platform + ":" + account)`, like a SaaS account. The
census takes the newest import of each scope as an input (`bundle` = file name,
`sha256`, `host` = scope ID, `collected_at` = export time) with an optional
`lowcode` member (platform, account): the same kind of minor addition to the
snapshot as `saas` and `cloud`. A scope older than `host_stale_days` is stale.
A scope is not a host and is not counted in host coverage.

## Owners

The first source that answers wins:

1. the platform's own owner field: Zap owner, n8n home project of a person
   (recorded as `lowcode-declared`; the field names are **unconfirmed** for both);
2. a tag named `owner:<person>` or `muster-owner:<person>` on an n8n workflow
   (`lowcode-declared`);
3. the creator: Agentforce `CreatedBy.Username` from `agentforce-agents`
   (`lowcode-creator`);
4. for Zapier, the person who owns every connection the Zap's trigger and
   actions use, when it is one person and the Zap has no owner field
   (`lowcode-creator`, with the connection owners shown);
5. a row in `owners.csv` whose `account` is
   `lowcode:<platform>:<account>:<stable ID>`;
6. none.

An n8n team project, a Zapier team folder, an Agentforce agent user and any
other service identity is never an owner. Shared accounts (`admin`, `root`,
`svc...`, `noreply`) are never owners. A name that is not an address or a user
name is shown and does not count. State from the platform's users export:
disabled, pending, deactivated, or missing from a complete users export, is not
active.

## Rules

| Rule | Condition (on the model) | Severity | Cites | Negative case (must not fire) |
|---|---|---|---|---|
| `MS-086` Agent that anyone can start and that can act | enabled agent with a trigger whose authentication is `none` and has no IP allowlist (exposure `anonymous`) or `url-secret`, and with a credential reference or a capability in `communicate-out`, `write-data`, `execute-code`, `manage-identity` or `unknown-tools` on an enabled node | high for `anonymous`, medium for `url-secret` | ASI01, ASI03 | a webhook with header, basic, JWT or n8n user authentication; a webhook with an IP allowlist that is not empty and not all addresses; a manual, schedule or sub-workflow trigger only; a workflow with only nodes that have no class (set, if, respond); a disabled workflow |
| `MS-087` Model can choose to run code | enabled agent with a node run by the model (`how` `tool`, `as_tool` yes) whose entry has the class `execute-code`, and whose autonomy is not `ask` | high | ASI05 | a Code node on a `main` connection; a disabled code tool; a calculator tool; a code tool with approval asked |
| `MS-088` Agent runs as a highly privileged identity | enabled agent whose run-as user has a catalogue `admin` system permission, or the profile System Administrator, or a called flow in system mode without sharing; or an n8n node whose entry is `admin` and that holds a credential reference | high | ASI03 | an agent user with only the Agentforce service permission sets; an Employee agent (runs as whoever asks, not evaluated); a node with the n8n API node's type but disabled |
| `MS-089` Agent with no accountable owner | enabled agent and either no owner is declared, or every declared owner is disabled, pending, missing from a complete users export, shared or not a person | high | ASI03, ASI10 | one active owner; an owner declared while the users export is absent or partial (state `unchecked`, reported in the agent's detail) |

`MS-089` replaces `MS-100` for these agents and adds the same 10 points, as
`MS-081` does for SaaS agents. `MS-086` to `MS-088` take the default points of
their severity. A `url-secret` trigger is the platform's own design: n8n generates a random path
and Zapier's help page says to "treat the URL like a password". The medium
severity says that a leaked address is enough to start the agent, and no more.

The existing rules apply to the same records. `MS-010` (literal secret) fires on
each literal found in a node, with the place `config-literal` and the node as
evidence; a credential reference is not a literal and is the preferred form.
`MS-022` (remote MCP server without authentication) and `MS-023` (plain HTTP or
raw IP) fire on MCP client nodes and tools. The trifecta applies to the context:
a workflow that reads mail, takes a public chat message and sends mail has all
three legs.

As for the other imports, every import records the rules it **could not
evaluate** and why, and the report prints them, so that no finding is not read as
safe.

| Platform | `MS-086` | `MS-087` | `MS-088` | `MS-089` | `MS-022`, `MS-023` | `MS-010` |
|---|---|---|---|---|---|---|
| n8n | yes | yes | for nodes the catalogue marks `admin` | with `n8n-users`, else only through `owners.csv` | MCP client nodes | yes |
| Zapier | yes; Catch Hook is `url-secret` | only when the export lists the tools of an AI step | not evaluated: no export holds a connection's scopes | with `zapier-members` or `zapier-connections`, else only through `owners.csv` | not evaluated: Zapier hosts the MCP server itself | yes |
| Agentforce | not evaluated: the files do not say which channel an agent is on | not evaluated: actions call named Apex and flows | with `salesforce-permissions`, else not evaluated | with `salesforce-users`, else only through `owners.csv` | not evaluated: an MCP action names a registered tool and no address | not evaluated: instructions and flows are not read |

## n8n

Workflows of one instance. The workflow JSON is n8n's own format, the one that
**Export JSON**, the command line and the public API all write.

### Export steps

On the n8n host, or in its container, with a user who can read the database. The
command-line export has no sign-in. Run it once for every workflow into one file;
`--separate` and `--backup` write one file per workflow, and a set holds at most
32 files.

```sh
umask 077 && mkdir muster-n8n && cd muster-n8n
n8n export:workflow --all --pretty --output=n8n-workflows.json
```

Never export the credentials. `n8n export:credentials` writes credential records
and `--decrypted` writes them in plain text. Muster does not need them, refuses
such a file, and a workflow already names each credential it uses by type, name
and ID.

On n8n Cloud, or where the command line is not available, use the public API
with an API key that has the scopes `workflow:list` and `workflow:read`
(`user:list` for the users file). The key goes to `curl` on standard input,
never on a command line:

```sh
read -rs N8N_KEY
printf 'X-N8N-API-KEY: %s\n' "$N8N_KEY" | curl -sS -H @- \
  "https://HOST/api/v1/workflows?limit=250" > n8n-workflows.json
# while nextCursor is non-empty, repeat with &cursor=<nextCursor> into a further file
printf 'X-N8N-API-KEY: %s\n' "$N8N_KEY" | curl -sS -H @- \
  "https://HOST/api/v1/users?limit=250" > n8n-users.json
```

Sources:
[command-line export and its flags](https://docs.n8n.io/hosting/cli-commands/),
[Export JSON in the editor](https://docs.n8n.io/workflows/export-import/)
(it says an export holds credential names and IDs, not values),
[the public API](https://docs.n8n.io/api/),
[its paging](https://docs.n8n.io/connect/n8n-api/pagination) (default 100, at
most 250, `data` and `nextCursor`),
[API key scopes](https://docs.n8n.io/connect/n8n-api/authentication)
(`workflow:list`, `workflow:read`, `user:list`, `project:list`; scopes on every
plan from n8n 2.14.0, before that full access).
The paths `/api/v1/workflows` and `/api/v1/users`, the `limit` and `cursor`
parameters and the `users` answer are **unconfirmed**: the endpoint reference is
generated from the API description and its pages could not be read. The API is
offered on Cloud Starter, Pro and Enterprise and on every self-hosted edition.
The command-line export includes `active` and, for versions, `versionMetadata`.

### Files and fields

| Kind | Shape accepted | Required |
|---|---|---|
| `n8n-workflows` | an array of workflows; one workflow; the API list `{"data": [...], "nextCursor": ...}`; the API single `{"data": {...}}` | `nodes` on every workflow |
| `n8n-users` | an array, or `{"data": [...]}`, of users | `id` and an address (**unconfirmed** names) |

Read from a workflow: `id`, `name`, `active`, `createdAt`, `updatedAt`, `tags[].name`,
`settings.callerPolicy` (who may call it as a sub-workflow; the values are
**unconfirmed**), the owner fields (`shared`, `homeProject`: **unconfirmed**, see
[Owners](#owners)), `connections`, and for each node `id`, `name`, `type`,
`typeVersion`, `disabled`, `credentials` and a short list of `parameters` by node
type:

| Node role | Parameters read |
|---|---|
| webhook | `authentication`, `httpMethod`, `path` (shape only), `options.ipWhitelist` (the option is called IP(s) Allowlist; the member name is **unconfirmed**), `credentials` |
| chat trigger, form trigger | `public` (**unconfirmed**), `authentication` |
| MCP Server Trigger | `authentication`, `path` (shape only), credentials |
| MCP client tool | `endpointUrl` or `sseEndpoint`, `serverTransport`, `authentication`, `include`, `includeTools`, `excludeTools` |
| HTTP request | `url`, `method`, `authentication`, `genericAuthType`, `nodeCredentialType`, `sendHeaders` and the header names |
| called workflow (workflow tool, execute workflow) | the workflow ID parameter (**unconfirmed**) |
| any other | `resource`, `operation` |

Everything else is dropped while the file is parsed: `pinData`, `staticData`,
`parameters.options.systemMessage`, `text`, `jsCode`, `pythonCode`,
`functionCode`, all other parameters, `notes`. Dropped values are still scanned
for token shapes and secret-like keys (below), and nothing else is done with
them.

The legacy form `"credentials": {"httpHeaderAuth": "name"}` (a string, not an
object) is accepted, as the n8n documentation's older sample shows.

### Records and capabilities

- One agent per workflow that qualifies. The agent's nodes are every enabled node
  of the workflow, and of each workflow it calls.
- A node of type `...Tool` is the tool form of the node without the suffix
  (**unconfirmed** naming) and is read from its entry. Connections of type
  `ai_tool` into an AI Agent node mark the connected node `as_tool`; names that
  match two nodes mark both.
- A node with `disabled: true` is not counted. A `disabled` of any other kind is
  not true.
- The agent's `run_as` is `unknown`: n8n credentials belong to a project or a
  user, and the export names no one.
- A credential reference gives a Credential record `platform-reference` and a
  `credential_refs` row. The credential `type` is the key of the `credentials`
  member (for example `googleDriveOAuth2Api`); the name and ID are as the file
  gives them.
- **Triggers.** A webhook node with `authentication` `none` is a `webhook`
  trigger with authentication `none`; `basicAuth`, `headerAuth`, `jwtAuth` map to
  `basic`, `header`, `jwt`; the option "n8n User Auth (OAuth2)" maps to `user`.
  The option names in the file are **unconfirmed**; the docs print the labels
  "Basic auth", "Header auth", "JWT auth", "n8n User Auth (OAuth2)" and "None". An
  expression, a missing value or any other value is `none`. A path in the shape
  of a UUID is `generated`; with authentication `none` that is exposure
  `url-secret`, any other path is `anonymous`. An MCP Server Trigger uses the
  values `none`, `bearerAuth`, `headerAuth`, `n8nOAuth2`
  ([source](https://github.com/n8n-io/n8n/blob/master/packages/@n8n/nodes-langchain/nodes/mcp/McpTrigger/McpTrigger.node.ts));
  a chat trigger uses None, Basic Auth and n8n User Auth
  ([chat trigger](https://github.com/n8n-io/n8n-docs/blob/main/docs/integrations/builtin/core-nodes/n8n-nodes-langchain.chattrigger/README.md)).
- **MCP client.** `mcpClientTool` becomes an McpServer record with the endpoint
  and `authentication` `none`, `bearerAuth`, `headerAuth`, `multipleHeadersAuth`,
  `mcpOAuth2Api`, `oAuth2Api`
  ([source](https://github.com/n8n-io/n8n/blob/master/packages/@n8n/nodes-langchain/nodes/mcp/McpClientTool/McpClientTool.node.ts)).
  `include` `selected` or `except` limits the tools and is recorded; a limit that
  is an expression is read as `all`.
- **Literals.** Every string value of every node, read or not, is scanned for
  token shapes and for values under secret-like keys. A hit stores only the path
  to it, a guessed kind, a length class and a fingerprint, and sets `in_url` when
  it sat in a URL. The Discord webhook address in n8n's own sample workflow is
  such a case: a URL that is a secret.

### Catalogue entries (starting set)

`confirmed` is yes when a vendor page names the identifier.

| Match | Role | Classes | Confirmed |
|---|---|---|---|
| `n8n-nodes-base.webhook` | trigger (webhook) | none | yes |
| `@n8n/n8n-nodes-langchain.mcpTrigger` | trigger (MCP server) | none | yes |
| `@n8n/n8n-nodes-langchain.chatTrigger`, `n8n-nodes-base.formTrigger` | trigger (chat, form) | none | no |
| `n8n-nodes-base.cron`, `n8n-nodes-base.start`, `n8n-nodes-base.scheduleTrigger`, `n8n-nodes-base.manualTrigger` | trigger (schedule, manual) | none | cron and start yes |
| `@n8n/n8n-nodes-langchain.agent` | agent | none | yes |
| `@n8n/n8n-nodes-langchain.agentTool` | agent (called by another agent) | none | listed in the package, name no |
| `@n8n/n8n-nodes-langchain.mcpClientTool`, `...mcpClient` | MCP client | `communicate-out`, `ingest-untrusted`, and `unknown-tools` for what the server offers | tool yes |
| `@n8n/n8n-nodes-langchain.toolWorkflow`, `n8n-nodes-base.executeWorkflow` | called workflow | those of the called workflow | no |
| `@n8n/n8n-nodes-langchain.toolCode`, `n8n-nodes-base.code`, `n8n-nodes-base.function` | code | `execute-code` | function yes |
| `n8n-nodes-base.executeCommand` | code | `execute-code` | yes |
| `n8n-nodes-base.readWriteFile` | tool | `read-private-data`, `write-data` | yes |
| `n8n-nodes-base.httpRequest` | tool | `communicate-out`, `ingest-untrusted` | yes |
| `n8n-nodes-base.n8n` | tool, `admin` | `manage-identity`, `write-data` | yes |
| `n8n-nodes-base.discord` | tool | `communicate-out` | yes (the node) |
| `n8n-nodes-base.airtable` | tool | `append`: `write-data`; reads: `read-private-data` | node yes, operations no |
| `n8n-nodes-base.gmail` | tool | send: `communicate-out`; get and list: `read-private-data`, `ingest-untrusted` | no |
| `@n8n/n8n-nodes-langchain.lmChat*` | model | none | no |

The sources are the pages named under [Export steps](#export-steps), the
[sample workflows](https://github.com/n8n-io/n8n-docs/blob/main/docs/_workflows/advanced-ai/examples/let_your_ai_call_an_api.json)
and
[this list of blockable nodes](https://github.com/n8n-io/n8n-docs/blob/main/docs/deploy/host-n8n/configure-n8n/security/block-specific-nodes.md),
and the n8n repository's node list for the langchain package. Node type strings
for community packages are `unknown-tools`.

### Owner sources

The home project, when it is a person's own project; a tag `owner:` or
`muster-owner:`; `owners.csv`. State from `n8n-users`; a user missing from a
complete users export is not active. The workflow file names no creator.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-086` | a webhook with authentication `none` in a workflow with an AI Agent node and a Gmail credential; an MCP Server Trigger with `none` and a credentialed tool | the same webhook with header auth; an agent workflow whose other nodes have no class |
| `MS-087` | an AI Agent with a Code Tool on an `ai_tool` connection | a Code node on a `main` connection after the agent |
| `MS-088` | an n8n API node with a credential | the same node disabled |
| `MS-089` | no home project of a person, no tag, no `owners.csv` row | one active owner from `n8n-users` |

### Hostile and partial exports

A workflow of 100,000 nodes, nodes nested 1,000 deep inside a parameter, a
`connections` member that points at a name that does not exist, two nodes with
one name, `disabled` set to an expression, `authentication` set twice in one
object with two values (the riskier wins), `{{ }}` in a node name, a code node of
2 MiB, a `pinData` that holds a real customer table, a `credentials` member with a
`data` member beside `id` and `name`, a sub-workflow loop, and a `nextCursor` with
no following page.

### Tests

| Test | Proves |
|---|---|
| `TestN8nCredentialsExportRefused` | a credentials export is refused by member names, and a value planted in it is found nowhere under `MUSTER_HOME` or in output |
| `TestN8nCredentialValueNeverStored` | a `data` or `value` member beside `id` and `name` in a node's `credentials` is dropped |
| `TestN8nPinDataAndStaticDataNeverStored` | a secret in `pinData`, `staticData` or a code node is nowhere in the store; the literal scan finds the token shape and stores only a fingerprint |
| `TestN8nWebhookAuthReadings` | each authentication value gives the exposure in the table; an expression or a missing value is `none` |
| `TestN8nIPAllowlist` | an allowlist that is not empty and not all addresses removes `anonymous`; an empty one does not |
| `TestN8nDuplicateKeyRiskierWins` | `authentication` set to `none` and to `headerAuth` in one object reads as `none`, in either order |
| `TestN8nToolConnections` | a node on an `ai_tool` connection is `as_tool`; a node of the same type on a `main` connection is not; two nodes with one name are both marked |
| `TestN8nCalledWorkflowFollowed` | a workflow called as a tool adds its nodes to the caller; a loop ends; an unknown ID gives `unknown-tools` |
| `TestN8nDisabledNodeIgnored` | `disabled: true` removes a node; `disabled: "={{ true }}"` does not |
| `TestN8nCodeNodeNeverRun` | a code node that would create a file or open a socket does neither, and its text is not stored |
| `TestN8nSeparateFilesNeedOnePerCommand` | more than 32 files are refused with the count and the advice to export one file |

## Zapier

Zaps, Zapier agents and Zapier MCP servers of one account.

### Export steps

Zapier has no API that lists the Zaps of an account. The administrator uses the
account's own downloads. The account owner or a super admin signs in, opens
**Settings**, **Security and data**, **Data management**, and downloads:

1. **Download private and shared Zap workflows** (Team and Enterprise only). Zapier
   emails a JSON file of every user's Zaps. A user who is not the owner or a
   super admin can download only their own Zaps, and the file does not say
   which of the two it is.
2. **Download all app connections** (the owner on any plan, a super admin on Team
   or Enterprise). Zapier emails a CSV.
3. **Export your account data** for the Agents and MCP files. It is a ZIP; the
   administrator unpacks it in a new folder and gives each JSON file by name. An
   archive is not accepted.
4. Optionally the member usage CSV of Team and Enterprise accounts, which lists
   members and when they last signed in.

Sources:
[export Zaps](https://help.zapier.com/hc/en-us/articles/8496308481933-Import-and-export-Zap-workflows-in-your-Team-or-Enterprise-account),
[export app connections](https://help.zapier.com/hc/en-us/articles/45669051607053-Export-app-connections-from-your-account),
[export account data](https://help.zapier.com/hc/en-us/articles/8496289406349-Export-or-delete-your-Zapier-account-data)
(Zapfile.json for classic Zaps; paged JSON for agents and for MCP servers, their
invocations and usage),
[member usage export](https://help.zapier.com/hc/en-us/articles/46950572020621-Export-member-task-usage-data-in-your-Team-or-Enterprise-account)
(its columns are **unconfirmed**; the page was not read),
[how webhooks work](https://help.zapier.com/hc/en-us/articles/51051555581581-How-webhooks-work-in-Zapier),
[agents move into AI by Zapier](https://help.zapier.com/hc/en-us/articles/47402591569805-Migrating-from-Agents-to-AI-by-Zapier),
[how MCP tools work](https://docs.zapier.com/mcp/overview/how-tools-work),
[MCP server access](https://docs.zapier.com/mcp/manage/server-access).
The article on exporting Zaps does not say what the file holds, and the account
data article names no role. There is no export of MCP servers apart from the
account data file. The standalone Agents product is being folded into a Zap with
an AI step, so a customer has Zapier agents, Zaps with AI steps, or both, and no
shutoff date is set. Zapier Copilot builds Zaps and leaves no separate record
beyond the Zap.

### Files and fields

| Kind | Field | Names | Required |
|---|---|---|---|
| `zapier-zaps` | Zap | `id`, `title`, `state` (**unconfirmed**) | `id` |
| | steps | `zdl.steps[]` with `id`, `app`, `type` (`trigger` or `action`), `action`, `params` (**unconfirmed**) | `steps` or `zdl` |
| | folder, owner | not documented | no |
| | connection of a step | not documented | no |
| `zapier-connections` | connection | `connection_id`, `app`, `title`, `label`, `owner_email`, `owner_name`, `is_managed`, `is_shared`, `shared_with`, `status`, `created`, `last_updated` | `connection_id`, `app` |
| `zapier-agents` | paged JSON keyed by account ID: agent basics, pod groupings | not documented | `id`, `name` (**unconfirmed**) |
| `zapier-mcp` | paged JSON: server basics, invocation details, usage | not documented | `id` (**unconfirmed**) |
| `zapier-members` | member, sign-in time | not documented | an address |

The key names under `zapier-zaps` come from a third party's description of
Zapier's own page data, not from the email export, and the real file may differ.
The Zapier pages name the connections columns and nothing else. Until a real
export is read, a parser reads a name only when it was seen on one, and the file
is refused as `missing-field` with the member names found when no Zap can be
found in it. Instructions of agents, the text and values of Zap steps (`params`)
and the usage and invocation data are not read. `params` is still scanned for
token shapes and secret-like keys: Zapier's description of the file says typed
values, including an API key in a webhook header, are exported as typed.

### Records and capabilities

- One agent per Zap with an AI step (the step's app is in the catalogue's
  `ai_steps`), per Zapier agent and per Zapier MCP server. A Zap with no AI step
  is counted, not listed.
- **Triggers.** A Zap whose first step is `Webhooks by Zapier`, Catch Hook or
  Catch Raw Hook, has a webhook trigger with authentication `url-secret`: Zapier
  documents no other authentication, secures the URL "by obscurity" and says to
  treat it like a password. Retrieve Poll is a `poll` trigger with
  authentication `not-applicable`. A Zap that starts from an app event, a
  schedule or a Sub-Zap has that kind. An unknown first step has kind `other`.
  A webhook address found in a step's `params` (a request step that posts to
  a Catch Hook, or an address typed into a field) is a literal with `in_url` set.
- **Tools.** A step is read from the catalogue by app and action. A step that
  is not in it is `unknown-tools`. In an AI step the tools picked for the model
  are `as_tool`, and "Require approval before running" makes a tool `ask`; the
  member that holds the tool list is not documented, and without it the AI step
  has `unknown-tools`.
- **Zapier MCP server.** In agentic mode (the default) the client sees 16 fixed
  meta-tools, among them `execute_zapier_read_action` and
  `execute_zapier_write_action`, and the server can enable any action from the
  owner's own connections. It gets `read-private-data`, `ingest-untrusted`,
  `write-data`, `communicate-out` and `unknown-tools`. In managed mode each
  enabled action is one tool, with its fields possibly locked. The mode is
  recorded in `user.lowcode_unmapped` when the file does not say it.
- **Run as.** A Zap runs on the connections it uses: `run_as` `connection-owner`,
  with the owner from `zapier-connections` when the step's connection can be
  joined (the member that holds a step's connection is not documented), else
  `unknown`. A super admin who publishes a Zap on behalf of a user runs it on
  that user's accounts; the export does not show this.
- A connection with `is_shared` yes is noted on each agent that uses it.
  `status` `expired` is noted, and is not a reason to call the Zap disabled.
- An agent with `state` `off`, `paused` or `draft` (the values are **unconfirmed**) is disabled.

**Coverage.** An export by a person who is not the owner or a super admin holds
only that person's Zaps, and the file does not say whose it is. A Zapier import
therefore never proves absence unless the operator passes `--complete`: without
it the census carries an agent that an earlier import had and this one lacks.
When every Zap in the file has one owner and the operator did not pass
`--complete`, the import says that the file may be one person's export.

### Catalogue entries (starting set)

| Match | Role | Classes | Confirmed |
|---|---|---|---|
| Webhooks by Zapier, Catch Hook and Catch Raw Hook | trigger (webhook) | none | names yes, app key no |
| Webhooks by Zapier, Retrieve Poll | trigger (poll) | none | names yes, app key no |
| Webhooks by Zapier, a request action | tool | `communicate-out`, `ingest-untrusted` | no |
| Schedule by Zapier | trigger (schedule) | none | no |
| Sub-Zap by Zapier | trigger (sub-workflow) | none | name yes |
| Code by Zapier | code | `execute-code` | no |
| AI by Zapier | agent | none | name yes |
| `execute_zapier_read_action` | tool | `read-private-data`, `ingest-untrusted` | yes |
| `execute_zapier_write_action` | tool | `write-data`, `communicate-out` | yes |

The app keys, action keys and AI step identifiers are **unconfirmed** until a
real export is read; a step is matched by the app key found there, and the
catalogue entry says `confirmed` false until then.

### Owner sources

The owner field of the Zap or agent, when the file has one; the single person
who owns the connections it uses; `owners.csv`. State from `zapier-members` and
`zapier-connections`.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-086` | a Zap with a Catch Hook trigger and an AI step that uses a Gmail connection (medium) | a poll trigger; a Zap off |
| `MS-087` | an AI step with a tool that the catalogue marks `execute-code`, without approval | the same tool with approval required |
| `MS-089` | no owner field, several people own its connections, no `owners.csv` row | one active person who owns every connection |

### Hostile and partial exports

A Zap whose `params` holds a webhook URL and a key; step names with `{{ }}` (this
is Zapier's own syntax for earlier steps, and is text); a Zap with 10,000 steps; a
folder name with a formula; a connections CSV with a header twice; an agents
file whose instructions hold text that tells a model what to do; a ZIP given as
a kind. The import notes that nothing in a file marks a missing page.

### Tests

| Test | Proves |
|---|---|
| `TestZapierParamsSecretNeverStored` | an API key typed into a webhook header of a step is found nowhere under `MUSTER_HOME` and the literal keeps only a fingerprint |
| `TestZapierCatchHookIsUrlSecret` | a Catch Hook trigger has exposure `url-secret`, medium, and a poll trigger has none |
| `TestZapierWithoutCompleteNeverProvesAbsence` | without `--complete` an agent missing from the file is carried |
| `TestZapierArchiveRefused` | a ZIP given as a kind is refused with `not-an-export` |
| `TestZapierConnectionOwnerNeedsOneOwner` | two connection owners give no owner |
| `TestZapierAgentInstructionsNeverRead` | instruction text is in no output and is not matched against anything |

## Agentforce

Agentforce agents of one Salesforce organisation: the agent, its topics, its
actions, and the user it runs as.

### Export steps

With the Salesforce CLI, signed in to the organisation, by a user who can read
agent metadata and setup (the permission sets that Salesforce names for this are
**unconfirmed**). Files only; nothing here changes the organisation.

```sh
umask 077 && mkdir muster-agentforce && cd muster-agentforce
sf project generate --name dx                         # an empty project to retrieve into
cd dx
sf project retrieve start --metadata Agent --metadata AiAuthoringBundle --target-org ORG
cd ..
sf data query --target-org ORG --result-format json \
  --query "SELECT Id, Name, IsSandbox, InstanceName FROM Organization" > sf-org.json
sf data query --target-org ORG --result-format csv \
  --query "SELECT DeveloperName, MasterLabel, Type, AgentType, BotUserId, CreatedBy.Username, CreatedDate FROM BotDefinition" > agentforce-agents.csv
sf data query --target-org ORG --result-format csv \
  --query "SELECT Username, IsActive, Profile.Name FROM User WHERE Profile.Name = 'Einstein Agent User'" > salesforce-users-1.csv
sf data query --target-org ORG --result-format csv \
  --query "SELECT Username, IsActive, Profile.Name FROM User WHERE Id IN (SELECT CreatedById FROM BotDefinition)" > salesforce-users-2.csv
sf data query --target-org ORG --result-format csv \
  --query "SELECT Assignee.Username, PermissionSet.Name, PermissionSet.PermissionsModifyAllData, PermissionSet.PermissionsViewAllData, PermissionSet.PermissionsManageUsers, PermissionSet.PermissionsAuthorApex, PermissionSet.PermissionsCustomizeApplication, PermissionSet.PermissionsResetPasswords, PermissionSet.PermissionsManageProfilesPermissionsets, PermissionSetGroupId FROM PermissionSetAssignment WHERE Assignee.Profile.Name = 'Einstein Agent User'" > salesforce-permissions.csv
```

Do not use `sf org display`: its result holds an access token. The query above
gives the organisation ID without one. The first command needs a folder only
because the CLI retrieves into a project. Delete the folder once the import has
succeeded. A run-as user who is not on the Einstein Agent User profile (a
person) is not in the last two queries; the administrator adds the user names
found in `agentforce-metadata` to the `WHERE` clauses and runs them again. The two users files are pages of one kind. The
importer says which run-as users have no permission rows.

Sources:
[agent metadata types](https://developer.salesforce.com/docs/ai/agentforce/references/agents-metadata-tooling/agents-metadata.html),
[retrieving a published agent](https://developer.salesforce.com/docs/ai/agentforce/guide/agent-dx-synch.html)
(`--metadata Agent` also retrieves the Apex classes and flows the actions use),
[retrieving authoring bundles](https://developer.salesforce.com/docs/ai/agentforce/guide/agent-dx-nga-author-agent.html),
[Bot](https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_bot.htm),
[GenAiFunction](https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_genaifunction.htm),
[GenAiPlugin](https://developer.salesforce.com/docs/atlas.en-us.api_meta.meta/api_meta/meta_genaiplugin.htm),
[GenAiPlannerBundle](https://developer.salesforce.com/docs/platform/api-metadata/references/meta-types/metadata-genaiplannerbundle.html),
[Agent Script blocks](https://developer.salesforce.com/docs/ai/agentforce/guide/ascript-blocks.html),
[Agent Script actions](https://developer.salesforce.com/docs/ai/agentforce/guide/ascript-ref-actions.html),
[service agent access](https://help.salesforce.com/s/articleView?id=ai.agent_user.htm&type=5)
and [execution context](https://help.salesforce.com/s/articleView?id=ai.agent_execution_data.htm&type=5)
(neither Help page could be read; the run-as facts below come from search
summaries of them and are **unconfirmed**),
[PermissionSetAssignment](https://developer.salesforce.com/docs/atlas.en-us.object_reference.meta/object_reference/sforce_api_objects_permissionsetassignment.htm).
`BotUserId` on `BotDefinition` and the `Permissions...` field names on
`PermissionSet` are **unconfirmed**; the `BotDefinition` page lists `AgentType`.
`sf data query` writes `--result-format csv`
([example](https://developer.salesforce.com/docs/ai/agentforce/guide/apex-examples-custom-action.html)).

The agent metadata depends on the API version. Up to API 67 an agent is `Bot`
and `BotVersion` (the shell), `GenAiPlannerBundle` (the planner; `GenAiPlanner`
before API 64), `GenAiPlugin` (a topic, now called a subagent) and `GenAiFunction`
(an action). From API 68 an agent is `AiAgentDefinition` and
`AiAgentDefinitionVersion`, with the planner inside the version, and `Bot` is for
classic Einstein Bots only. `AiAuthoringBundle` holds the Agent Script source.
Muster reads all three layouts; the member names of the API 68 types are
**unconfirmed** and were not readable.

### Files and fields

`agentforce-metadata` is a folder. It is opened with `os.Root` confined to it.
Only files whose names end as follows are opened; the file name decides nothing
else and is escaped when printed.

| Suffix | Read |
|---|---|
| `.bot-meta.xml`, `.botVersion-meta.xml` | `type` (`ExternalCopilot` for a service agent, `InternalCopilot` for an employee agent, `Bot` for a classic bot, which is skipped), `agentType`, `botUser` (the user name of the agent user) and `label`; `conversationChannelProviders` is counted and not read |
| `.genAiPlannerBundle`, `.genAiPlannerBundle-meta.xml`, the planner of an agent definition version | `plannerType`, the names in `genAiPlugins` and `genAiFunctions`, `masterLabel` |
| `.genAiPlugin-meta.xml` | `developerName`, `masterLabel`, `pluginType`, `canEscalate`, the names in `genAiFunctions`; not `description`, `genAiPluginInstructions` or `aiPluginUtterances` |
| `.genAiFunction-meta.xml` | `invocationTarget`, `invocationTargetType`, `isConfirmationRequired`, `masterLabel` |
| `.agent` | the `config` block (`developer_name`, `agent_type`), the `access` block (`default_agent_user`) and each `target:` line of an action; no instruction, no `system` message |
| `.flow-meta.xml` | `runInMode` (**unconfirmed**), only for a flow named by an action target |
| the same suffixes in a folder of an agent definition | as the layouts above |

Everything else is counted in `members_ignored` and never opened: Apex classes,
`.cls-meta.xml` and other metadata, static resources, anything without a read
suffix. A symlink, a file that is not a regular file, and a file whose real
path is outside the folder are not opened; one with a read suffix is noted and
makes the kind partial, so that a link cannot hide an agent.

`invocationTargetType` values are `api`, `apex`, `auraEnabled`,
`createCatalogItemRequest`, `executeIntegrationProcedure`, `externalService`,
`flow`, `generatePromptResponse`, `mcpTool`, `namedQuery`, `quickAction`,
`retriever`, `runExpressionSet`, `slack`, `standardInvocableAction`, `stub`.
In Agent Script a target has the form `flow://Name`, `apex://Name` or
`prompt://Name`.

| Kind | Fields read | Required |
|---|---|---|
| `sf-org` | `result.records[0].Id`, `Name`, `IsSandbox`, `InstanceName`, `result.totalSize`, `result.done` (**unconfirmed**) | `Id` |
| `agentforce-agents` | `DeveloperName`, `MasterLabel`, `Type`, `AgentType`, `BotUserId`, `CreatedBy.Username`, `CreatedDate` | `DeveloperName` |
| `salesforce-users` | `Username`, `IsActive`, `Profile.Name` | `Username` |
| `salesforce-permissions` | `Assignee.Username`, `PermissionSet.Name`, the `Permissions...` columns, `PermissionSetGroupId` | `Assignee.Username`, `PermissionSet.Name` |

### Records and capabilities

- One agent per `Bot` of type `ExternalCopilot` or `InternalCopilot`, per
  `AiAgentDefinition`, per `.agent` file. The same API name from two layouts is
  one agent: the files are joined by `developer_name`, and a name seen only in
  `agentforce-agents` is an agent with no actions and `unknown-tools`.
- **State.** A `BotVersion` with status `Active` is the active version. An agent
  with no active version is `disabled`; the status member is **unconfirmed**.
- **Run as.** A service agent (`ExternalCopilot`, agent type
  `AgentforceServiceAgent`) runs as its agent user, from `botUser` or
  `access.default_agent_user`: `run_as` `agent-user`. A service agent whose
  conversations are verified by credential runs as the signed-in site user in
  that case, and the files do not say which; the importer records the agent user
  and a note. An employee agent (`InternalCopilot`, `AgentforceEmployeeAgent`)
  runs as the person who asks: `invoking-user`, no user. Whether the agent user
  is a person and not an Einstein agent user is recorded in
  `user.lowcode_run_as_user` from the profile in `salesforce-users`.
- **Actions.** Each `GenAiFunction` is an action. Its class comes from the
  catalogue by `invocationTargetType`: `retriever` and `namedQuery` read private
  data; `slack` and `mcpTool` and `externalService` and `api` communicate out
  (`mcpTool` and `externalService` also `unknown-tools`, because the target
  names a registered tool and no address); `createCatalogItemRequest` and
  `quickAction` write data; `generatePromptResponse`, `runExpressionSet` and
  `stub` have no class; `apex`, `flow`, `auraEnabled`,
  `executeIntegrationProcedure` and `standardInvocableAction` are
  `unknown-tools`, because the target is code or a process written for the
  purpose. `isConfirmationRequired` true makes the action `ask`; anything else
  is `autonomous`. Topics group actions and are counted in `user.lowcode_topics`;
  `canEscalate` is recorded.
- **Called flows.** A flow named by an action target that is in the folder is
  read for `runInMode`; `SystemModeWithoutSharing` sets the node's `run_mode` to
  `system-without-sharing`, which `MS-088` reads, because such a flow ignores the
  agent user's permissions. Other flows and all Apex are not read.
- **Permissions of the agent user.** `salesforce-permissions` rows give each
  permission set, and each system permission set to true. A group (a row with a
  `PermissionSetGroupId`) counts through its own aggregate permission set; when
  that set is not in the export, `resolved` is `no` and the user gets
  `unknown-tools`. A system permission that is in the catalogue's
  `system_permissions` is an identity permission (`how` `identity`):
  `ModifyAllData`, `ViewAllData`, `ManageUsers`, `AuthorApex`,
  `CustomizeApplication`, `ResetPasswords`, `ManageProfilesPermissionsets`, each
  **unconfirmed** as to name. A profile named System Administrator is `admin`;
  other languages name it differently, and the import says that. Object and field
  permissions are not read.
- **Audience.** `ExternalCopilot` is `external`, `InternalCopilot` is `internal`.

### Catalogue entries (starting set)

The match is the invocation target type, and `confirmed` is yes for the type
names listed on the Metadata API page for `GenAiFunction`, whose enumeration was
read from an indexed copy.

| Match | Classes | Confirmed |
|---|---|---|
| `retriever`, `namedQuery` | `read-private-data` | yes |
| `slack` | `communicate-out` | yes |
| `mcpTool` | `communicate-out`, `unknown-tools` | yes |
| `externalService`, `api` | `communicate-out`, `unknown-tools` | yes |
| `quickAction`, `createCatalogItemRequest` | `write-data` | yes |
| `apex`, `flow`, `auraEnabled`, `executeIntegrationProcedure`, `standardInvocableAction` | `unknown-tools` | yes |
| `generatePromptResponse`, `runExpressionSet`, `stub` | none | yes |

### Owner sources

`CreatedBy.Username` of the agent from `agentforce-agents` (the creator, not an
owner in Salesforce's own sense, and the importer says so); `owners.csv`. The
agent user is never an owner. State from `salesforce-users`.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-088` | an agent user with a permission set that has `ModifyAllData`; an agent user on the System Administrator profile; a called flow in system mode without sharing | an agent user with only the service-agent permission sets; an employee agent |
| `MS-089` | no creator in `agentforce-agents` and no `owners.csv` row; a creator who is `IsActive` false | an active creator, state `unchecked` without `salesforce-users` |

### Hostile and partial exports

XML with a document type that declares entities (a "billion laughs" file) or
that refers to an external entity: refused, and no entity is ever expanded or
fetched. Elements nested 1,000 deep; an attribute or text of 10 MiB; an agent file
with a `target:` line that holds `{{ }}` or `${ }`; a folder with a symlink to
`/etc`, a file named `../../x.genAiPlugin-meta.xml` (the name is only text); the
same developer name in `bots` and `aiAuthoringBundles` with different users; an
agent user name that is another organisation's; an `sf-org` with two rows.
`totalSize` above the number of records: refused unless `--partial`. The
metadata folder carries no sign of a missing file, and the import says so.

### Tests

| Test | Proves |
|---|---|
| `TestAgentforceOtherOrgRefused` | an `sf-org` ID that differs on the first 15 characters refuses the set; one that differs only in the checksum suffix does not |
| `TestAgentforceAccessTokenRefused` | an `sf org display` result is refused by member name and the token is nowhere in output or under `MUSTER_HOME` |
| `TestAgentforceXMLEntitiesRefused` | an entity declaration is refused and nothing is expanded or fetched |
| `TestAgentforceFolderConfined` | a symlink, a path that leaves the folder and a non-regular file are never opened, and a linked agent file marks the kind partial |
| `TestAgentforceInstructionsNeverStored` | text of `genAiPluginInstructions`, `description`, Agent Script instructions and system messages is in no output |
| `TestAgentforceActionAutonomy` | `isConfirmationRequired` gives `ask`; absent or an expression gives `autonomous` |
| `TestAgentforceRunAsKinds` | a service agent runs as its agent user and an employee agent as the invoking user |
| `TestAgentforceUnresolvedGroupKept` | a permission set group with no aggregate set gives `unknown-tools`, not silence |
| `TestAgentforceSystemModeFlow` | a called flow in system mode without sharing fires `MS-088`; the same flow in user mode does not |
| `TestAgentforceApiVersionLayoutsAgree` | the API 67 and API 68 layouts of one agent give one record |

## Security properties and their tests

These run for every platform.

| Property | Test |
|---|---|
| only read fields are stored; a secret in an unread member, column, node parameter, webhook address or map key is nowhere under `MUSTER_HOME` or in output | `TestLowcodeImportKeepsOnlyReadFields` |
| no credential value, token, prompt, code text, pinned or static data is stored | `TestLowcodeNeverStoresValues` |
| a literal found in a node is stored as a fingerprint under the tenant's key, with the path to it redacted | `TestLowcodeLiteralFingerprintOnly` |
| an account not listed for the tenant, or a file of another organisation, is refused | `TestLowcodeWrongAccountRefused` |
| one tenant's import never appears in another's census or report | `TestLowcodeTenantIsolation` |
| a partial set is refused without `--partial` | `TestLowcodePartialRefused` |
| a partial import removes no agent, trigger, node or owner | `TestLowcodePartialNeverProvesAbsence` |
| every limit refuses and reports its count | `TestLowcodeLimitsRefused` |
| deep nesting, huge strings, huge workflows, node loops and call loops stay bounded and are noted | `TestLowcodeHostileExportBounded` |
| malformed, UTF-16, HTML, archive, error-response and credentials files are refused whole | `TestLowcodeMalformedRefused` |
| a value of the wrong kind never hides an element and takes the riskier reading | `TestLowcodeWrongKindKeepsElement` |
| a member repeated in one object takes the riskier reading in either order | `TestLowcodeDuplicateKeysRiskier` |
| an expression is never evaluated and a code node or step is never run, parsed or executed | `TestLowcodeNothingEvaluated` |
| a URL, a host or a path in a file is never fetched, resolved or opened | `TestLowcodeNothingFetched` |
| a reference that cannot be resolved (a called workflow, a permission set group, a connection) is kept as `unknown-tools` | `TestLowcodeUnresolvedReferenceKept` |
| no low-code permission matches a rule written for coding-tool patterns | `TestLowcodeRulesNeverMatchToolRules` |
| an older export cannot replace a newer one | `TestLowcodeOlderImportRefused` |
| file, workflow, node and row order change nothing | `TestLowcodeOrderIndependent` |
| a team project, a service identity, an agent user or a shared account is never an accountable owner | `TestLowcodeServiceIdentityNeverOwner` |
| hostile names, node names, titles and formula cells are escaped in every output format, including blank-looking characters and carriage returns | `TestLowcodeHostileStringsEscaped` |
| a workflow is no agent unless the catalogue says so, and an unknown node type is listed | `TestLowcodeAgentSelection` |
| IDs are stable across imports and differ per tenant | `TestLowcodeIDsStable` |
| the importers open no network connection, start no process and load no plugin | `internal/archtest` |

Each rule has a positive and a negative fixture per platform that evaluates it,
and a planted mistake in each condition must make a test fail. Fixtures are
written by hand from the vendor's documented shapes, hold no real data, and
build any secret-shaped value at run time. A catalogue entry with `confirmed`
false is checked by a test that lists it, so that the first real export settles
it. New parser packages get a row in the layer table of the architecture test and
these fuzz targets:

| Fuzz target | Input |
|---|---|
| `FuzzN8nWorkflows` | JSON of any shape given as `n8n-workflows` |
| `FuzzZapierExport` | JSON of any shape given as a Zap, agent or MCP file |
| `FuzzLowcodeCSV` | CSV with any header and quoting |
| `FuzzSalesforceXML` | XML of any shape from the metadata folder |
| `FuzzAgentScript` | text of any shape given as an `.agent` file |
| `FuzzLowcodeStore` | any bytes read back as a stored import |

Each target checks that the reader returns, stays inside its limits, never
panics, and never writes a planted secret to its output.
