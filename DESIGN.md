# Muster — design

Muster takes a census of the AI agents in an organisation. It reads the files
an IT person or a managed service provider (MSP) can already collect (agent
tool configuration, repositories, CI workflows, SaaS app exports, network
logs) and answers four questions:

> Which agents exist here? Who owns each one? What can each one reach? Which
> ones are dangerous, and which ones are new since last week?

The answer is a report in which every statement points at the file and field
that support it. No agent has to be installed, no credential has to be handed
over, and nothing leaves the customer.

The rule the design follows: **collect metadata, never secrets; decide with
code, never with a model; say "unknown" when the evidence is missing.** A model
is not part of Muster at all.

Status: design only. See [docs/research.md](docs/research.md) for the formats
and the prior art this design rests on.

## The problem, in the words of the person who has it

An IT manager at a 60-person company, or the MSP that runs IT for twenty such
companies, says:

- "Three developers use Claude Code and Cursor. Someone installed OpenClaw on a
  laptop. I do not know what they are connected to."
- "A marketing intern linked an AI note-taker to the company Google account.
  What can it read?"
- "Our auditor asks for a list of AI systems with owners. I have no list."
- "Someone says there is a GitHub workflow where an AI answers issues. Does it
  have our publish token?"
- "Last month's list is out of date. What is new?"

The industry answer is a platform with an endpoint agent and cloud access. A
small company will not buy that, and an MSP cannot put it on twenty customers'
machines without a contract change. Muster is the offline, read-only,
files-in-report-out alternative.

## Goals

- **Find agents where they really live.** Local coding agents and desktop
  assistants (Claude Code, Claude Desktop, Cursor, VS Code and Copilot, Codex,
  Gemini CLI, Windsurf, OpenClaw and others), MCP servers, skills and plugins,
  agent frameworks in repositories, agents in CI workflows, and agents that act
  through SaaS OAuth grants.
- **Say what each agent can do.** A capability model per agent, derived from
  its tools, permissions, hooks and servers, with the evidence for each item.
- **Flag the dangerous combinations precisely.** The lethal trifecta, ambient
  credentials, unpinned servers, bypassed permissions, unauthenticated remote
  servers, hooks that run commands, untrusted skills, agent workflows with
  untrusted triggers.
- **Attribute ownership.** A human owner for every agent, or an explicit
  "unowned" finding.
- **Keep time.** Snapshots and diffs: new agents this week, a server that
  changed, a permission mode that loosened.
- **Compare with the registry.** Which agents are known to AgentShield and
  which are not.
- **Fit an MSP.** One directory per customer, one consolidated view, no data
  crossing between customers.
- **Be safe to run on a hostile machine.** Every file Muster reads can be
  written by an attacker. It must never execute, follow, or leak anything it
  reads.
- **Ship as a product.** One static binary, a collection script per OS, a
  Docker image, tarballs, examples (see `PRODUCT-STANDARD.md` in the product
  kit).

## Non-goals

- **No runtime protection.** Muster does not block, proxy or sit in the path.
  VEIL and AgentShield do that. Muster produces the list and a plan.
- **No tool-poisoning scanner.** Reading an MCP server's tool descriptions for
  injected instructions needs the server's live output. Existing tools do that
  (see research). Muster records what a server *is*, not what it *says*.
- **No model, no LLM judge, no network call.** The analysis is deterministic.
- **No secret scanning product.** Muster records that a secret exists and
  where, never the value. Dedicated scanners do the rest.
- **No automatic fixes.** Exports are plans a human applies.
- **No claim of completeness.** An agent that leaves no file, log line or
  grant is invisible. The report says so (see Honest limits).

## Architecture

```
  CUSTOMER SIDE (read-only, offline)                MUSTER (analyst side)
  ─────────────────────────────────                 ─────────────────────────────────────────────

  laptop / server                                   ┌──────────────────────────────────────────┐
  ┌──────────────────────────┐                      │  ingest                                  │
  │ muster collect           │  bundle.tgz          │   host collectors   (agent tool configs) │
  │  copies config metadata, │ ───────────────────▶ │   repo scanner      (code, workflows)    │
  │  redacts secrets at the  │   (hash-listed,      │   SaaS importers    (admin exports)      │
  │  source, runs nothing    │    secrets removed)  │   network importers (DNS/proxy/Zeek)     │
  └──────────────────────────┘                      └───────────────┬──────────────────────────┘
                                                                    │ normalise
  SaaS admin                                                        ▼
  ┌──────────────────────────┐                      ┌──────────────────────────────────────────┐
  │ Entra / Google / Slack / │  CSV / JSON          │  model: Agent, McpServer, Skill, Hook,   │
  │ GitHub / Okta exports    │ ───────────────────▶ │  Credential(presence), Capability, Owner,│
  └──────────────────────────┘                      │  Location, Source(digest)                │
                                                    └───────────────┬──────────────────────────┘
  network team                                                      ▼
  ┌──────────────────────────┐                      ┌──────────────────────────────────────────┐
  │ DNS / proxy / Zeek logs  │ ───────────────────▶ │  analysis (deterministic)                │
  └──────────────────────────┘                      │   capability model → trifecta → rules    │
                                                    │   → OWASP/ATLAS mapping → explained score│
  repositories                                      └───────────────┬──────────────────────────┘
  ┌──────────────────────────┐                                      ▼
  │ source + .github/        │ ───────────────────▶ ┌──────────────────────────────────────────┐
  └──────────────────────────┘                      │  census store (per tenant)               │
                                                    │   snapshots → diff → registry compare    │
                                                    └───────────────┬──────────────────────────┘
                                                                    ▼
                          ┌─────────────────┬────────────────┬──────────────────┬───────────────┐
                          │ report .md/.html│ census .json   │ audit .csv       │ exports       │
                          │ (customer)      │ (machines)     │ (auditors)       │ AgentShield   │
                          └─────────────────┴────────────────┴──────────────────┤ plan, VEIL    │
                                                                                 │ seed policy   │
                                                                                 └───────────────┘
```

Data flows one way: collectors produce evidence, analysis produces findings,
the store keeps snapshots, outputs render them. Nothing in the analysis reads
the filesystem or the network. It works on the normalised model only, so it can
be tested with synthetic input.

The full architecture (packages and import rules, file formats with JSON
Schemas, every collector's allowlist, the redaction twins, the rule conditions,
the command line, tenants, tests and the build order) is in
[docs/architecture/](docs/architecture/overview.md). The diagrams are in
[docs/diagrams/](docs/diagrams/):

![Where Muster sits at a customer and an MSP](docs/diagrams/muster-where.png)

![The pipeline and its trust boundaries](docs/diagrams/muster-pipeline.png)

## The data model

All records carry `tenant`, `source` (which evidence they came from) and
`confidence` (see below). IDs are stable: they come from what the thing *is*,
not from when it was seen.

```
ID = prefix + "_" + first 12 hex of sha256(tenant | kind | canonical locator)
```

| Record | Prefix | Canonical locator | Main fields |
|---|---|---|---|
| **Org / Tenant** | `org_` | the tenant slug | name, created, sources enabled |
| **Host** | `hst_` | computed at ingest, not on the host: HMAC of the machine id (else the lowercase hostname) with the tenant's collection key | hostname, os, user accounts seen, collected_at |
| **Agent** | `agt_` | `tool` + scope + path or app id (for example `claude-code` + `user` + home of one user on one host) | name, kind (`coding-agent`, `desktop-assistant`, `local-assistant`, `framework-app`, `ci-agent`, `saas-agent`, `workflow-agent`), tool, version if known, host, owner, location, mode flags (permission mode, sandbox mode), first_seen, last_seen |
| **Context** | `ctx_` | agent + project path (empty for the user context) | servers declared and active, tools, permissions and modes after precedence; the unit the trifecta is judged on |
| **McpServer** | `mcp_` | `transport` + `command+args` or `url` (normalised, no secrets) | name as configured, transport (`stdio`, `http`, `sse`, `ws`), package (`npm:name@version`, `pypi:`, `docker:`, `path:`, `url:`), pin state (`exact`, `range`, `latest`, `none`), remote host, auth state (`none`, `header`, `oauth`, `unknown`), tools allow/deny lists, trust flag, used_by (agents) |
| **Skill** | `skl_` | owner dir + skill dir name + content digest | name, source (`local`, `marketplace:<name>`, `git:<url>`, `unknown`), files, declared tools, has scripts |
| **Hook** | `hok_` | agent + event + matcher + command string | event, matcher, handler kind (`command`, `http`, `prompt`, `agent`), command text (redacted), runs shell |
| **Credential** | `crd_` | agent + place + key name | place kind (`env-literal`, `env-reference`, `header-literal`, `file`, `keychain-presumed`, `helper-command`), key name, kind guess (`openai`, `anthropic`, `github`, `aws`, `generic`), fingerprint (keyed hash prefix), file mode, **never the value** |
| **Capability** | `cap_` | agent + capability name + evidence id | class (see below), autonomy (`autonomous`, `ask`, `deny`), reach (`local`, `project`, `account`, `internet`), derived_from (record ids) |
| **Permission** | `prm_` | agent + rule text | tool pattern, decision (`allow`, `ask`, `deny`), scope of file (managed, user, project, local) |
| **Owner** | `own_` | user principal | name, email or account, source of attribution, confidence |
| **Location** | `loc_` | host + path or URL | kind, path, mode, owner uid, size, mtime |
| **Source** | `src_` | file digest | path in bundle, sha256, size, collector, format, parse result |
| **Finding** | `fnd_` | rule id + subject id + evidence ids | rule, severity, score parts, labels, explanation, evidence, state (`open`, `accepted`, `fixed`) |
| **Snapshot** | `snp_` | tenant + timestamp | list of record ids with content hashes, source digests, collector versions |
| **Diff** | — | two snapshots | added, removed, changed (field-level), findings opened or closed |

### Confidence

Every record states how it was learned. This is the honest part of the model.

| Level | Meaning | Example |
|---|---|---|
| `declared` | read from a configuration the tool itself uses | a server in a user's MCP config |
| `observed` | seen in a log or a grant | a DNS lookup of an AI API; an OAuth grant in an export |
| `inferred` | derived by a documented rule | a framework imported in code |
| `presumed` | expected from the platform but not seen | "a login probably sits in the Keychain" |

`declared` for a configuration does not mean the agent *runs*. A census has a
`seen_running` flag that is true only when a log, a process list item or a
recent file change supports it.

### Capability classes

Capabilities describe what a tool or server lets an agent do. They come from a
**built-in catalogue** (a table of well-known tools and servers, by name and
package) and from **name and permission patterns**. An unknown server gets the
capability `unknown-tools`, which the trifecta treats as "could be anything".

| Class | Examples that map to it |
|---|---|
| `read-private-data` | file read outside a public checkout, mail read, drive/doc read, database query, private repo read, secrets manager read, browser profile or cookie access, a CRM |
| `ingest-untrusted` | web fetch and search, browser automation, reading issues/PRs/tickets/comments from people outside the team, reading inbound mail, chat channels with external members, files downloaded from the internet, public-repo clones |
| `communicate-out` | HTTP request to arbitrary hosts, send mail or chat, create a public post, comment on an issue/PR, push a branch, open a PR, any remote MCP server (it is an outbound path to a third party), shell with network |
| `execute-code` | shell, code interpreter, package install, scripts in skills, hook commands |
| `write-data` | file write or edit, repo write, ticket update, database write, money movement |
| `manage-identity` | create tokens, edit permissions, admin APIs of SaaS |
| `persist` | write to the agent's own memory, instruction files, skills, schedules |

A class carries an **autonomy** value taken from permission rules: `deny` (blocked),
`ask` (human approves each time), `autonomous` (allowed without asking or the
tool runs in a mode that skips prompts). An agent in a bypass mode makes every
reachable class `autonomous`.

## Where agents live, and how Muster finds them

Agents in a company come in four kinds:

- **Built into an app:** Copilot in Microsoft 365, Slack AI, Gemini in Google
  Workspace, GitHub's coding agent, Agentforce. They run in the vendor's cloud
  and show only in that vendor's admin consoles and exports.
- **Made on a platform:** Copilot Studio, Agent Builder, Zapier, n8n, custom
  GPTs. The platform keeps an inventory that an admin can export.
- **Built by the company:** code that calls Slack, GitHub or mail. It runs on a
  server, a VM, in CI, in a cloud account or in Kubernetes. To touch an app it
  must hold a grant there: an OAuth client, a service account, an installed app.
- **On a person's machine:** Claude Code, Cursor, Copilot, Codex and the like,
  with their own settings files.

An agent cannot hide from all three of these views at once, so Muster takes
all three and joins them into one record per agent:

| View | What it sees | Inputs | Release |
|---|---|---|---|
| **Where it runs** | machines, servers, CI pipelines, company code | settings files, service files, workflows, dependency lists | 0.1.0 |
| **Which identity it uses** | grants in Entra, Google, Slack, GitHub, Okta; the Copilot Studio inventory | admin exports | 0.2 |
| **What it talks to** | traffic to AI services and MCP servers | Zeek, proxy and VEIL logs | 0.2 |
| **Where it runs, in the cloud** | agents in AWS, Azure, Google Cloud and Kubernetes | exported cloud inventories | 0.2 |
| **Made on a platform, beyond Microsoft** | Agentforce, Zapier and n8n agents | platform exports | 0.2 |

Every input is a file that a customer's admin exports or a collector writes.
Muster never calls a cloud or SaaS API itself: that keeps it offline, keeps the
customer's credentials out of it, and lets an MSP run it without holding any
client's admin rights.

## Collectors

Every collector is a pure function from bytes to records. It never touches the
network and never executes anything. Each collector declares: what it reads,
the formats, the confidence it produces, and what it cannot see.

### Safety rules (apply to every collector)

1. **Read-only.** Open files read-only. No writes next to the evidence.
2. **Never follow symlinks.** Use `lstat`; a symlink is recorded as a symlink
   with its target text and is not opened. This stops a planted link from
   pointing Muster at `/etc/shadow` or another tenant's bundle.
3. **Bounded.** Maximum file size (default 2 MiB for configs, 8 MiB for
   workflows), maximum files per directory (5,000), maximum directory depth
   (12), maximum JSON/YAML nesting (64), maximum records per file. Over the
   limit: record "truncated" with a finding, and continue.
4. **Never execute.** No `exec`, no shelling out, no template expansion, no
   evaluation of `${...}`. A `headersHelper`, `apiKeyHelper`, hook or `command`
   is text. Muster records it and flags it.
5. **Redact at collection.** Values under secret-like keys, and any string that
   matches a token shape, are replaced by
   `MUSTER-REDACTED-<length class>-<fp>` before they reach the bundle. `fp` is
   a keyed hash prefix (key per tenant, carried to the host in a collection
   kit) so the same secret in two places can be linked, and not guessed. Only
   key names, presence, length class and fingerprint remain. The textual pass
   is byte-identical in Go, `sh` and PowerShell; the binary adds a structural
   pass ([docs/architecture/redaction.md](docs/architecture/redaction.md)).
6. **Strict parsing.** Parse as data. Duplicate keys, invalid UTF-8, huge
   numbers, BOMs and comments (JSON5) are handled and noted, never crash.
   A parse error is a finding `MS-900` for that file, not a failure of the run.
7. **Hostile content.** Any string from a file (server name, skill description,
   path) can carry terminal escapes, Markdown, HTML or prompt-injection text.
   It is stored as data, escaped on output (see threat model), and never used
   to decide anything except as a literal key.
8. **Collector versions are recorded** in each snapshot, so a diff can tell "the
   agent changed" from "the parser improved".

### Host scan

*Reads.* The tool directories and files listed in section 1 of the research notes, per
operating system and per user account: user and project settings, MCP files,
skills, hooks, plugins, instruction files and credential file *metadata*. Reading
the process list for known agent binaries is left for a later release.

| Format | Files | Notes |
|---|---|---|
| Claude Code | `~/.claude/settings.json`, `~/.claude.json` (top-level and per-project `mcpServers`), `.claude/settings*.json`, `.mcp.json`, managed settings and managed MCP, `skills/`, `agents/`, plugins | reads `permissions`, `defaultMode`, `hooks`, `env` key names, `enabledPlugins`, marketplaces; never reads transcripts or history |
| Claude Desktop | `claude_desktop_config.json`, `.mcpb` manifests | `mcpServers`; extension manifest declared permissions |
| Cursor | `~/.cursor/mcp.json`, `.cursor/mcp.json`, rules files | |
| VS Code / Copilot | `mcp.json` (`servers`, `inputs`), `.mcp.json`, `~/.copilot/mcp-config.json`, `.github/copilot-instructions.md`, `.github/agents/` | both generations of file |
| Codex CLI | `~/.codex/config.toml`, project `.codex/config.toml`, `AGENTS.md` | `approval_policy`, `sandbox_mode`, `mcp_servers.*`, rules |
| Gemini CLI | `~/.gemini/settings.json`, `GEMINI.md`, extensions | `trust`, `httpUrl`, tool lists |
| Windsurf, Cline, Roo, Continue, Goose, Zed, JetBrains | per research, one parser per format | v0.1 covers the two or three that exist on the first customers' machines |
| OpenClaw | `~/.openclaw/openclaw.json` (JSON5), `skills/`, workspace skills, `skills.load.extraDirs`, gateway bind and auth presence, channel list | skills installed from a registry are tagged by source |
| Agent runtimes in services | `systemd` units, `launchd` plists, Docker Compose files that run a known agent image | read as text |

*Confidence.* `declared` for configuration, `presumed` for keychain logins.
*Cannot see.* Agents in an editor's private database, agents started with
command-line flags only, agents on machines nobody collected from, anything
that is encrypted or in a keychain.

### Config bundles

A **bundle** is the unit that crosses from customer to analyst. It is a tar of:

```
bundle.json        manifest: tenant, host id, collector version, time, os,
                   list of files with path, sha256, size, mode, uid, kind
files/<n>          redacted copies of the config files (one level, no tree)
notes.txt          what the collector skipped and why
```

`muster verify` recomputes every digest. A bundle can be hashed and signed by
KRYPT before it travels (see Fit). The scan reads bundles, so analysis can run
on a laptop that is not the customer's.

### SaaS exports

*Reads.* CSV or JSON files an admin exports (commands in research §2):

| Source | Records produced | Cannot see |
|---|---|---|
| Entra: delegated grants, app role assignments, EntraExporter tree, agent identities | OAuth client → `Agent(kind=saas-agent)` with scopes → capabilities; sponsor or owner → `Owner` | which user's chat started which action |
| Copilot Studio inventory CSV | `Agent(kind=saas-agent)` with maker as owner, `entraAgentId` | content of the agent |
| Google Workspace tokens report / GAM CSV | OAuth client id → agent; scopes → capabilities; users who granted → owners | usage after the grant |
| Slack installed-apps CSV | app → agent with scopes | bot message content |
| GitHub app installations JSON | app → agent with permissions → capabilities (`contents:write`, `issues`, `actions`) | OAuth app authorisations unless exported separately |
| Okta apps JSON | app integration → agent when its type or name matches the agent catalogue | |

*Rules.* Importers use a **header alias table** (`ClientId` = `client_id`; an
Entra grant's `clientId` is not the app's `appId`). Unknown columns are listed, not fatal. A scope string maps to a
capability through a catalogue (for example `Mail.Send` → `communicate-out`;
`Files.ReadWrite.All` → `read-private-data` + `write-data`;
`https://www.googleapis.com/auth/drive` → the same). Unmapped scopes become
`unknown-tools` and a finding asking for review.
*Confidence.* `observed` for grants; `inferred` for "this OAuth client is an
agent" (decided by a catalogue of known agent products and by name patterns,
shown with the reason). The exports, files and rules are specified in
[docs/architecture/saas.md](docs/architecture/saas.md), which holds where it
differs from this table.

### Cloud inventories

Agents in AWS, Azure, Google Cloud and Kubernetes are read from inventories that
a customer's administrator exports. The exports, files and rules are specified
in [docs/architecture/cloud.md](docs/architecture/cloud.md).

### Network logs

*Reads.* Zeek `dns.log` / `conn.log` / `ssl.log` (TSV and JSON), common proxy
and firewall exports (CSV with a user-supplied column map), and VEIL audit
lines. For each source host: lookups of AI provider and agent-platform domains
(built-in list seeded from the catalogues in research §3, versioned, with
`shared` domains marked so that `github.com` alone is never a hit), counts per
day, first and last seen, user agent when present.
*Produces.* `Agent(kind=observed-client)` records tied to a host, with
confidence `observed`. They are joined to host-scan agents by host; a host with
AI traffic and no agent from the scan becomes a finding `MS-040` ("traffic
without a known agent").
*Cannot see.* Encrypted DNS, traffic through a personal hotspot, anything not
logged. It proves a conversation with a provider, not an agent.

### Repository scan

*Reads.* A checkout or a bundle of one: `.github/workflows/*.yml`, composite
actions, `package.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`,
lock files, `Dockerfile`, agent config in the repo (`.mcp.json`, `.cursor/`,
`.claude/`, `AGENTS.md`), and source files by import pattern.
*Produces.*
- `Agent(kind=framework-app)` per detected framework with the evidence
  (dependency name and import line), the tools it registers when they are
  literal (`@tool`, `tools=[...]`), the model name when literal.
- `Agent(kind=ci-agent)` per workflow job that runs an agent action or CLI:
  trigger set, `permissions:`, secrets referenced in the job, guard inputs.

*Rules.* No expression evaluation: `${{ ... }}` is text. A trigger is
"untrusted" by a fixed list (`issues`, `issue_comment`, `pull_request_target`,
fork `pull_request`, `discussion*`, `repository_dispatch`, `workflow_run`
chained from those). Code is parsed with a tolerant tokenizer, never imported
or run.
*Cannot see.* Agents assembled at runtime, dynamic tool lists, prompts loaded
from a database, code that is not in the scanned repositories.

## Analysis

All analysis works on the normalised model. It is deterministic: the same
snapshot always produces the same findings and the same scores.

### Capability model per agent

1. Collect every `McpServer`, tool, permission, hook, skill and mode that
   applies to the agent, respecting scope precedence of the tool (managed
   beats user beats project; a deny at any level wins).
2. Map each to capability classes through the catalogue and the patterns.
3. Apply permissions: the autonomy of a class is the loosest decision that
   applies to a tool in that class, after denies.
4. Record `derived_from` so a reader can follow a capability to the exact line.

The output is a table per agent: class × autonomy × evidence.

### Lethal trifecta: precise definitions

For one agent in one session context (an agent and the servers it loads
together) define three legs. Each leg has a state: `yes`, `possible`, `no`.

- **Leg P (private data)**: `yes` when the agent has a `read-private-data`
  capability that is `ask` or `autonomous` and is not narrowed to a public
  location. `possible` when it has `execute-code` (a shell reads anything the
  user can read) or `unknown-tools` and no sandbox is configured. `no` when
  all such capability is denied or sandboxed to a directory that holds nothing
  private (an explicit sandbox mode with no network and a workspace root).
- **Leg U (untrusted content)**: `yes` when the agent has `ingest-untrusted`
  that is `ask` or `autonomous`. `possible` when it reads from a source that
  can contain third-party text (an inbox, a ticket queue, a repository that
  accepts outside issues, a shared channel) or loads unreviewed skills,
  plugins or instruction files from outside the team. `no` otherwise.
- **Leg X (external communication)**: `yes` when the agent has
  `communicate-out`, including any remote MCP server and any `execute-code`
  without a network deny. `possible` when the only outbound path is a tool
  that writes to a place others read (a comment, a file in a public repo, a
  calendar invite). `no` when every outbound class is denied or the sandbox
  denies network.

**Verdict:**

| Legs | Verdict |
|---|---|
| P, U, X all `yes` | `trifecta` (finding `MS-001`, critical if X is `autonomous`, high if it needs approval) |
| all three at least `possible`, at most two `yes` | `trifecta-possible` (`MS-002`, high or medium) |
| exactly two legs `yes` or `possible` | `two-legs` (info, listed in the census) |
| otherwise | `none` |

The verdict always lists which capability supports each leg. The user can
mark an agent "accepted" with a reason; the finding stays in the file but
drops out of the score.

A **sandbox** reduces legs only when the configuration says so (for example a
read-only or workspace-write sandbox with network off). Muster does not assume
a sandbox exists.

### Findings catalogue

Rule IDs are stable and written in the report. Labels use OWASP Agentic
Applications (ASI) and MITRE ATLAS ids.

| ID | Finding | Condition | Labels | Base severity |
|---|---|---|---|---|
| MS-001 | Lethal trifecta | all three legs `yes` | ASI01, ASI02, AML.T0051, AML.T0086 | critical / high |
| MS-002 | Trifecta possible | see above | ASI01, ASI02 | high / medium |
| MS-010 | Ambient credential in agent environment | literal secret under `env`/`headers`/`apiKey`, or the agent inherits cloud/API keys from a shell profile it reads | ASI03 | high |
| MS-011 | Credential file readable by others | auth file mode wider than 0600, or in a synced/shared folder | ASI03 | high |
| MS-012 | Helper command supplies credentials | `headersHelper`, `apiKeyHelper` | ASI03, ASI05 | medium |
| MS-020 | Unpinned MCP package | `npx -y name`, `latest`, range, or no version; `uvx`/`pipx` without pin | ASI04, AML.T0010 | high for stdio, medium otherwise |
| MS-021 | MCP server from unusual source | path outside the project, git URL, unknown registry, package typo-close to a known one | ASI04, AML.T0010 | medium |
| MS-022 | Remote MCP without authentication | `http`/`sse`/`ws`, no header, no OAuth block | ASI03, ASI07 | high |
| MS-023 | Remote MCP over plain HTTP or to a raw IP | scheme `http://` (not loopback), or IP literal | ASI07 | high |
| MS-024 | Server trust flag set | Gemini `trust: true`, similar | ASI02 | medium |
| MS-030 | Permission checks bypassed | `bypassPermissions`, `danger-full-access`, `approval_policy = never` combined with write/exec, auto mode, "allow all" | ASI02, ASI03 | high |
| MS-031 | Broad allow rule | `Bash(*)`, `*` for tools, `curl:*` | ASI02 | medium |
| MS-032 | Safety controls disabled | `disableAllHooks`, `disableBypassPermissionsMode` false where policy expects true | ASI02 | medium |
| MS-033 | Project can widen permissions | project-scope file sets a permissive mode or enables all project MCP servers | ASI01, ASI04 | high |
| MS-040 | AI traffic without a known agent | host has AI-domain traffic, no agent in the scan or registry | ASI10, MCP09 | medium |
| MS-041 | Agent not in the registry | `declared` or `observed` agent with no AgentShield identity | ASI10 | medium |
| MS-042 | Registered agent not seen | in the registry, absent from the census for N days | ASI10 | low |
| MS-050 | Hook runs a command | any `command` hook; higher when it calls network tools or reads a project file | ASI05 | medium |
| MS-051 | Hook from a project file | hook defined in project scope (a clone can add it) | ASI05, ASI04 | high |
| MS-060 | Untrusted skill or plugin | skill/plugin from a marketplace not on the allow list, from git, or unknown; contains scripts | ASI04, AML.T0010 | medium |
| MS-061 | Skill or instruction file changed | digest differs from the last snapshot with no version change | ASI04, ASI06, AML.T0080 | medium |
| MS-062 | Instruction file with hidden content | zero-width characters, HTML comments with imperative text, very long lines in an instruction file | ASI01, AML.T0051 | medium |
| MS-070 | Agent workflow with untrusted trigger and secrets | CI job runs an agent, an untrusted trigger fires it, and the job has secrets or a write token | ASI01, ASI03, AML.T0051 | critical |
| MS-071 | Agent workflow with write permissions | `permissions` write or unset (default token) for an agent job | ASI03 | high |
| MS-072 | Agent action guard open | `allowed_non_write_users: "*"` and similar | ASI01 | critical |
| MS-073 | Agent action not pinned by digest | `uses: owner/action@tag` instead of a commit hash | ASI04 | medium |
| MS-080 | SaaS agent with broad scopes | OAuth client holds `*.ReadWrite.All`, mail send, drive full, repo admin | ASI03 | high |
| MS-081 | SaaS agent with no owner | no sponsor, maker disabled or departed | ASI03, ASI10 | high |
| MS-082 | Tenant-wide consent to an agent | admin consent for all users | ASI03 | high |
| MS-090 | Local assistant exposed | OpenClaw or similar gateway bound to a non-loopback address, or auth absent | ASI03, ASI10 | critical |
| MS-091 | Plaintext keys in assistant config | literal keys in a gateway config | ASI03 | high |
| MS-100 | Agent without an owner | owner attribution failed | ASI10 | medium |
| MS-110 | Permission loosened | a mode, sandbox, approval policy or rule moved to a looser value since the last snapshot | ASI02, AML.T0053 | high |
| MS-111 | Server re-pointed | same server name in the same context, different package, command or URL | ASI04, AML.T0110 | high |
| MS-112 | Pin weakened | exact version or digest became a range, `latest`, a tag or nothing | ASI04, AML.T0010 | high |
| MS-900 | File could not be parsed | parse error or truncation | — | info |
| MS-901 | Unrecognised file format | newer format version or unknown top-level keys | — | low |
| MS-902 | Evidence quality | a file skipped (too large, not UTF-8, a link, unreadable) or a collection limit reached | — | low / medium |
| MS-903 | Secret reached a bundle | the ingest structural pass found an unredacted secret in a script bundle | — | critical |

Each rule's exact condition, inputs, evidence and test cases are in
[docs/architecture/analysis.md](docs/architecture/analysis.md).

Rules are data (a table plus small Go functions that read the model). A
`muster rules` command lists them with their conditions. Each rule has a test
case in the simulator, and a ground-truth key (see below).

### Owner attribution

In order of strength:

1. an explicit sponsor/maker/owner in a SaaS export (`declared`);
2. the OS account that owns the config file or the home directory it lives in
   (`declared`, maps to a person through a user-supplied directory file);
3. the author of the repository commits touching the workflow or the config
   (from a `git log` extract in the bundle, `inferred`);
4. the person who granted an OAuth consent (`declared`);
5. nothing: finding `MS-100`.

A shared account (`root`, `ubuntu`, `admin`) never counts as an owner.

### Explainable scoring

Each agent gets a score from 0 to 100 and a list of **score parts**, each with
the rule, the points and the evidence. The score is the sum, capped at 100.

```
base                      0
MS-001 trifecta           +40 (critical) / +30 (high)
MS-002 possible           +20 / +12
MS-070 / MS-072 / MS-090  +35
MS-010 / MS-011 / MS-022  +15 each
MS-030                    +15
MS-020 / MS-021           +8  (stdio +12)
MS-050 / MS-051 / MS-060  +6 to +10
MS-100 / MS-081           +10
accepted finding          0, still listed
modifiers                 ×1.2 if autonomous outbound; ×0.6 if sandboxed with network off
```

The report prints the sum as a list ("40 trifecta: P from `Bash` and
`filesystem`, U from `fetch`, X from remote server `crm`"). The weights are in a
file the customer can change. A score is a sorting aid, not a verdict.

### Mapping to standards

The mapping is a table in the code, not guessed: each rule above names its
OWASP Agentic (ASI01–ASI10), OWASP MCP (for example MCP09 Shadow MCP Servers)
and MITRE ATLAS ids. Auditors find them in `audit.csv` and `muster rules`. The
ids are re-checked against the published documents before each release (research §6).

## The census over time

- A **snapshot** is the full set of records at one moment, plus source digests
  and collector versions. Snapshots are append-only files. `muster census`
  writes one per run.
- A **diff** compares two snapshots field by field. The weekly report leads
  with: new agents, removed agents, changed servers (command, pin, URL),
  permission mode changes, new findings, closed findings, skills whose digest
  changed.
- **Drift detection** flags changes that matter: a pinned server became
  `latest`; a mode loosened; a remote server appeared in a project file.
- **Registry comparison**: `muster registry <agentshield-export>` loads the
  agents AgentShield knows (names, owners, roles). Each census agent is
  `known` (the registry entry carries the agent's `muster_id` attribute, or
  `registry-map.toml` maps the two), `unknown` (in the census, not in the
  registry: `MS-041`), or the reverse, `stale` (in the registry, not seen for
  `registry_stale_days`: `MS-042`). Names alone never match, because names
  change and two people's "helper" agents would merge. The export is a file;
  Muster never calls AgentShield.
- **Drift findings**: `MS-110` (loosened), `MS-111` (re-pointed), `MS-112`
  (pin weakened), and `MS-061` for changed skill or instruction content.
- **Accepted risks**: a file `accepted.toml` in the tenant directory holds
  accepted findings with a reason, an owner and an expiry date. Expired
  acceptances reopen.

## Outputs

| Output | For | Notes |
|---|---|---|
| `report.html` / `report.md` | the customer | one page summary (agents, top risks, what is new), per-agent pages, evidence listed with file and field, an "unknown and unseen" section, the honest limits; self-contained HTML, no scripts, no remote assets |
| `census.json` | machines | the full model and findings with stable IDs and a schema version |
| `audit.csv` | auditors | one row per agent: id, name, kind, owner, host, capabilities, findings, score, first and last seen, standard labels |
| `diff.md` | weekly mail | what changed |
| `agentshield-plan.sh` | an admin | a list of `veilctl agent add ...` commands and role suggestions for agents that are `unknown`. **A plan, never applied by Muster.** Each line has the evidence as a comment |
| `veil-seed-policy.draft.toml` (later release) | an admin | a starting VEIL policy in VEIL's own TOML policy format (`[[mcp.rules]]` with CEL conditions) from what was observed: allowed servers by pinned package/URL, denied unpinned ones, outbound domain allow list per agent role. Marked draft |
| `bundle-manifest.json` | the collector | for `muster verify` |

All text from evidence is escaped for the format it appears in (see threat
model). The HTML report can be printed to a PDF without anything else.

## Multi-tenant MSP mode

- A **tenant** is a directory: `tenants/<slug>/` with `tenant.toml`,
  `bundles/`, `repos/`, `snapshots/`, `reports/`, `accepted.toml`,
  `owners.csv`, `keys/` and optional `weights.toml`, `catalog.local.toml`,
  `registry.json`, `registry-map.toml`. Every file access goes through an
  `os.Root` opened on the tenant directory.
  Nothing is shared between tenant directories.
- The per-tenant **collection key** (used for secret fingerprints and host
  IDs) lives in the tenant directory with mode 0600. It reaches customer
  machines in a per-tenant **collection kit** (`muster tenant kit`: the
  binaries, the scripts, the key and a README). A fingerprint in one tenant
  cannot be matched against another.
- **Consolidated view**: `muster msp` reads *summaries* (counts, scores,
  finding ids, no evidence text, no hostnames unless the MSP enables it) from
  each tenant and renders a table: tenant, agents, unknown agents, critical
  findings, new this week. Evidence remains in the tenant's own directory.
- Every command takes `--tenant`. A path that resolves outside the tenant
  directory is refused. A bundle whose manifest names a different tenant is
  refused. Reports for tenant A cannot embed records of tenant B because the
  report builder is given one tenant's snapshot only.
- **Roles**: an MSP can give a customer admin a read-only copy of their own
  report folder. Muster has no accounts; separation is by directory and by file
  permissions, documented in the deploy guide.

## Packaging

Follows `PRODUCT-STANDARD.md`.

- **CLI `muster`**: `collect` (the same allow list as the scripts),
  `scan`, `import`, `repo`, `census`, `diff`, `report`, `export`,
  `registry`, `verify`, `accept`, `tenant` (`init`, `kit`, `rotate-key`),
  `rules`, `sim`, `eval`, `version`; later `msp`, `import-saas`, `net`.
- **Collection scripts** (`collect-unix.sh` in POSIX `sh` for macOS, Linux
  and BSD; `collect-windows.ps1`): a readable companion to `muster collect`,
  with no dependencies. In this release they list the paths in the allow list
  (`--list`, generated from the catalogue) and print one file as the textual
  redaction pass would leave it (`--redact-only`, byte-identical to the
  binary's and checked against it in tests for the shell script). Only the
  binary writes bundles; scripts that write them are later. They never upload.
- **Docker image** (`muster:<version>`, distroless, non-root, read-only root
  file system): mounts a tenant directory read-write and bundles read-only.
- **Tarballs** `muster-v<version>-<os>-<arch>.tar.gz` with `SHA256SUMS`,
  plus `examples/` (a made-up office) and the docs. The scripts travel in the
  collection kit.
- **Docs**: `docs/deploy.md`, `docs/configure.md` (weights, catalogues, accepted
  risks, owners file), `docs/operate.md` (weekly routine, backup, upgrade),
  `docs/collect.md` (what is read, and the tool versions behind each
  collector), `docs/threat-model.md`.
- **Customer README outline**: what it answers; the five-minute first census on
  one machine; day 1 (collect from five machines, read the report); day 30
  (weekly diff, accepted risks, owners file); bad day (an unknown agent holds
  a trifecta: what to check, how to hand the plan to AgentShield); limits.
- Go 1.27.4, module `github.com/Vasant18/muster`: the standard library plus
  two parsers, `go.yaml.in/yaml/v3` and `github.com/pelletier/go-toml/v2`, and
  four library packages of `github.com/Vasant18/krypt` for sealed bundles
  (reasons in [docs/architecture/decisions.md](docs/architecture/decisions.md)).
  Muster's own settings files are TOML.
  Product modules are used at tagged versions only (no relative `replace`).

## Simulator and evaluation

The simulator builds **synthetic organisations in the real formats**, with a
ground-truth file that says exactly what is planted. Nothing is scanned from a
real machine in tests.

### Generated worlds

A `world` is a set of tenants; each has machines, repositories, SaaS exports
and logs.

- **Machines.** Home directories with Claude Code, Desktop, Cursor, Codex,
  Gemini, VS Code and OpenClaw layouts, including both generations of file
  names. A mix of tidy setups and messy ones.
- **Planted items** (the ground truth):
  - *shadow agents* — an assistant nobody registered, one with no owner;
  - *a trifecta agent* — mail read + web fetch + a remote server, autonomous;
  - *an unpinned server* — `npx -y some-package`, and a typo-close package name;
  - *a risky workflow* — agent action on `issue_comment` with a publish token
    and `allowed_non_write_users: "*"`;
  - *credentials* — a literal token in `env`, a world-readable auth file;
  - *a tampered skill* — digest changes between snapshots;
  - *SaaS agents* — an OAuth client with broad scopes and no sponsor;
  - *network-only agents* — a host with API lookups and no config.
- **Benign look-alikes.** A pinned server with the same name as a risky one; a
  workflow with an agent but `permissions: read` and a trusted trigger; a
  secret *reference* (`${TOKEN}`) that must not be reported as a literal; a
  shell tool inside a no-network sandbox; an auditor who has `curl` in a
  README; a framework name in a comment.
- **Clean machines.** Several worlds with *nothing* planted, to measure false
  positives.
- **Time.** Worlds advance in weeks: agents appear, servers change, a mode
  loosens, one agent goes away. The simulator writes each week's files.
- **Formats.** Fixtures are copied from real tool output (structure only, fake
  values) for each tool version supported, and listed in a `formats.md` with
  the version they came from. When a tool changes its file, one fixture
  changes.

### Metrics

| Metric | Definition | Target |
|---|---|---|
| Discovery recall | planted agents found / planted agents, by kind | ≥ 0.95 for host scan, ≥ 0.9 SaaS, ≥ 0.8 network-only |
| Discovery precision | real agents / reported agents | ≥ 0.95 |
| Trifecta correctness | confusion matrix on planted trifecta, two-leg and benign agents | 0 misses on planted trifectas; ≤ 1 per 100 benign agents flagged |
| Owner attribution | correct owner / agents with a ground-truth owner; share left unowned when no owner exists | ≥ 0.9; never a shared account as owner |
| False positives on clean worlds | findings of severity ≥ medium per clean machine | ≤ 0.05 |
| Diff correctness | planted changes reported / planted changes; spurious changes per diff | ≥ 0.98; 0 spurious on identical input |
| Secret safety | occurrences of any planted secret value in bundles, store, reports, logs, errors | **exactly 0** |
| Output safety | planted escapes/Markdown/HTML in evidence that reach a renderer unescaped | **exactly 0** |

Every metric has a test; the secret and output safety rows fail the build.

### Hostile-config fuzz plan

- **Structure fuzz**: mutate every fixture (truncate, duplicate keys, nest to
  depth 10,000, huge arrays, NUL bytes, invalid UTF-8, BOM, CRLF, JSON5
  quirks, YAML anchors and merge keys, TOML edge cases); the run must finish,
  stay under a memory ceiling, and produce `MS-900` rather than a crash.
- **Filesystem fuzz**: symlink loops, links to `/etc`, links into another
  tenant, FIFOs and device files, files that change while read, directories
  with 100,000 entries, path names with newlines and escapes.
- **Content fuzz**: server names with terminal escapes, `<script>`, Markdown
  links, backticks and pipes (to break tables), CSV formula starts (`=`, `+`,
  `-`, `@`), prompt-injection text in skill descriptions. Rendering must
  neutralise all of it.
- **Secret fuzz**: secrets in odd places (inside URLs, in `args`, in comments,
  in base64, split across keys). Redaction must catch the token shapes
  documented in the catalogue; what it cannot catch is listed in the limits.
- **Differential check**: the collection script's redaction and the binary's
  redaction run on the same inputs and must produce identical output.

## Threat model for Muster itself

Muster reads files an attacker may control. The attacker's goals: make Muster
leak a secret, run code, read files it should not, crash, hide an agent, forge
a clean result, or turn the report into an attack on the reader.

| Threat | Control |
|---|---|
| Config points Muster at a secret file through a symlink | `lstat` only; symlinks are recorded, not opened |
| Config path traversal (`../`) in a skill reference or `cwd` | paths are data; never joined to the filesystem except inside the bundle by index |
| A file is huge, deeply nested or slow to parse | size, depth, count and time limits per file and per run |
| Secret in a config copied into the bundle or report | redaction at the source; keyed fingerprints; secret-safety test is a build gate; reports show names and fingerprints only |
| Muster runs something named in a config | no `exec`; commands are strings; checked by a test that fails if the binary imports a process-spawning package outside the collector script boundary |
| Terminal escape sequences in a server name | all CLI text output passes a sanitiser that replaces control characters with visible escapes |
| Markdown or HTML injection in the report | every evidence string is escaped for its output format; HTML has a strict content security policy meta tag, no scripts, no remote loads; Markdown escapes pipes, backticks, brackets and leading markers |
| CSV formula injection | cells that start with `= + - @ \t \r` are prefixed with `'` |
| Prompt injection into whoever reads the report with an assistant | the report marks evidence blocks as quoted data and never places raw file text in headings or instructions; the JSON keeps evidence in separate fields |
| An attacker plants a file to *hide* an agent | the census also reports "evidence quality": files skipped, truncated, unreadable; an unreadable config is a finding, not silence |
| An attacker plants a file to forge a *clean* result | results include source digests; `muster verify` detects tampering after collection; a tenant can require bundles signed with KRYPT, so a bundle from a machine that holds no signing key is refused |
| Cross-tenant leakage | tenant directory boundary, per-tenant keys, summary-only MSP view, path checks |
| Collector script modified before use | script digests are published with the release; the script is short and printed in the docs |
| Supply chain of Muster | standard library, two pinned parsers and four pinned KRYPT packages; no downloads at run time; release tarballs with checksums and signed tags |

## Honest limits

- **Muster sees configuration and evidence, not behaviour.** A declared agent
  may never run. An undeclared one may run all day.
- **Machines nobody collected from do not exist** in the census. Coverage is
  reported as "N hosts collected of M expected" when the customer gives a list.
- **Formats change.** A new version of a tool can move its files; the
  fixtures and the `formats.md` file are the defence, and the report names the
  versions the parsers know.
- **The capability catalogue is finite.** Unknown servers count as
  `unknown-tools` and raise a review finding. That finding is noisy by design.
- **The trifecta verdict is a structural check.** It does not prove an attack
  is possible; it proves the three ingredients are present together.
- **Redaction cannot catch every secret shape.** The catalogue covers common
  token formats and every value under secret-like keys. A bare random string in
  a free-text field can pass. The bundle is treated as sensitive anyway.
- **SaaS exports are a moment in time** and depend on the admin's role and
  plan (for example Slack's CSV is Enterprise only).
- **Owner attribution is a hint** when it comes from file ownership.
- **Network evidence proves traffic, not agents.**
- **Not a replacement** for runtime controls, tool-poisoning scanners or secret
  scanners.

## Parts

Each part is small enough for one or two builder sessions. Names, not numbers.
The order, what runs in parallel and each part's acceptance criteria are in
[docs/architecture/build-plan.md](docs/architecture/build-plan.md).

| Part | What it is | Release |
|---|---|---|
| Foundation | records and stable IDs (with Context), the hostile `Text` type, safe-output helpers (terminal, Markdown, HTML, CSV, shell), the catalogue loader, the injected clock, the import-rule tests | 0.1.0 |
| Parsers | one bounded tree from JSON, JSON5/JSONC, YAML, TOML, `.env`, CSV and front matter, with size, depth, alias and time limits | 0.1.0 |
| Redaction and scripts | token shapes and key names, the textual pass and its `sh` and PowerShell twins with a differential test, the structural pass, keyed fingerprints | 0.1.0 |
| Storage plumbing | bounded walker that never follows links, bundle write/read/verify, tenant layout with `os.Root`, keys and modes, snapshot store | 0.1.0 |
| Collectors: Claude family | Claude Code, Claude Desktop, instruction files | 0.1.0 |
| Collectors: editors and CLIs | Cursor, VS Code and Copilot, Codex, agent services | 0.1.0 |
| Repo and workflow scanner | agent actions in workflows, triggers, permissions, secrets used, frameworks in code | 0.1.0 |
| Collect command and kit | `muster collect`, the collection kit, key rotation, scripts generated from the allowlist | 0.1.0 |
| Analysis | contexts, capability catalogue and autonomy, trifecta, rules, owners, scoring, standards labels, `rules` command | 0.1.0 |
| Census | snapshots, carry-forward, diff, drift, accepted risks, registry comparison from a file, coverage | 0.1.0 |
| Reports and exports | HTML, Markdown, JSON, CSV, weekly diff, AgentShield plan | 0.1.0 |
| Simulator and evaluation | worlds, ground truth, metrics, fuzz corpus | 0.1.0 |
| CLI integration | commands, exit codes, environment | 0.1.0 |
| Packaging and docs | Makefile, Docker, tarballs, reproducible build check, README, docs, changelog, security policy | 0.1.0 |
| Scripts write bundles; PowerShell checked | the `sh` and PowerShell scripts write whole bundles; the PowerShell twin run in CI | 0.1.1 |
| Instruction and skill files read | Cursor rules, Copilot instructions, Codex `AGENTS.md` and skills | 0.1.1 |
| Claude Code settings completed; analysis narrowing; report layout | the settings v0.1.0 does not model, `Read` narrowing and skill versions, IDs that wrap cleanly | 0.1.1 |
| Gemini CLI and OpenClaw collectors | as in the collectors architecture | 0.2 |
| SaaS importers | Entra and Google first, then Copilot Studio, Slack, GitHub, Okta, with header aliases | 0.2 |
| Network importers | Zeek, proxy CSV, VEIL audit, AI domain list | 0.2 |
| MSP view and VEIL seed | `muster msp` summaries; VEIL seed policy export | 0.2 |
| Cloud inventories | agents in AWS, Azure, Google Cloud and Kubernetes, from exported inventories | 0.2 |
| Low-code platforms | Agentforce, Zapier and n8n agents, from platform exports | 0.2 |
| Client report and exports | an executive report an MSP can give its client (summary, trend, its own branding); exports for a SIEM and a ticket system | 0.2 |
| Field trial | the census on machines the author did not set up, reviewed by a person | 0.2 |
| More editors | Windsurf, Cline, Roo Code, Continue, Goose, Zed, JetBrains AI Assistant | 0.3 |
| Process list, signed bundles, watch mode | a process list as an input, bundles signed and encrypted with KRYPT, scheduled runs that write the diff | 0.3 |
| Ready to sell | signed and notarised releases, SBOM and build provenance, every platform run, an independent security review, design partners, support and upgrade policy, data-handling statement | 1.0 |

## What v0.1 covers, and what waits

**v0.1 (first release):**

- host collectors for Claude Code, Claude Desktop, Cursor, VS Code/Copilot and
  Codex (Gemini CLI and OpenClaw files are collected but not yet interpreted,
  and Claude Desktop extensions are not collected);
- bundles and `verify`, with scripts for macOS, Linux and Windows that list the
  paths and redact a file;
- repository and workflow scanner;
- capability model, the trifecta, rules MS-001 to MS-091 that need no SaaS or
  network input, MS-100, the drift rules MS-110 to MS-112 and the evidence
  rules MS-900 to MS-903, scoring, standards labels;
- snapshots, diff, accepted risks, registry comparison from an AgentShield
  export file;
- reports (HTML, Markdown, JSON, CSV);
- AgentShield plan export;
- a single tenant, plus the tenant directory layout;
- the simulator with the host, repo and diff metrics, and the safety tests.

**Later** (parts, acceptance criteria and status in
[docs/architecture/build-plan.md](docs/architecture/build-plan.md#after-v010)):

- *v0.1.1*: the scripts write whole bundles and the PowerShell one is run in
  CI; Cursor rules, Copilot instructions, Codex `AGENTS.md` and skills are
  read; the Claude Code settings v0.1.0 skips are modelled; `Read` narrowing and
  skill versions in the analysis; report IDs wrap cleanly.
- *v0.2*: Gemini CLI and OpenClaw collectors, SaaS importers (Entra and Google
  first), network importers, cloud inventories (AWS, Azure, Google Cloud,
  Kubernetes), low-code platforms (Agentforce, Zapier, n8n), MSP consolidated
  view, a client report an MSP can hand over, SIEM and ticket exports, VEIL seed
  policy, and a field trial on machines the author did not set up.
- *v0.3*: more editors, a process list as an input, bundles signed and
  encrypted with KRYPT, and a watch mode that collects on a schedule and writes
  the diff to a folder (Muster still opens no connection; sending it is the
  operator's tool's job).
- *v1.0, ready to sell*: signed and notarised releases, an SBOM and build
  provenance, every platform run, an independent security review, design
  partners, and the support, upgrade and data-handling documents a buyer's IT
  team asks for.
- *Later still*: a hosted multi-tenant console, only if MSPs ask for it, as a
  separate product.

## Risks, in order

1. **Format drift.** The tools change their files every few weeks. A parser
   that silently stops matching produces false comfort. Controls: fixtures per
   version, "unrecognised file" findings, coverage lines in every report.
2. **Redaction misses a secret.** The worst failure for a tool that touches
   credentials. Controls: redact at the source, secret-safety build gate, treat
   bundles as sensitive, fuzz.
3. **Noise from `unknown-tools` and shell.** If every agent is a trifecta, the
   report is ignored. Controls: precise leg rules, sandbox awareness,
   accepted risks, the `possible` tier kept separate, tuned with the
   simulator's benign look-alikes.
4. **Customers will not run a collection script.** Controls: it is short and
   readable, prints what it reads, uploads nothing; an MDM-friendly form.
5. **Coverage.** The census misses agents that leave no file. Controls: network
   and SaaS importers, an explicit coverage statement.
6. **A large vendor ships the same thing for free** inside a platform the
   customer already pays for. Controls: stay offline, vendor-neutral and
   MSP-shaped; export to the other products; the census is useful alone.
7. **Misleading precision.** A score of 73 looks scientific. Controls: show the
   parts, keep it a sorting aid, say so in the report.
8. **Scope creep into runtime and poisoning scanning.** Controls: the
   non-goals above; link to other tools.

## Fit with the other products

- **AgentShield.** The census is the front door to the registry. `agentshield-
  plan.sh` lists `veilctl agent add` commands and suggested roles for unknown
  agents, with the evidence in comments. The registry export comes back as
  input for known/unknown comparison. Muster never calls AgentShield.
- **VEIL.** The seed policy starts from observed servers and domains. VEIL's
  audit log is a network input: agents VEIL has seen are "governed"; traffic
  to AI domains from a host VEIL never saw is "unmanaged".
- **Inquest.** Census snapshots and findings are written as evidence files an
  Inquest case can ingest: a timeline of "agent appeared", "server changed",
  "mode loosened". During an incident, the question "which agents could have
  touched this host?" is answered from the last snapshot. Same digest and
  verification habit as Inquest case directories.
- **Rewind.** An agent that holds `write-data` autonomously and is not
  behind Rewind is listed as "no undo". The export tells which agents are good
  candidates to run on Rewind.
- **KRYPT.** Bundles hold sensitive metadata; they can be encrypted and signed
  with KRYPT before they leave the customer, and `verify` checks the signature.
- **ARK and Haven.** Snapshots are small and append-only; they can be backed up
  to ARK with a lock, so an attacker cannot erase the history of what existed.
- **WAYNE.** Agents built on WAYNE declare their tools in code; the repository
  scanner reads them like any other framework.
