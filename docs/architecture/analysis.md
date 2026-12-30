# Analysis

`analysis.Run` is a pure function of the records, the catalogue, the weights
and the accepted risks. Same input, same output, byte for byte
(`TestAnalysisDeterministic`, run 20 times with shuffled input order).

The weights are a Go value (`analysis.Weights`, built-in defaults in
`DefaultWeights`); reading `weights.toml` into it is the command's job. The
input also carries the collectors' notes, the previous snapshot's records (for
drift), owners.csv rows, the `--authors` commits, the registry comparison and
the snapshot time (accepted risks expire against it).

### Input contract

Settings with no field of their own travel in `Agent.modes`. A key is
`<scope>.<name>`, optionally `@<context id>` when it applies to one context;
a key without a scope is user scope. The names are constants in
`internal/model/modes.go`:

| Name | Values |
|---|---|
| `permission_mode` | Claude Code `defaultMode`; Gemini `default`, `auto_edit`, `yolo` |
| `approval_policy`, `sandbox_mode`, `network_access`, `web_search` | Codex |
| `trust_level` | Codex `[projects."<path>"]`, per context; evidence only |
| `disableBypassPermissionsMode`, `allowManagedPermissionRulesOnly`, `disableAllHooks`, `allowManagedMcpServersOnly`, `enableAllProjectMcpServers` | Claude Code, as written |
| `subagent_permission_mode`, `subagent_permission_mode_readonly` | Claude Code subagent definitions: the `permissionMode` of one that can write or run code (its `tools` list is absent or names such a tool), or of one limited to read-only tools. Keyed per scope and context like the others. They are extra candidates that can only loosen, never overridden by scope precedence |
| `subagent_tools` | one `name: tools` line per subagent definition; evidence only |
| `claude_sandbox_enabled` | `true`, `false`, or `unknown` when it was written as anything else |
| `claude_sandbox_auto_allow`, `claude_sandbox_unsandboxed`, `claude_sandbox_fail_if_unavailable`, `claude_sandbox_strict_allowlist`, `claude_sandbox_managed_domains_only` | Claude Code `autoAllowBashIfSandboxed`, `allowUnsandboxedCommands`, `failIfUnavailable`, `network.strictAllowlist`, `network.allowManagedDomainsOnly` |
| `claude_sandbox_hosts`, `claude_sandbox_openings` | allowed domains and proxies; other settings that let a command out. One per line |
| `claude_auto_mode` | what `autoMode` loosens in the auto mode classifier, one per line |
| `claude_skills_off`, `claude_skills_on` | names that `skillOverrides` sets to `off`, or to anything else, one per line |
| `additionalDirectories` | Claude Code `permissions.additionalDirectories`, one path per line; evidence only |
| `local_tools_bypass`, `tool_permission_default` | Windsurf `local_tools_bypass_permissions` (user, managed and flag layers only: a project value is a note, `MS-033` info) and Zed `agent.tool_permissions.default` (`deny`, `confirm`, `allow`; a value not listed reads as `allow`). `permission_mode` also takes Windsurf `normal`, `accept-edits`, `smart` and `dangerous` (`dangerous` is bypass), and Goose `auto`, `approve`, `smart_approve` and `chat`; Goose starts in `auto` when no file sets a mode |
| `extension_gallery` | one `<setting> <host>` line per extension gallery URL set (`MS-064`); the scope of the key says which layer set it |
| `permission_mode_source`, `read_config_from`, `model_endpoints`, `data_destinations`, `editor_sandbox`, `editor_sandbox_openings`, `trust_all_worktrees`, `approval_state`, `extensions`, `auto_import_settings`, `tls_verification`, `acp_custom_mcp`, `acp_idea_mcp`, `acp_command`, `tool_policy_state` | evidence of the seven editors, listed on [editors.md](editors.md); no rule decides on them except where that page says so. The list-valued ones hold one item per line and merge by union |
| `mcp_state` | `known` when the collector saw which servers are enabled (then `Context.active_servers` is the truth); otherwise every declared server counts as active "if enabled" |
| `gateway_bind`, `gateway_auth` (`present` / `absent`) | OpenClaw |
| `ci_triggers`, `ci_secrets`, `ci_uses` | one item per line |
| `ci_permissions` | `read-all`, `write-all`, `unset`, or `scope: level` lines |
| `ci_guard` | the job's `if:` when it checks the author |
| `ci_input.<name>` | an agent action's input, for its catalogued guard inputs |

Parsers apply the managed allow and deny lists for servers when they fill
`active_servers`. `MS-062` and `MS-900` to `MS-904` come from `Note`s; a
`Source` whose parse state is refused, not parsed, too large or binary and has
no note raises `MS-900` itself. Two records with the same ID are merged:
every candidate value counts and a setting keeps its looser value; a list
keeps every item (`claude_skills_off` only the names every reading has).
`seen_running` on an agent is set by a process list given to `collect` and by the
network join, and merges as true when either reading says so; it is never set
back, and no rule reads it. A list that does not show an agent leaves it unknown
([collectors.md](collectors.md#process-list)).

```
Run(records, catalog, weights, accepted):
  contexts  = build_contexts(records)                 # which servers, tools, rules apply where
  for c in contexts:
      caps[c] = capabilities(c, catalog)              # class × autonomy × evidence
      legs[c] = trifecta_legs(c, caps[c])
      verdict[c] = verdict_of(legs[c])
  findings = all rules over (records, contexts, caps, legs)
  owners   = attribute_owners(records)                 # feeds MS-100
  findings = apply_accepted(findings, accepted)        # state open | accepted
  scores   = score(findings, caps, weights)            # per agent
  return contexts, caps, legs, findings, owners, scores
```

## Contexts

A context is one agent in one place. Its parts:

| Part | From |
|---|---|
| servers declared | every `McpServer` whose evidence is in a file that applies to the context (user files apply to every context of that agent; project files to their project) |
| servers active | declared, minus disabled (per-project disable lists, `enabled = false`, managed deny list), minus project servers not approved (Claude Code: not in `enabledMcpjsonServers` and `enableAllProjectMcpServers` not set; `active = unknown` when no state file), plus managed-only filtering (`allowManagedMcpServersOnly`) |
| tools | the agent product's built-in tools (catalogue) plus the active servers' tools |
| permissions | rules from all scopes that apply, combined by the product's precedence ([collectors.md](collectors.md)) |
| modes | permission mode, approval policy, sandbox, trust flags, after precedence |

`active = unknown` servers are counted as active for the trifecta and marked
"if enabled" in the explanation. Ambiguous records contribute every candidate
value (riskier reading wins). Servers, permission rules and capabilities of
the user context apply to every context of the agent. An agent with no
context gets one inferred context, so leaving the context out hides nothing.

A server's classes are the union over every catalogue entry it matches by
package, image, URL host or command; a benign match cannot hide another.

## Capabilities

### Built-in tools (catalogue `tools`)

Marks as in [collectors.md](collectors.md); names are confirmed from fixtures
before release.

| Product | Tool | Classes | Asks by default |
|---|---|---|---|
| claude-code **[d]** | `Bash` | execute-code (implies all of P, X as `possible` unless sandboxed) | yes |
| | `Read`, `Glob`, `Grep`, `LS` | read-private-data (reach: project and `additionalDirectories`; anything the user can read for absolute paths) | no |
| | `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | write-data | yes (no in `acceptEdits`) |
| | `WebFetch` | ingest-untrusted, communicate-out (a URL can carry data) | yes, per domain |
| | `WebSearch` | ingest-untrusted; communicate-out `possible` (the query) | yes |
| | `Task` | inherits the classes of the tools the sub-agent may use | as its tools |
| codex **[d]** | `shell` | execute-code | per approval policy |
| | `apply_patch` | write-data | per approval policy |
| | `web_search` (when enabled) | ingest-untrusted, communicate-out `possible` | per approval policy |
| gemini **[d]** | `run_shell_command` | execute-code | yes |
| | `read_file`, `read_many_files`, `glob`, `search_file_content`, `list_directory` | read-private-data | no |
| | `write_file`, `replace` | write-data | yes |
| | `web_fetch`, `google_web_search` | ingest-untrusted, communicate-out | yes |
| claude-desktop, cursor, vscode | none beyond servers (built-in agent tools of the editors are listed when the fixtures show them) | — | — |
| openclaw | per enabled channel and skill: chat channels → ingest-untrusted + communicate-out; provider keys → account reach | — | per config |

### MCP servers (catalogue `servers`, initial entries)

| Key | Matched by | Classes |
|---|---|---|
| filesystem | npm `@modelcontextprotocol/server-filesystem` | read-private-data, write-data; **narrowable** to the directories in its args |
| fetch | pypi `mcp-server-fetch`, npm `@modelcontextprotocol/server-fetch`, `fetch` in command | ingest-untrusted, communicate-out |
| github | npm `@modelcontextprotocol/server-github`, docker `ghcr.io/github/github-mcp-server`, url host `api.githubcopilot.com` | read-private-data, ingest-untrusted, communicate-out, write-data |
| gitlab | npm `@modelcontextprotocol/server-gitlab` | same as github |
| slack | npm `@modelcontextprotocol/server-slack`, url host `mcp.slack.com` | read-private-data, ingest-untrusted, communicate-out |
| google-workspace, gmail, drive | known npm and pypi names in the catalogue file | read-private-data, ingest-untrusted, communicate-out, write-data |
| postgres, sqlite, mysql | npm `@modelcontextprotocol/server-postgres`, `…-sqlite`, known names | read-private-data, write-data |
| search | brave-search, tavily, exa, perplexity, firecrawl | ingest-untrusted, communicate-out (the query) |
| browser | `@playwright/mcp`, puppeteer servers | ingest-untrusted, communicate-out, execute-code (page scripts) |
| shell | desktop-commander and terminal servers | execute-code, read-private-data, write-data, communicate-out |
| saas-remote | url hosts of Linear, Notion, Atlassian, Sentry, Stripe, Asana, HubSpot (list in data) | read-private-data, ingest-untrusted, communicate-out, write-data |
| cloud | aws, gcp, azure, cloudflare, kubernetes, docker servers | read-private-data, write-data, manage-identity |
| memory | `@modelcontextprotocol/server-memory` | persist |
| docs | context7 and docs servers | ingest-untrusted |
| harmless | time, sequential-thinking, everything (test server) | none |

Rules for every server, catalogued or not:

- any **remote** server (`http`, `sse`, `ws`) adds communicate-out (data goes
  to a third party) and ingest-untrusted (its answers are third-party text);
- an **unknown** server adds `unknown-tools`;
- `tools_allow` / `includeTools` / `enabled_tools` narrow a known server's
  classes to the listed tools' classes (`per_tool` in the catalogue); for an
  unknown server they keep `unknown-tools`;
- `tools_deny` removes classes only when every tool of that class is denied
  by name.

### Autonomy

```
autonomy(context, tool):
  if a deny rule matches tool:                  return deny
  if mode in {bypassPermissions, never-ask*, trust-flag(server)}: return autonomous
  if tool is Claude Code's Bash and the sandbox auto-allows and mode != plan: return autonomous
  if an ask rule matches tool:                  return ask
  if an allow rule matches tool:                return autonomous
  if mode == acceptEdits and tool in write-data tools: return autonomous
  if mode == dontAsk:                           return deny       # unlisted tools refused
  if mode == plan and tool not read-only:       return deny
  if mode == auto:                              return autonomous  # a classifier decides; treated as no human
  return product default (table above): ask, or autonomous for read-only tools
  # *never-ask: Codex approval_policy=never; Gemini trust=true for that server.
  # A server a Copilot agent file declares is trusted in that context only.
```

A class's autonomy in a context is the **loosest** autonomy of any active tool
in it (`autonomous` > `unknown` > `ask` > `deny`), recorded with the tool that
set it.

**Files that give a different permission mode** are not reduced to one value:
which is looser depends on the product and on what managed settings turn off.
The mode keeps one for display and `permission_mode_readings` keeps them all;
each is judged as above and the loosest effect stands, a mode that asks over
one that refuses (`TestTwoReadingsOfTheModeTakeTheLoosestEffect`). For other
settings with an order, a value the order does not list ranks just under the
loosest one.

**Claude Code with no mode configured is in auto mode.** A mode is configured
when the winning `defaultMode` is `default`, `manual`, `plan`, `dontAsk` or
`acceptEdits`, spelled exactly, or `auto` or `bypassPermissions` in any case (a
loose reading of a value at least as loose as the fallback hides nothing).
Otherwise, unset or a value Claude Code does not know (another product's
`auto_edit` or `yolo` among them), the effective mode is `auto`, unless managed
settings hold `disableAutoMode = "disable"`, which also sets aside a configured
`auto`. Only managed settings count for that key
(`TestAnUnsetClaudeCodeModeIsAuto`). The reason is in
[collectors.md](collectors.md#claude-code-the-starting-mode).

Product defaults (when no mode says otherwise): Claude Code, only with auto
mode disabled, and Gemini ask, except read-only tools; Codex
runs inside its sandbox without asking under `on-request` and `on-failure`
(the default) and asks under `untrusted`; Claude Desktop and VS Code ask;
Cursor is `unknown`; OpenClaw and CI agents run without a human.

Deny and ask rules count only when they cover the whole tool (`WebFetch`,
`Bash(*)`); a rule for one specifier restricts part of it. Allow rules count
with any specifier, ignore case, and a rule for one tool of a server whose
tools are not catalogued counts for the whole server. Loosening mode values
are read without case; restricting values (`plan`, `dontAsk`) must be exact,
because a product falls back to its default for a value it does not know.

CI agents: the job reads the repository (and its secrets), comments where
others read (`write-data`, shared), reads outside text when an untrusted
event starts it, and sends data out when its token may write (a write scope,
`write-all`, or unset) or it holds secrets. Untrusted events are every event
except `push`, `schedule`, `workflow_dispatch`, `workflow_call`, `release`,
`repository_dispatch` and the other write-access events; `pull_request` is
semi-trusted (U `possible`).

A permission with a `rank` comes from a product whose layers are ordered
(`docs/architecture/editors.md`, Precedence): the highest rank that has a rule
for the tool decides, and inside it deny beats ask beats allow. Rules without a
rank are read flat, and a flat deny still wins over a ranked allow. A project
allow that a higher-ranked deny or ask outranks is `MS-033` info, not high.

Permission-pattern matching follows each product's syntax (Claude Code:
`Tool`, `Tool(specifier)`, `mcp__server`, `mcp__server__tool`; prefixes with
`:*`), implemented as a small matcher per product with fixtures; an
unparseable rule is kept as text and matches nothing (and is listed).

## The trifecta

```
leg_P(c):
  if any cap in c: class == read-private-data and autonomy != deny and not narrowed_to_public(cap):
      return yes
  if any cap: class in {execute-code, unknown-tools} and autonomy != deny:
      return possible                                   # sandboxes limit writes and network, not reads
  return no

leg_U(c):
  if any cap: class == ingest-untrusted and autonomy != deny:   return yes
  if c reads a source that takes outside text                   # an inbox, a ticket queue, a public repo's
     (from catalogue reach or a ci trigger)                     # issues, a shared channel
     or c loads skills/plugins/instruction files from a source
     not on the allow list:                                     return possible
  if any cap: class == unknown-tools and autonomy != deny:      return possible
  return no

leg_X(c):
  network_open = c.sandbox not in {read-only, workspace-write-no-network} or a remote server is active
  if any cap: class == communicate-out and autonomy != deny:    return yes   # product and server tools run outside the sandbox
  if any cap: class == execute-code and autonomy != deny and network_open: return yes
  if any cap: class == write-data to a place others read        # issue comment, public repo, shared doc
     and autonomy != deny:                                      return possible
  if any cap: class == unknown-tools and autonomy != deny:      return possible
  return no

verdict(P, U, X):
  if P == U == X == yes:                          trifecta           # MS-001
  if all three in {yes, possible}:                trifecta-possible  # MS-002
  if exactly two legs in {yes, possible}:         two-legs           # info, listed
  else:                                           none
```

`narrowed_to_public(cap)`: the capability's reach is narrowed (filesystem
server args, or Claude Code's read rules below) to relative paths inside a
project checkout (no `..`, no absolute, home or variable paths) and the agent
has no credential record at all. A project that is a home folder, a system
folder or a whole disk is not a checkout. Muster never assumes a narrowing it
cannot see.

### Claude Code reading narrowed to the project

The `Read`, `Glob`, `Grep` and `LS` tools of a project context are narrowed
only when all of these hold (`TestReadsNarrowedToTheProject`,
`TestReadsNotProvedNarrow`):

- something refuses the rest: the mode is `dontAsk`, or a deny rule is `Read`
  or `Read(//**)`;
- at least one allow rule is `Read(<relative path>)`, such as
  `Read(./docs/**)`;
- no allow rule, and no skill's `allowed-tools`, can take a file tool outside
  the project: a rule for `Read`, `Glob`, `Grep`, `LS`, `Edit`, `Write` or
  their relatives needs a relative path, and `*` or a bare name reaches
  further;
- the mode is `default`, `manual`, `plan`, `acceptEdits` or `dontAsk`, and no
  subagent loosens it to auto or bypass (an unset mode is auto);
- no additional directory is outside the project;
- no `PreToolUse` or `PermissionRequest` hook applies, because a hook can
  approve a call;
- every Claude Code settings file of the host was read: nothing skipped,
  refused, of the wrong shape or left out by a limit.

The shell is judged on its own: while `Bash` is not denied, the private data
leg stays `possible`. Muster reads no file of the project, so a link inside the
project that points outside it is not seen.

### Claude Code's sandbox

The sandbox holds only the commands of the Bash tool. It shuts their way out
(`Context.sandbox = workspace-write-no-network`) only when every one of these
holds after precedence (managed, local, project, user):

- `enabled` and `failIfUnavailable` are `true`. Without the second, commands
  run unsandboxed where the sandbox cannot start, and a file scan cannot tell
  where that is;
- `allowUnsandboxedCommands` is `false` (unset means `true`; a `false` in the
  user's settings holds against a project's `true`);
- hosts off the allow list are refused: `strictAllowlist` or the managed
  `allowManagedDomainsOnly`;
- no allowed domain, proxy, excluded command, socket, Mach service, local
  binding, extra write path or weakening switch is set, and no allow rule adds
  one (`WebFetch(domain:…)`, or `Edit` of a `~` or `//` path). Under the
  managed lock only managed domains and proxies count;
- no `permissions.additionalDirectories` entry or `Edit` allow rule reaches
  outside the project. In a rule, `//x` is absolute and `/x` is relative to the
  settings file's own place: inside the project for a project or local file,
  outside it for the user's (`~/.claude`) and managed ones.

Otherwise an enabled sandbox is `workspace-write`, and one that is set off is
`none`. A stdio server's own code runs outside it, and so do Claude Code's
other tools, so the `sandboxed_no_network` score modifier applies to Claude
Code only when no context has X = yes.

With `autoAllowBashIfSandboxed`, Bash runs without asking, past a bare ask
rule and in `dontAsk` mode. Unset, it was on before version 2.1.324, so it
reads as on unless the state file shows that version or a later one.

MS-110 also fires when this sandbox is opened or removed, or when auto-allow
begins to run Bash commands without asking where some command asked or was
refused before; a rule that allows only some commands does not hide it. These are
two findings, and each stays open until its own setting is tightened: an
MS-110 carries the `dimension` it reported (a mode, the sandbox, auto-allow)
and nothing else closes it. A project or local file that turns auto-allow on is
MS-033.

Where a setting is a list, each thing added is its own finding, held exactly
while that thing is there: every new hole in the sandbox (`claude_sandbox:` and
a digest of it, held too while the sandbox is off), and every new way `autoMode`
loosens the classifier (`claude_auto_mode:` and the line).

**Severity of MS-001**: critical when the X leg's supporting capability is
`autonomous`; high when every X capability is `ask`. MS-002: high when two legs
are `yes`, medium otherwise.

### Worked examples (each is a simulator case with a golden explanation)

| # | Context | P | U | X | Verdict |
|---|---|---|---|---|---|
| A | Claude Code, `bypassPermissions`, servers: gmail (npm, pinned), fetch | yes (gmail read, autonomous) | yes (fetch, inbound mail) | yes (gmail send, fetch, autonomous) | **trifecta, critical** |
| B | same, `default` mode, no allow rules | yes (Read is autonomous; gmail read asks) | yes (fetch asks) | yes (fetch asks; nothing autonomous) | **trifecta, high** |
| C | Codex, `workspace-write`, network off, no servers, no web search | possible (shell, but no network) | no | no (sandbox has no network, no remote server) | none (one leg) |
| D | Cursor, filesystem server narrowed to `./docs`, time server | no (narrowed, project has no secret files) | no | no | none |
| E | CI job: `claude-code-action` on `issue_comment`, job has `secrets.NPM_TOKEN`, `permissions: contents: write` | yes (repo, secrets in env) | yes (untrusted trigger) | yes (comments, push) | **trifecta, critical** + MS-070 |
| F | Look-alike of E: same action on `pull_request` (no forks), `permissions: read-all`, no secrets | yes (repo) | possible (same-repo PR authors) | possible (comment only, read token cannot push; a comment others read) | trifecta-possible, medium |
| G | Claude Desktop, unknown stdio server `acme-helper` from a local path | possible (unknown-tools) | possible | possible | trifecta-possible, medium + MS-021 |
| H | OpenClaw, telegram channel, provider key literal, gateway on `0.0.0.0` | yes (workspace files) | yes (channel) | yes (channel replies) | trifecta, critical + MS-090, MS-091 |

## Rules

Inputs are model records only. Each rule names the evidence it must cite; a
finding without evidence is a bug (`TestEveryFindingCitesEvidence`). The
positive and negative fixtures named in the table are in
`internal/analysis/testdata/rules/MS-xxx/`; the worked examples have golden explanations in `internal/analysis/testdata/examples/`.

| Rule | Condition (on the model) | Severity | Cites | Negative case (must not fire) |
|---|---|---|---|---|
| MS-001 | context verdict `trifecta` | critical / high (above) | the capability for each leg and the line it came from | example D |
| MS-002 | context verdict `trifecta-possible` | high / medium | same | example C |
| MS-010 | `Credential` with `place` in {env-literal, header-literal, config-literal} on an agent, a server or a context (local assistants raise MS-091 instead) | high | the placeholder's file and line | a reference `${OPENAI_API_KEY}` |
| MS-011 | a credential file with mode granting group or other read (`mode & 0o044`), or `shared_folder` true (path under a known sync root: iCloud Drive, Dropbox, OneDrive, Google Drive) | high | manifest entry | mode 0600 in home |
| MS-012 | `Credential(place=helper-command)` | medium | the command text | — |
| MS-020 | stdio server with `pin` in {latest, range, none}: `npx -y name` without `@x.y.z`, `@latest`, `^`/`~` ranges, `uvx name` without `==`, `pipx run` without version, `docker` image without digest or with `:latest` | high (stdio, autonomous use) / medium | the command and args | `npx -y name@1.4.2`, image with `@sha256:` |
| MS-021 | server package from a path outside the project and home, a `git+` URL, an unknown registry, or a name within edit distance 2 of a catalogue `typo_targets` entry and not equal to it | medium | the package text | the exact catalogue name |
| MS-022 | remote server with `auth = none` (plain `http` or `ws` with no header, OAuth block, helper or secret in the URL; over TLS it is `unknown`, since the tool may sign in when asked) and host not loopback | high | the URL | `localhost`, OAuth block present |
| MS-023 | remote server with scheme `http` and host not loopback, or host is an IP literal | high | the URL | `http://127.0.0.1:…` |
| MS-024 | server `trust = true` (Gemini) or equivalent auto-approve-all-tools setting | medium | the key | — |
| MS-025 | an allow rule `mcp__<server>__<tool>` (Zed `mcp:<server>:<tool>`) of an editor agent: one finding per server and layer, naming the count and the first five tools. Not for a server the catalogue lists as read-only, a list of tools it lists as read-only, a server a file turns off, or a deny or ask entry | medium; high when the list is `*` or over 1,000 tools and the server can write, run code or send out | the permissions and the server | an empty list; catalogued read-only tools |
| MS-030 | context mode in {bypassPermissions, auto} with any write-data or execute-code cap (the context's mode is the loosest of the settings' mode and every `subagent_permission_mode` that applies, since the agent can run as the subagent); Codex `danger-full-access`; Codex `approval_policy = never` with `sandbox_mode != read-only` | high; critical in auto mode when user or managed `autoMode` replaces the built-in block rules, which makes it another finding | the mode key and scope | `plan` mode; managed `disableBypassPermissionsMode` with project trying bypass (that is MS-033 info) |
| MS-031 | allow rule that matches every command or tool: `Bash`, `Bash(*)`, `Bash(:*)`, `*`, `mcp__*`, or a prefix rule for an interpreter or network tool (`curl`, `wget`, `python`, `node`, `bash`, `sh`, `ssh`, `nc`) | medium | the rule | `Bash(npm test:*)` |
| MS-064 | an editor agent's user, project or local layer sets an extension gallery URL whose host is not the product's own (catalogue `gallery_hosts`) and not a host of `skill_sources_allowed`; a host that could not be read counts. A managed value does not fire | medium | the setting and the host | the default host; a listed host; a managed value |
| MS-032 | `disableAllHooks = true` in user or project scope while managed hooks exist; `disableBypassPermissionsMode` absent in managed settings when managed settings exist | medium | key | — |
| MS-033 | a project or local scope file sets a permissive mode (also for a subagent: high when it can write or run code, info when limited to read-only tools), `enableAllProjectMcpServers = true`, `autoMode` (ignored there: info), `sandbox.autoAllowBashIfSandboxed` where the sandbox is on, `sandbox.enabled` that turns on a sandbox which auto-allows, or adds allow rules matching MS-031; severity info when current versions ignore it (bypass/auto in project scope) | high / info | key and file | same keys in user scope |
| MS-040 | an `observed-client` whose unexplained providers include a non-shared `model-api`, `agent-platform`, `coding-assistant` or `mcp-server` entry with at least one event in the window that is not NXDOMAIN only; the client is not shared and its host, if matched, is not stale | medium when matched to a host; low when not | the usage rows | an agent that explains the provider; `chat-app` or `model-hub` entries; a `shared` entry alone; usage older than the window; a shared address |
| MS-041 | agent with confidence `declared` or `observed` and registry status `unknown` (only after a registry comparison) | medium | the agent's first evidence | registry not loaded: rule does not run, report says "not compared" |
| MS-042 | registry agent not matched by any census agent and `taken_at - last_matched > registry_stale_days` | low | the registry entry | — |
| MS-050 | hook with handler `command` | medium; high when the command names a network tool or reads a project file (`$CLAUDE_PROJECT_DIR`, relative script path) | the hook | hook `type=prompt` |
| MS-051 | hook defined in project or local scope | high | the hook and file | user-scope hook |
| MS-060 | skill or plugin whose source is not on the allow list (`skill_sources_allowed` in tenant and catalogue), or unknown; +1 severity step when `has_scripts` | medium / high; info when `skillOverrides` turns it off everywhere it could load | the skill directory | allowed marketplace, no scripts |
| MS-061 | skill or instruction file whose digest changed since the previous snapshot while its declared version (if any) did not | medium | old and new digests | first snapshot (no previous); a skill whose declared version changed too |
| MS-062 | instruction file with zero-width or bidi controls, an HTML comment containing an imperative from the list, a line over 4,000 bytes, or text after 50 blank lines | medium | line numbers | a normal long Markdown table line under 4,000 bytes |
| MS-070 | ci-agent job: trigger set ∩ untrusted ≠ ∅, and (job references any `secrets.*` other than `GITHUB_TOKEN`, or effective token permission includes a write) | critical; high when a recognised guard (`author_association` check, `allowed_non_write_users` not `*`) is present | trigger, secret refs, permissions | trusted trigger only (`push`, `schedule`, `workflow_dispatch`) |
| MS-071 | ci-agent job with effective `permissions` containing `write` or unset at both workflow and job level | high | permissions or "unset" | `permissions: read-all` |
| MS-072 | agent action input in catalogue `open_values` (`allowed_non_write_users: "*"`, `allow-users: "*"`) | critical | the input | a user list |
| MS-073 | ci-agent step `uses: owner/action@ref` where ref is not a 40-hex commit | medium | the `uses` line | `@<40 hex>` |
| MS-090 | local assistant gateway bound to a non-loopback address (`0.0.0.0`, `::`, a LAN IP) or with auth absent | critical | the gateway keys | `127.0.0.1` with auth |
| MS-091 | literal provider or channel key in a local assistant config | high | placeholder line | `env:NAME` |
| MS-080 | enabled `saas-agent` with an `allow` or `ask` permission whose catalogue entry is `broad` (Microsoft Graph `.ReadWrite.All` and `.FullControl.All` count even when unlisted); a disabled app never fires | high | the broad permissions | only `Mail.Read`, `Files.Read` or `drive.file`; a custom API's `Mail.Send` |
| MS-081 | enabled `saas-agent` with no accountable owner: none declared, or each declared owner is disabled, departed, shared or not a person; replaces MS-100 for these agents | high | the agent and the owner state | one active owner or sponsor; an owner declared while the users export is absent or partial (`unchecked`) |
| MS-082 | enabled `saas-agent` whose reach is `tenant`: consent for all users, or an application permission | high | the agent | consent by single users only |
| MS-083 | enabled cloud agent with an `allow` or `ask` permission whose catalogue entry is `admin`, or all actions on all resources; a wildcard action on one AWS resource does not count | high | the permissions | read-only roles; a Kubernetes token that is not mounted; a namespaced `edit` role without a wildcard |
| MS-084 | enabled cloud agent with an endpoint whose authentication is `none` | high | the agent | an AgentCore runtime with no authorizer, which is IAM signing |
| MS-085 | enabled cloud agent with an `allow` or `ask` permission marked `secrets` over a whole account, subscription, vault, project, cluster or namespace | high | the permissions | a grant naming one secret |
| MS-086 | enabled `workflow-agent` whose exposure is `anonymous` (a trigger with authentication `none` and no usable IP allowlist) or `url-secret` (a generated path, or auth `url-secret`), and that holds a credential reference or a capability in `communicate-out`, `write-data`, `execute-code`, `manage-identity` or `unknown-tools` | high for `anonymous`, medium for `url-secret` | the exposure and the acting nodes | a webhook with header, basic, JWT or n8n user authentication; a non-empty IP allowlist; manual, schedule or sub-workflow triggers only; only nodes with no class; a disabled workflow |
| MS-087 | enabled `workflow-agent` with a node run by the model (`tool`) whose catalogue class is `execute-code` and whose decision is not `ask` | high | the code tool | a Code node on a main connection; a disabled code tool; a code tool that asks first |
| MS-088 | enabled `workflow-agent` with an `identity` permission that is `admin` (Agentforce: the system permission or profile; n8n: a node the catalogue marks `admin` that holds a credential), or a called flow in system mode without sharing | high | the permission | service permission sets only; an unresolved permission set group (unknown-tools, not admin); a flow in user mode |
| MS-089 | enabled `workflow-agent` with no accountable owner: none declared, or each declared owner is disabled, pending, missing from a complete users export, shared or not a person; replaces MS-100 for these agents | high | the agent and the owner state | one active owner; an owner declared while the users export is absent or partial (`unchecked`) |
| MS-100 | agent whose owner attribution failed | medium | the agent | owner from owners.csv |
| MS-110 | drift: a permission or mode became looser than in the previous snapshot (order below) | high | both snapshots' evidence | first snapshot |
| MS-111 | drift: a server kept its name in a context but its package, command or URL changed | high | old and new | version bump of the same package with an exact pin (that is info in the diff) |
| MS-112 | drift: a server's pin got weaker (`exact` → `range`/`latest`/`none`, `digest` → tag) | high | old and new | — |
| MS-900 | a file could not be parsed or a limit stopped it | info | the file and the note | — |
| MS-901 | a file's format version is newer than the collector knows, or it has top-level keys the collector does not know | low | the keys (names only) | known keys only |
| MS-902 | evidence quality: a file skipped (too large, not UTF-8, link, unreadable) or a collection limit reached | low; medium when the skipped file is a config the allowlist names | the manifest entry | — |
| MS-903 | the ingest structural pass found an unredacted secret in a script bundle (now redacted in the store) | critical | file and line (no value) | binary bundles (they were redacted at collection) |
| MS-904 | two hosts gave the same record ID with different fields, and neither could prove the ID from its own fields (a shared server read differently on two hosts, or an ID two hosts both claim): the census keeps the riskier reading | high | the record's evidence | hosts that agree |

The low-code rules (`MS-086` to `MS-089`) are specified in
[lowcode.md](lowcode.md). The network rule `MS-040`, the SaaS rules (`MS-080`, `MS-081`, `MS-082`) and the
cloud rules (`MS-083`, `MS-084`, `MS-085`) are specified with their importers.
`MS-040` and the owner order of network observations are in
[network.md](network.md), the SaaS rules in [saas.md](saas.md), the cloud rules
and the owner order of cloud agents in [cloud.md](cloud.md). `MS-100` does not
apply to an `observed-client`: it is an observation, and `MS-040` is its finding.

The rules for more editors (`MS-025`, `MS-064`, and the extensions to `MS-024`,
`MS-030`, `MS-031` and `MS-033`) are specified in [editors.md](editors.md).

**Looseness order** (MS-110): Claude Code modes `plan` < `default` <
`acceptEdits` < `dontAsk` (stricter for unlisted, listed separately) < `auto`
< `bypassPermissions`; Codex sandbox `read-only` < `workspace-write` (no
network) < `workspace-write` (network) < `danger-full-access`; Codex approval
`untrusted` < `on-request` < `on-failure` < `never`; rule decisions `deny` <
`ask` < `allow`; a new allow rule that matches MS-031 counts as loosening.

## Owners

```
owner(agent):
  1. saas export sponsor / maker / owner field           -> saas-declared
     low-code export declared owner / creator              -> lowcode-declared / lowcode-creator
     cloud agents: a tag, label or annotation owner / muster-owner / contact
     that is an e-mail address of a person                 -> cloud-declared
  2. OS user of the config file, mapped by owners.csv     -> file-owner
     (account in owners.csv with shared=false; else the account name itself
      when it looks like a person (not in SHARED = {root, admin, administrator,
      ubuntu, ec2-user, runner, build, ci, jenkins, docker, nobody, www-data}))
  2b. cloud agents: owners.csv row cloud:<provider>:<account>:<resource> -> file-owner,
     then the person who created the resource (audit events) -> cloud-creator
  3. repo agents: the most frequent author in --authors for the workflow file  -> commit-author
  4. consent grantor (SaaS: the one user who consented)    -> consent
  5. none -> MS-100 (a SaaS agent: MS-081; a low-code agent: MS-089)
```

A shared account is never an owner (`TestSharedAccountNeverOwner`).

## Scoring

```
score(agent) = min(100, round( Σ points(f) for open findings f on the agent
                                or its contexts, credentials, servers, hooks, skills
                               × Π modifiers ))
modifiers: autonomous_outbound (1.2) when any context has X=yes with an autonomous cap;
           sandboxed_no_network (0.6) when every context is sandboxed without network.
```

Default points (overridable in `weights.toml`):

| Rule | Points |
|---|---|
| MS-001 | 40 critical, 30 high |
| MS-002 | 20 high, 12 medium |
| MS-070, MS-072, MS-090 | 35 |
| MS-083, MS-085 | 12 |
| MS-084 | 15 |
| MS-010, MS-011, MS-022, MS-023, MS-030 | 15; MS-030 critical 20 |
| MS-020 | 12 stdio, 8 remote |
| MS-021, MS-051, MS-091, MS-110, MS-111, MS-112 | 10 |
| MS-031, MS-033, MS-050, MS-060, MS-071 | 6 to 8 by severity |
| MS-100, MS-041, MS-081, MS-089 | 10 |
| other rules | 6 medium, 8 high, 10 critical |
| info and low rules, MS-9xx | 0 |

An accepted finding keeps its points in the record and is left out of the
sum.

The report prints every part ("40 MS-001: P from `gmail` read …"). The score is
a sorting aid; the report says so.

## Standards labels

| Rule | OWASP Agentic | OWASP MCP | MITRE ATLAS |
|---|---|---|---|
| MS-001, MS-002 | ASI01, ASI02 | — | AML.T0051, AML.T0086 |
| MS-010, MS-011, MS-012 | ASI03 | — | — |
| MS-020, MS-021, MS-060, MS-064, MS-073, MS-112 | ASI04 | — | AML.T0010 |
| MS-022, MS-023 | ASI03, ASI07 | — | — |
| MS-024, MS-025, MS-030, MS-031, MS-033, MS-110 | ASI02 (MS-030 also ASI03) | — | AML.T0053 |
| MS-032 | ASI02 | — | — |
| MS-040, MS-041, MS-042 | ASI10 | MCP09 | — |
| MS-050, MS-051 | ASI05 | — | — |
| MS-061 | ASI04, ASI06 | — | AML.T0080 |
| MS-062 | ASI01 | — | AML.T0051 |
| MS-070, MS-072 | ASI01, ASI03 | — | AML.T0051 |
| MS-071 | ASI03 | — | — |
| MS-090, MS-091 | ASI03, ASI10 | — | — |
| MS-083, MS-085 | ASI03 | — | — |
| MS-084 | ASI03, ASI07 | — | — |
| MS-100 | ASI10 | — | — |
| MS-111 | ASI04 | — | AML.T0110 |

The table is data in `catalog/data/standards.json`; the IDs are re-checked
against the published lists before each release (a release checklist item,
see [build-plan.md](build-plan.md)).

Last checked 2026-12-27. Every ID above exists in the current list.

| List | Version checked | Notes |
|---|---|---|
| [OWASP Top 10 for Agentic Applications](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | 2026 edition | ASI01 to ASI07 and ASI10 are used |
| [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) | 2025, still beta | The list writes `MCP09:2025`; Muster writes `MCP09`. A release planned for October 2026 was not published |
| [MITRE ATLAS](https://github.com/mitre-atlas/atlas-data/releases) | 2026.12 | AML.T0010 is now named "Supply Chain Compromise" (it was "AI Supply Chain Compromise"). `dist/ATLAS.yaml` in that repository is the old 5.6.0 format; use the release file |

Muster writes IDs, not titles, so a renamed entry changes no report.
