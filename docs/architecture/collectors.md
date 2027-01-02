# Collectors

A collector turns one file (already redacted and parsed) into records. This
file fixes, per tool: which files are collected (the **allowlist**, which the
binary and both scripts share), the fields read, how scopes combine, what
becomes which record, and the fixtures each parser needs.

Marks: **[v]** verified locally on a real install (field names only),
**[d]** from documentation summaries, **[t]** from third-party write-ups. Every
**[d]** and **[t]** item must be confirmed against a fixture taken from a real,
current install before release; until then the parser treats the field as
optional and reports the file version it saw. See
[docs/research.md](../research.md).

## Shared rules

- **The allowlist is the only way a file enters a bundle.** It is a table in
  `internal/catalog/data/allowlist.json`, from which the scripts' path lists
  are generated (`go generate ./scripts`; `TestScriptsMatchAllowlist` fails if
  the committed scripts differ from a fresh generation).
- Each allowlist entry: `kind` (`tool/file`), OS, path pattern relative to a
  home directory or a fixed root, scope, whether it is a credential file
  (metadata only), the size limit class.
- **Sealed output.** `muster collect` can seal the bundle it builds (sign it
  and encrypt it to the tenant, [security.md](security.md#signed-and-encrypted-bundles)).
  Sealing happens after redaction and does not change the bundle, so a sealed
  and a plain bundle of one machine give one census. The collection scripts
  cannot do KRYPT's cryptography: they write plain bundles only, and a tenant
  that requires signing refuses them.
- **Homes.** Run as an ordinary user: that user's home only. Run as root or
  Administrator: every home under `/Users`, `/home`, `C:\Users` (excluding
  system accounts by a fixed list) and the managed-settings roots.
- **Owners.** As root or Administrator, a file found through a home is read only
  where the home's user owns it (`foreign-owner`). On Windows that user is the
  SID the profile list gives the folder, or else the folder's owner.
- **Other homes.** A project that a state file names is refused (`other-home`)
  when, links resolved, it lies in a user's home other than the one holding
  that state file. User homes are those of the run, the folders under `/Users`,
  `/home` or `C:\Users`, `/root`, `/var/root` and the Windows profile folders.
- **Projects.** The collector does not crawl the disk for projects. It reads
  project paths from the tools' own files (`~/.claude.json` `projects`, recent
  workspace lists) and from `--project DIR` flags, and then collects the
  allowlisted project files under each (bounded: the files of at most 200
  projects of a user's state file, those whose entry grants something first, and
  of 200 from `--projects`; the bundle counts the rest and names up to 100). The
  entry itself of a project that grants something, such as an MCP server or an
  allow rule, is read in the state file up to 2000 of them, whether or not the
  project's files were collected. Nested Cursor rules are looked for at fixed
  depths, not by crawling: `node_modules` and home folders are passed over,
  links are not followed, a project that is a home folder is not searched, and a
  file reached from two projects is collected once.
- **Unknown keys** are kept in a `extras` map on the record (names only, never
  values), listed in the report's evidence quality section, and counted
  (`MS-901` when a file has a top-level key the parser does not know at all and
  the file's format version is newer than the parser's).
- **Variable references** (`${VAR}`, `${VAR:-default}`, `${env:NAME}`,
  `${input:id}`, `env:NAME`, `{env:NAME}`) are recorded as references; a
  reference is not a secret.
- **Placeholders** from redaction (`MUSTER-REDACTED-…`) are read as "a literal
  secret was here" and produce a `Credential` with `place = *-literal`.

## Claude Code

Allowlist **[d][v]**:

| Kind | Path (per OS) | Scope |
|---|---|---|
| `claude-code/settings` | `~/.claude/settings.json` | user |
| `claude-code/settings` | `<project>/.claude/settings.json` | project |
| `claude-code/settings` | `<project>/.claude/settings.local.json` | local |
| `claude-code/settings` | `managed-settings.json` in `/Library/Application Support/ClaudeCode/`, `/etc/claude-code/`, `C:\ProgramData\ClaudeCode\` | managed |
| `claude-code/managed-mcp` | `managed-mcp.json` next to it | managed |
| `claude-code/state` | `~/.claude.json` | user (contains per-project entries) |
| `claude-code/mcp` | `<project>/.mcp.json` | project |
| `claude-code/skill` | `~/.claude/skills/*/SKILL.md`, `<project>/.claude/skills/*/SKILL.md` (front matter and first 64 KiB) | user, project |
| `claude-code/agent` | `~/.claude/agents/*.md`, `<project>/.claude/agents/*.md` | user, project |
| `claude-code/plugin` | `.claude-plugin/plugin.json` under `~/.claude/plugins/` (one to three folders down, and `cache/*/*/*`) and under `~/.claude/skills/*/` or `<project>/.claude/skills/*/` | user, project |
| `claude-code/plugin-mcp`, `-hooks`, `-lsp`, `-monitors` | `.mcp.json`, `hooks/hooks.json`, `.lsp.json`, `monitors/monitors.json` in a plugin directory (below) | user, project |
| `claude-code/plugin-command`, `-agent`, `-skill` | `commands/*.md`, `commands/*/*.md`, `agents/*.md`, `agents/*/*.md`, `skills/*/SKILL.md` and a root `SKILL.md` in a plugin directory (first 64 KiB) | user, project |
| `claude-code/instructions` | `~/.claude/CLAUDE.md`, `<project>/CLAUDE.md`, `<project>/.claude/CLAUDE.md` | user, project |
| credential (metadata only) | `~/.claude/.credentials.json` | user |

Never collected: `history.jsonl`, `projects/` (transcripts), `sessions/`,
`todos/`, caches.

Fields read and records produced:

| Field | Record | Notes |
|---|---|---|
| `permissions.allow[]`, `.ask[]`, `.deny[]` | `Permission` per rule, per scope | rule text kept verbatim (it is evidence) |
| `permissions.defaultMode` | `Agent.modes["permission_mode"]` per scope | values `default` (or `manual`), `acceptEdits`, `plan`, `auto`, `dontAsk`, `bypassPermissions` **[v]** |
| `permissions.additionalDirectories[]` | widens file reach of read tools | |
| `permissions.disableAutoMode` (or at the top level) | `Agent.modes["disableAutoMode"]` | honoured from managed settings |
| `disableBypassPermissionsMode`, `allowManagedPermissionRulesOnly`, `disableAllHooks`, `allowManagedMcpServersOnly`, `enableAllProjectMcpServers` | `Agent.modes[...]` | managed or user |
| `hooks.<Event>[].matcher`, `.hooks[].type`, `.command`, `.url` | `Hook` per handler | `command` kept as redacted text, never run |
| `env.<NAME>` | `Credential` (literal or reference) when NAME is secret-like; otherwise ignored | names of all env keys listed in `extras` |
| `apiKeyHelper` | `Credential(place=helper-command)` + `MS-012` | |
| `enabledPlugins`, `extraKnownMarketplaces` | `Skill` source information for plugins | |
| `~/.claude.json` `mcpServers.<name>` | `McpServer` used by the user context | stdio `command,args,env`; remote `type,url,headers,headersHelper,oauth` |
| `~/.claude.json` `projects.<path>.mcpServers`, `.enabledMcpjsonServers[]`, `.disabledMcpjsonServers[]`, `.disabledMcpServers[]`, `.allowedTools[]`, `.hasTrustDialogAccepted` **[v]** | `Context` per project; which `.mcp.json` servers are active | |
| `.mcp.json` `mcpServers.<name>` | `McpServer`; active in the project context when enabled per above or by `enableAllProjectMcpServers` | `active = unknown` when no state file was collected |
| managed `allowedMcpServers[]`, `deniedMcpServers[]` (by `serverName`, `serverCommand`, `serverUrl`) | filters: denied servers are inactive in every context | |
| skill front matter `name`, `description`, `allowed-tools`, `version`; names of the files in the skill directory | `Skill` (`has_scripts`) | description and names are hostile text |

**Precedence** (decided per context): managed, then command-line flags (not
visible to a file scan: noted in limits), then local, then project, then user.
For permission rules: a `deny` from any scope wins; then `ask`; then `allow`.
For `defaultMode`: the value from the highest-precedence scope that sets it,
except that `bypassPermissions` and `auto` set in project or local scope are
ignored by current versions **[d]** (recorded, flagged by `MS-033` as
"attempted", not applied). `allowManagedPermissionRulesOnly = true` drops
user, project and local rules.

### Claude Code: the starting mode

With no mode configured, Claude Code's public changelog says: from 2.1.284,
"interactive terminal and VS Code sessions start in auto mode when no
permission mode is configured, on every plan and provider"; from 2.1.283 that
already held for third-party providers and with telemetry off; before that it
depended on the plan. Muster reads an unset or unknown mode as `auto` whatever
the recorded version, because the version a census sees
(`lastReleaseNotesSeen`) can be older than the one installed, and the plan is
in no file. This over-reports an install that really is older, and `claude -p`
and Agent SDK runs, which start asking from 2.1.302. An organisation that turns
auto mode off with `disableAutoMode` in managed settings is read as asking.
Setting `defaultMode` makes the reading exact.

**Agent and contexts.** One `Agent` per (host, OS user, `claude-code`). One
`Context` for the user scope and one per project seen in `~/.claude.json` or
via `--project`.

Fixtures: user settings with every key above; project and local settings that
try to loosen; managed settings and managed MCP; `~/.claude.json` with three
projects (one with an enabled `.mcp.json` server, one disabled, one with no
decision); a hook of each type; a plugin directory; skills with and without
scripts; both env literals and references.

### Claude Code: as built

**Server filters.** `deniedMcpServers` merges from every settings file that
applies to the context (managed, the user's, the project's or local file for
that project). `allowedMcpServers` merges the same way, unless a managed file
sets `allowManagedMcpServersOnly`: then only managed lists count. A list that
is present and empty allows nothing. An item is readable only when it is a map
naming a server by a non-empty `serverName`, a non-empty `serverUrl`, or a
non-empty `serverCommand` list of scalars, and no one of those keys holds
anything else. If any list that applies cannot be read in full (not a list, an
unreadable item, a settings file that does not parse) no allow list filters,
the servers stay active, the context is not marked `mcp_state=known`, and the
file reports the item (MS-901, `unexpected-shape`).

**Subagents.** A `.claude/agents/*.md` definition adds, for the agent: its
`permissionMode` under `subagent_permission_mode` when it can write or run
code (no `tools` list, a tool the catalogue says writes or runs code, an
unknown tool, or a `tools` value that yields no name at all) and under
`subagent_permission_mode_readonly` when its tools are all read-only; its
tools as a `subagent_tools` line; the `hooks` and `mcpServers` in its front
matter (inline servers are active while it runs; a list of names refers to
servers defined elsewhere). Analysis treats a subagent mode as an extra
candidate that can only loosen (see [analysis.md](analysis.md)). A value that
is not a documented mode is noted (MS-901, `unknown-value`).

**Plugins.** A plugin directory is `~/.claude/plugins/cache/<marketplace>/<plugin>/<version>/`
(installed), `~/.claude/plugins/synced/<name>/`, or a skills directory that has
a manifest (`~/.claude/skills/<name>/`, `<project>/.claude/skills/<name>/`).

- **Whether it loads.** `enabledPlugins`, by precedence, under the plugin's ID
  (`name@marketplace`, `name@synced`, `name@skills-dir`). With no entry an
  installed plugin stays off, a synced one loads, and a skills directory
  follows its manifest's `defaultEnabled`. A project that alone enables it
  loads it there alone. It reads as loaded when this cannot be told: no user
  settings collected, a settings file or `enabledPlugins` that cannot be read,
  a value that is not `false`, or a manifest key written twice. A plugin that
  does not load adds a note and nothing else (a secret in its files is still a
  credential). A manifest found anywhere else under `plugins/` reads as loaded.
- **Commands and skills.** `allowed-tools` (and a manifest command's
  `allowedTools`) become allow rules, since those tools run unasked while it is
  in use; its front matter `hooks` are hooks; its text is scanned for hidden
  content.
- **Agents.** Their tools are kept as `subagent_tools`. Claude Code ignores
  `permissionMode`, `hooks` and `mcpServers` in a plugin agent, so the census
  does too, and notes them.
- **Servers and code.** `.mcp.json` servers are active; `hooks/hooks.json`, a
  mod's `modules`, language servers and monitors are hooks that run commands.
  Monitors of a repository's plugin do not load.
- **The manifest.** `mcpServers`, `hooks`, `lspServers` and
  `experimental.monitors` may be inline, a path, or a list. `commands`,
  `agents` and `experimental.monitors` replace their default folder or file;
  `skills` adds to it. A path is matched against the files of the bundle
  (nothing is opened): it must stay inside the plugin's directory, be relative,
  and name a file of the same user and scope. A reference that escapes is
  named, not resolved (MS-902, `reference-outside-plugin`); one that was not
  collected is named (MS-902, `referenced-file-not-read`).

A plugin reads as carrying scripts (`has_scripts`), since its `bin` folder and
the files its commands run are not collected.

**Also read.** The `statusLine` command is a hook that runs shell;
`awsAuthRefresh` is a credential helper like `awsCredentialExport`;
`permissions.additionalDirectories` is kept as a mode (evidence). A hook
handler written beside a `hooks` value that is null or of the wrong kind is
still read.

**Projects.** The project of a project or local file is the root the bundle
gave; else the directory that holds the nearest `.claude` directory above the
file; else the file's own directory (`.mcp.json`, `CLAUDE.md`). Every file kind
uses the same derivation (`collect.ProjectRoot`), so a state file's project
entry, its `.mcp.json` and its settings meet in one context.

**What is never silent.** A value of the wrong kind in a key the collector
reads is reported at its place (MS-901, `unexpected-shape`, with a JSON
Pointer) and never dropped without a note. Every cap reports itself (MS-900):
readings of one server entry (8), servers per file (2,000, with how many were
not read), OS users per system file (500), the instruction file read limit
(MS-902, `truncated`). Of the 200 rule and instruction files read per tool and
place, a tool's single files (`.cursorrules`, `global_rules.md`) come before
the files of its rule folders, so a full folder cannot push one out. Each file
past the 200 is named as skipped. Once 5,000 have been left out in one bundle,
a tool and place past its limit is not searched any further and its note says
`left out: at least N`; every other tool, place and file is still read. Entries of a servers map that are not maps are counted
in one note and do not use up the server cap.

**Secrets as keys.** A secret written as a map key is a `config-literal`
credential at that key, and the key is left out of any mode text.

**Sandbox.** The `sandbox` settings travel as modes and are combined by
precedence in [analysis.md](analysis.md#claude-codes-sandbox). Lists (excluded
commands, allowed domains, sockets, write paths) count from every scope.
`strictAllowlist` counts from user and managed files, `allowManagedDomainsOnly`
from managed files, and `filesystem.disabled`, `allowAppleEvents`,
`allowNestedUserNamespaces` and `allowNewRepositories` from user and managed
files. A value of the wrong kind takes the reading that leaves the sandbox
weaker, and it is noted (MS-901). So is a key under `sandbox` that the
collector does not know, which also counts as a way out.

**Auto mode.** `autoMode` only says how the auto mode classifier judges a call,
so the census keeps what it loosens: `allow` or `environment` entries of the
user's own, a `soft_deny` or `hard_deny` without `"$defaults"`, an unknown key.
A value of the wrong kind reads as the loosest thing its key could say. MS-030
on a context in auto mode names them, and is critical when built-in block rules
are replaced. Claude Code does not read `autoMode` from project files, so one
there changes nothing and is reported (MS-033, info). `classifyAllShell` and
added block rules only tighten: auto mode already counts as running without a
human, so they change nothing.

**Skill overrides.** A skill that `skillOverrides` sets to `"off"` is not loaded
in the contexts where that value wins: it gives no untrusted input there, and
where it is off everywhere it could load, MS-060 keeps it listed as
information. `"name-only"` and `"user-invocable-only"` still let the skill run,
so they change nothing. Any other value reads as on and is noted. Names are
compared exactly as written, and a key with a space at either end is noted and
turns nothing off. The override
reaches only a `SKILL.md` in a skills directory (not a plugin's) whose name is
also its directory's: a skill's author chooses the name, so one that differs
from its directory, is written twice, or is claimed by two skills hides
nothing.

**Not modelled**, and why:

| Left out | Why |
|---|---|
| A plugin's `bin` folder and scripts | programs, not configuration; the plugin reads as carrying scripts |
| Output styles, themes, workflows | they change wording, looks or how subagents are arranged, not which tools run or ask |
| A `settings.json` in a plugin directory | Claude Code's documented plugin layout names none |
| Components a `marketplace.json` entry adds, and the clones under `plugins/marketplaces/` | catalogues; Claude Code loads the copy in `cache/` |
| Plugins loaded from elsewhere (`--plugin-dir`, a local-directory marketplace) | no configuration file says where they are; `enabledPlugins` still records them |
| Commands and agents more than one folder down | the allowlist has no recursive pattern |
| What a mod's code approves | code is not interpreted; the module is reported as a hook |
| `useAutoModeDuringPlan`, `disableSkillShellExecution`, marketplace and plugin-only restrictions | they only tighten, so leaving them out never makes an agent look safer |
| `allowed-tools` of a user's or project's own skills, and `.claude/commands/` | not read in this version: only plugins' are |

## Claude Desktop

Extensions are not collected in this release; only the configuration file is.

| Kind | Path | Notes |
|---|---|---|
| `claude-desktop/config` | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux `~/.config/Claude/claude_desktop_config.json` **[t]** | `mcpServers` like Claude Code; `preferences` ignored |
| `claude-desktop/extension` | `manifest.json` of installed `.mcpb`/`.dxt` extensions, directory **to confirm** | server entry point, declared `user_config` keys (names only; fields marked sensitive are in the OS keychain) |

One `Agent(kind=desktop-assistant)` per host and user; one user `Context`
(Desktop has no projects). Permission model: every tool call asks unless the
user ticked "allow always" in the app (not in a file): autonomy `ask` with a
limits note.

## Cursor

| Kind | Path | Scope |
|---|---|---|
| `cursor/mcp` | `~/.cursor/mcp.json`; `<project>/.cursor/mcp.json` **[d]** | user, project (project wins on the same name) |
| `cursor/rules` | `<project>/.cursor/rules/*`, up to two folders deep inside it and in the `.cursor/rules/` of folders up to two levels below the project (64 KiB each), `<project>/.cursorrules` **[t]** | instruction files |

`mcpServers` entries: `command,args,env,envFile,url,headers,auth` **[d]**.
`envFile` target is recorded as a path; the file is collected only if it is on
the allowlist (`*.env` next to the project config: metadata and key names
only). Autonomy: Cursor's auto-run setting lives in its state database, which
Muster does not read; autonomy is `unknown`, and the trifecta treats
`unknown` as `ask` for the X leg and notes it.

## VS Code and GitHub Copilot

| Kind | Path | Notes |
|---|---|---|
| `vscode/mcp` | `<project>/.vscode/mcp.json`; user profile `mcp.json` (`~/Library/Application Support/Code/User/mcp.json`, `~/.config/Code/User/mcp.json`, `%APPDATA%\Code\User\mcp.json`) **[d]** | top-level `servers`, `inputs`; JSONC |
| `vscode/settings` | `<project>/.vscode/settings.json`; user `settings.json` beside the user `mcp.json` **[d]** | auto-approve settings, `mcp.servers`; JSONC |
| `copilot/mcp` | `~/.copilot/mcp-config.json`, `<project>/.mcp.json` **[d]** | `mcpServers` |
| `copilot/config` | `~/.copilot/config.json` **[v]** | read only for top-level key names; a token-shaped value means a plaintext login (`Credential`) |
| credential (metadata only) | `~/.config/github-copilot/hosts.json`, `apps.json` **[t]** | |
| `copilot/instructions` | `<project>/.github/copilot-instructions.md`, `<project>/.github/instructions/*.instructions.md`, `<project>/.github/agents/*.md` **[t]** | instruction files |

`${input:id}` references are recorded as prompted secrets (not literals).
Both generations of file are read; when both define the same server name in
the same scope, the record is `ambiguous`.

## Codex CLI

| Kind | Path | Scope |
|---|---|---|
| `codex/config` | `~/.codex/config.toml` **[v]**; `<project>/.codex/config.toml` (used by Codex only for trusted projects) **[d]** | user, project |
| `codex/credentials` (metadata only) | `~/.codex/auth.json` **[t]** | |
| `codex/instructions` | `~/.codex/AGENTS.md`, `<project>/AGENTS.md`, `AGENTS.override.md` **[v]** | instruction files |
| `codex/skill` | `~/.codex/skills/*/SKILL.md` **[v]** | user; read as Claude Code skills are |

Not read yet: `~/.codex/hooks.json`.

Fields: `approval_policy` (`untrusted`, `on-request`, `on-failure`, `never`),
`sandbox_mode` (`read-only`, `workspace-write`, `danger-full-access`),
`[sandbox_workspace_write] network_access`, `web_search` (also under `tools`
and `features`), `[mcp_servers.<name>]` (`command,args,env,url,http_headers,
env_http_headers,bearer_token_env_var,enabled,enabled_tools,disabled_tools,
default_tools_approval_mode,tools.<tool>.approval_mode`),
`[plugins.<name>.mcp_servers]`, `[model_providers.<name>]` (credentials only),
`[projects."<path>"] trust_level`, `[[hooks.<Event>]]`, `notify` **[d]**.

**Contexts.** The user context is the config with the default profile applied.
Each profile is a `profile:<name>` context over the top-level settings (it does
not inherit the default profile); the default profile is shown first and the
worst one gives the agent verdict. Each project the user config lists is a
context with its `trust_level`; a profile declared in a project file is
`<project>#profile:<name>`. A profile's values win over a project file's.

**Trust.** The nearest `[projects]` entry, the project itself or a parent,
decides. A project file of an untrusted or unlisted project is not applied,
and a note counts the servers left out; its secrets are still reported. When
trust cannot be read, the file is applied.

A value that cannot be read takes the riskier reading, with a note: network
and web search on, tools approved, a server left enabled, sandbox `unknown`. A
server with any tool in `approval_mode = "approve"` counts as trusted.

Sandbox mapping for the trifecta: `read-only` → `sandbox=read-only`;
`workspace-write` with `network_access` absent or false →
`workspace-write-no-network`; with network → `workspace-write`;
`danger-full-access` → `none`; anything else → `unknown`.

**Not modelled.** Codex may take a git worktree's trust from its main
checkout, and a project file that only switches off a user server does not
change the user's server.

## Gemini CLI

| Kind | Path |
|---|---|
| `gemini/settings` | `~/.gemini/settings.json`, `<project>/.gemini/settings.json` (JSON with comments) **[d]** |
| `gemini/instructions` | `~/.gemini/GEMINI.md`, `<project>/GEMINI.md` (scanned for hidden text by the instructions collector) |
| credential (metadata only) | `~/.gemini/oauth_creds.json`, `~/.gemini/gemini-credentials.json`, `~/.gemini/.env`, `<project>/.gemini/.env` **[t]** |

Both layouts of the settings file are read, and a file may hold both: the
sections layout (`general`, `tools`, `mcp`, `mcpServers`) and the older flat
one (`approvalMode`, `allowedTools`, `excludeTools`, `coreTools`,
`allowMCPServers`, `excludeMCPServers`).

`mcpServers.<name>`: `command,args,env,cwd,url,httpUrl,headers,timeout,trust,
includeTools,excludeTools,oauth` **[d]**. `url` (SSE) and `httpUrl` (streamable
HTTP) are both remote; an entry with both gives both. `trust: true` makes the
server's tools `autonomous` and raises `MS-024`. `includeTools` narrows the
server's tools to the list; `excludeTools` removes tools, and wins over
`includeTools`.

**Approval mode.** `general.defaultApprovalMode` (or the flat `approvalMode`)
becomes `permission_mode`. The documentation lists `default`, `auto_edit` and
`plan` for the file and says only the command line sets `yolo`. A file that
says `yolo` is read as `yolo` and noted; any other value, or one of another
kind, is noted and read as `yolo`, the loosest. Several readings take the
loosest.

**Tool rules.** `tools.allowed` (`allowedTools`) lists tools that run without
asking, `tools.exclude` (`excludeTools`) tools that are off. Each is a
`Permission` (allow or deny) written with the tool's catalogue name, so that a
class name (`ShellTool(git status)`) judges the same tool as
`run_shell_command(git status)`. A list that cannot be read in full, or that
runs past 1,000 rules, also adds an allow rule for every tool. `tools.core`
(`coreTools`) restricts the built-in tools to a list: it is noted and read as no
restriction.

**Which servers are on.** `mcp.allowed` (`allowMCPServers`) and `mcp.excluded`
(`excludeMCPServers`) name servers. A server is active unless it is excluded or
an allow list does not name it; an empty allow list filters nothing. A list
that cannot be read in full is not applied, and the context is not marked
`mcp_state=known`. Allow lists of several readings add up; an exclusion counts
only when every reading has it. A project file's lists apply to its own servers
only.

**Not read.** Extensions, hooks, command-line flags, servers switched off with a
command, and the trusted-folders file. Gemini CLI ignores a project's settings
in a folder it does not trust; the project file is read as applied. The
successor product's state database is not read (limits).

## OpenClaw

| Kind | Path |
|---|---|
| `openclaw/config` | `~/.openclaw/openclaw.json` (JSON5) **[d]** |
| `openclaw/skill` | `~/.openclaw/skills/*/SKILL.md`, `<project>/skills/*/SKILL.md`; read as Claude Code skills are |

Fields: `gateway.bind`/`customBindHost`/`port`, `gateway.auth`, every value
under a secret-like name (provider keys, channel tokens, `env`,
`skills.entries.<key>.apiKey` and `.env`), `channels.<name>`,
`skills.load.extraDirs`, `security.installPolicy` **[d]**.
Records: `Agent(kind=local-assistant)`, `Credential` per literal key or
reference, two `Capability` per chat channel, `MS-090` when the gateway binds a
non-loopback address or has no auth, `MS-091` for literal keys.

**Gateway.** `gateway_bind` is where it listens and `gateway_auth` whether it
asks for a token or a password.

| Written | `gateway_bind` |
|---|---|
| `bind: "loopback"` or no `bind` | `127.0.0.1` (the documented default) |
| `bind: "lan"` | `0.0.0.0` |
| `bind: "custom"` | `customBindHost`, or `unknown` when it is missing |
| an address or name | as written (`tailnet`, `auto` and `::` are not loopback) |

`port` is added as `host:port`. The gateway asks for authentication when
`gateway.auth` holds a non-empty `token` or `password` (a literal or a
reference), or is a non-empty string, and its `mode` is not `none`, `off` or
`disabled`; a token that only the environment holds does not show. Readings
that differ (a key written twice) take the riskier side: the address that is
not loopback, and no authentication. A value of the wrong kind is noted: a bind
reads as `unknown`, a section or `auth` of the wrong kind as no authentication.
A file with no gateway section records neither and says so.

**Channels.** Every entry of `channels` except `defaults` is a chat channel
unless its `enabled` is plain `false`. It gives `ingest-untrusted` (what people
write to the assistant) and `communicate-out` (its answers), both `autonomous`,
since nothing says a person is asked. A channel of the wrong kind still counts,
with a note. At most 200 channels are read; the rest are counted in a note.

**Credentials.** A value under a secret-like name, at any depth, is a
credential: a literal (a placeholder, or any value under such a name) or a
reference (`env:NAME`, `${NAME}`). A map with a `source` under such a name is a
reference. Values under `env` and `vars` are environment variables. A secret
written as a map key is found as in every file. At most 5,000 are read; a note
counts the rest. A bind or an install policy over 255 bytes is noted and not
copied (the bind reads as `unknown`).

**Not read.** The extra skill folders `skills.load.extraDirs` names are counted
in a note and not collected, and so are a workspace's skills outside
`~/.openclaw/skills`; `OPENCLAW_CONFIG_PATH` and the `--openclaw-config` flag
are not built. Environment variables and start-up flags can change the gateway
address, token and keys, and no file shows them.

## Services that run agents

| Kind | Path | Read as |
|---|---|---|
| `services/systemd` | `/etc/systemd/system/*.service`, `~/.config/systemd/user/*.service` | text; every `Exec*=` line, `Environment=`, `User=` |
| `services/launchd` | `~/Library/LaunchAgents/*.plist`, `/Library/LaunchDaemons/*.plist` (XML plists only; binary plists listed, not parsed) | `Program`, `ProgramArguments`, `EnvironmentVariables`, `UserName` |
| `services/compose` | `docker-compose*.yml`, `compose*.yml` in collected projects | `image`, `entrypoint`, `command`, `environment` |

Each agent a file runs produces `Agent(kind=local-assistant or
framework-app, confidence=declared)` with `seen_running=false` (a unit file
is not a process): one per tool in a unit or plist, one per tool in a compose
service. A file that runs no known agent produces only its `Source`.

A command is matched by the program's name against the catalogue's agent
CLIs, also through shells (`sh -c`), wrappers (`env`, `sudo`, `flock`),
package runners (`npx`, `uvx`, `pipx`), installed `node_modules` scripts and
container runners. An image is matched against `agent_images` by its full
name without tag or digest. A program or image held in a variable is noted as
unknown. A CLI name given to a container that runs some other image is not
matched.

Permission switches on the command line (`--dangerously-skip-permissions`,
`--permission-mode`, `--yolo`, Codex's sandbox and approval switches) become
modes; the riskier value wins when a file gives several. Secrets are recorded
by name, place and fingerprint only, and only those of the service that runs
the agent. Environment files, `env_file`, `extends` and `include` are not
followed, and each is noted. Agents, variables, secrets, commands, long
command lines and nested shells are capped, and a note gives the number not
read.

## Process list

A configuration file says an agent is installed, not that it runs. An operator
who wants the census to say which agents were running can give `muster collect`
a list of processes. **Muster never reads the process table.** No code reads
`/proc`, calls a system interface for processes or starts `ps`
(`TestNoProcessTableRead`, `TestNoExec`); the operator makes the list, with the
tools of the machine, and Muster reads the file.

```
ps -axww -o pid=,user=,args= > processes.txt
muster collect --processes processes.txt
```

`--processes FILE` takes a regular file: a link, a folder or a pipe is refused
and nothing is collected (`TestProcessListFileIsRefusedUnlessRegular`). It does
not combine with `--list`. The scripts do not take it; the list is a feature of
the binary.

### Format

UTF-8 text (a byte order mark at the start is dropped), one process on each
line, lines ended by a line feed or a carriage return and line feed. A blank
line is skipped. A line that starts with `{` is a
JSON record; any other line is a text record. A line may be of either kind.

| Kind | Line | Notes |
|---|---|---|
| text | `<pid> <user> <command line>` | what `ps -axww -o pid=,user=,args=` prints, with no header. Words in the command line are split at spaces and tabs; a path with a space is split too and never matches. A header line is not a record. |
| JSON | `{"pid": 5120, "user": "CORP\\alice", "exe": "C:\\...\\Claude.exe", "cmdline": "..."}` | [process-record.schema.json](formats/process-record.schema.json) |

A JSON record has `pid` (an integer, 1 to 4294967295, required), `user` (at
most 64 bytes), `exe` (the executable's path) and the command line as either
`args` (a list of words) or `cmdline` (one string, split at spaces and tabs;
a double quote groups words and is dropped; there are no escapes). It needs
`exe` or a command line. A key whose value is `null` counts as absent (PowerShell
writes `null` for what it cannot read). A key the format does not define is
ignored and counted. A repeated key makes the line unreadable.
On Windows:

```
Get-CimInstance Win32_Process | ForEach-Object {
  $o = (Invoke-CimMethod -InputObject $_ -MethodName GetOwner).User
  [pscustomobject]@{pid=$_.ProcessId; user=$o; exe=$_.ExecutablePath; cmdline=$_.CommandLine} | ConvertTo-Json -Compress
} | Out-File -Encoding utf8 processes.jsonl
```

A text record's pid is 1 to 10 digits, with no leading zero. A user has no space.
A text list cannot tell a line feed inside an argument from the end of a line, so
a process that prints one can forge a line; a JSON record cannot be forged this
way. The forged line can only mark an agent of the account that runs it.

### What is kept, and what is refused

The list is hostile text (a process name and its arguments are chosen by
whoever started the process). Each line is read alone:

| Line | Result |
|---|---|
| holds invalid UTF-8, a NUL, a carriage return inside the line, a control character other than a tab, or a character a reader cannot see: bidirectional controls, zero-width and format characters, tag characters, variation selectors, the no-break and ideographic spaces, U+2800 and U+1D159 | unreadable; counted; the same test is made again on every string inside a JSON record, after its escapes are decoded |
| longer than 8,192 bytes | not read; counted |
| not a record (wrong fields, a bad pid, a header, a comment) | unreadable; counted |
| a pid that appears again | the first of identical lines is kept; when the lines differ none of them is kept, so the order of the list never decides; each such line is counted |

Limits, each counted as a note (`MS-900`, reason `process-list-*`, the count in
the message):

| Limit | Value | Reason |
|---|---|---|
| bytes read | 4 MiB, cut at the end of a line | `process-list-cut` |
| lines read | 20,000 | `process-list-cut` |
| line length | 8,192 bytes | `process-list-line-length` |
| unreadable lines | all counted | `process-list-unreadable` |
| records used | 10,000 | `process-list-entries` |
| words in one command line | 256 | `process-list-args` |
| keys the format does not define | counted | `process-list-unknown-keys` |
| pids that appear again | counted | `process-list-duplicate-pid` |
| lists in one bundle | 1; with more, none is used | `process-list-repeated` |

`muster collect` reads at most the first 4 MiB of the file, keeps at most the
first 20,000 lines, and writes each line it cannot keep as `#long` or `#text`
so that line numbers stay those of the operator's list. It says what it cut on
stderr. When the file was cut, the bundle's file entry has `truncated` set and
`orig_size`, and the census reads it as a note (`TestHostileProcessListIsBoundedAndNoted`).
The limits are applied again when a bundle is read, since a bundle is hostile too
(`TestLimitsReportThemselvesWithACount`, `FuzzParse`).

### In the bundle

The list is one file of the bundle, kind `process-list/list`, path
`process-list`, like any other file: redacted, counted in `redactions`, hashed
(`sha256`, `size`) and listed in the manifest. Bundle schema 1.1 is unchanged: a
list is one more kind of file. A build that does not know the kind reports the
file as not parsed.

A command line can hold a secret. The list goes through the same two passes as
every other file ([redaction.md](redaction.md)): the textual pass over the whole
text, then a structural pass that reads each line (a JSON record as a tree, with
its map keys; a text record as the words of a command line, so that a flag names
the word after it and `NAME=value` names its value). A secret that cannot be
found as written drops the list and says so (`TestProcessListSecretsAreRedacted`,
`TestCollectStoresTheProcessListRedactedAndHashed`; the structural pass runs
again at `import`). Secrets can sit in map keys: a key that is a secret is
replaced, and the record then has a key the format does not define.

### Matching

The census reads the list when it reads the bundle (`internal/procs`, called by
`ingest`). A record shows an agent **running** in two ways and no other.

1. **The program.** The record's program has an absolute path (a `/` path on
   macOS and Linux; a drive or share path on Windows), its file name is a
   name that the catalogue's `agent_processes` give the agent's tool (and its path
   holds the `under` part when the entry has one), and the record's account is
   the account the agent was collected for. The program is `exe` when the record
   has it, else the first word of the command line; when that is `node`, `nodejs`,
   `bun`, `deno` or `python`, it is the word right after, which must not be a flag.
   A file name matches exactly, with `.exe` removed on Windows. A Windows account
   may carry a domain and ignores case.
2. **The server.** The record's command line is, word for word, the command and
   arguments of a stdio MCP server of the bundle, the command may be given
   with its path, and one agent of the record's account uses the server. A command
   with no arguments is matched only by its whole path. A server used by more than one
   such agent marks none, and is counted (`process-list-ambiguous`).

An agent so shown has `seen_running` set, and cites at most five lines of the
list as evidence: the file, the line number and nothing from the line.

Not enough, each noted or counted where it could be mistaken: a name with no
path (`process-list-no-path`), a relative path, another account, a record
without an account, a name that only looks like the program, a program of
the same name in another case, the name inside a path or an argument. A **record
that fits nothing says nothing.** The census never writes "not running": an agent
the list does not show stays unknown, because a list taken at one moment, cut at a
limit or made by someone else proves nothing about absence. `seen_running` is set
by the list and by the network join ([network.md](network.md)) and by nothing
else (`TestNothingIsRunningWithoutAProcessList`,
`TestAListThatShowsNothingLeavesTheAgentUnknown`, `TestWhatDoesNotMarkAnAgent`).

A process shown by the list is also not an agent of its own: the list creates
no record. The list's text never reaches a record, a note or a report; a note
holds a count, a report holds an agent and a line number
(`TestNothingOfTheListReachesTheRecords`).

A program of the right name in an absolute path run by the right account counts,
and Muster cannot tell a copy from the original: the list is the operator's
statement, and the evidence says which lines were used. The names and the `under`
parts of the catalogue are from tool documentation and are to be confirmed
against a real install, like the **[d]** items above.

### In reports

The agent table has a "Seen running" column only when a record marked an agent,
and a cell says `yes` only for a marked agent; every other cell is empty
(`TestReportsShowRunningOnlyWhereMarked`). `census.json` carries `seen_running` on
the marked agents only. `seen_running` is a volatile field: it is not in the
record hash, so it never makes a diff.

## Skill folders

For every collected `SKILL.md` the binary and both scripts list its folder,
level by level, by name only (`siblings` in the manifest, bundle 1.1). Folders
are listed to two levels below the skill's own; a deeper folder, a link and
anything that is not a regular file are named with a trailing `/` and not
looked into. No link is followed and nothing is opened. At most 100 names, each
at most 255 bytes, in byte order within a folder; a name past a limit, not
UTF-8, with a line break or shaped like a secret is left out, as is a folder
that cannot be listed, and `siblings_cut` says so. All the names of a run
share 4 MiB, counted as each name's JSON string and a comma, so that no home
can push the manifest past what `muster import` reads; past it a folder gets
`siblings_cut` alone. A manifest over 16 MiB is refused when it is written.

`has_scripts` is true when a name is not a Markdown file (`.md`), which takes
in folders not looked into, or when names are missing. A Finder `.DS_Store` is
such a file. The names go no further than the bundle: a record keeps only
`has_scripts`.

## Instruction files

Collected per the tables above (first 64 KiB). The `instructions` collector
produces no agent; it attaches a `Source` to the agent's context and scans the
text for `MS-062` signals: zero-width and bidirectional control characters,
tag characters, HTML and link-reference comments containing imperative verbs
from a fixed list, hidden HTML elements, lines over 4,000 characters, and text
after 50 blank lines. The whole file is scanned, front matter included, and a
hidden character that front matter spells as a YAML escape (`"\u200B"`) counts
as that character, whatever the quoting. Skill and subagent definitions are scanned the same way. A
file over the limit says that it was cut (`MS-902`). When the bundle shows no
agent of that tool, the context is dropped: the file does not say the tool is
installed. The `Source` and its `MS-062` findings stay. Digest
changes between snapshots feed `MS-061`.

**Servers in Copilot agent files.** The `mcp-servers` (or `mcpServers`) of a
`.github/agents/` file are read as a map of servers, or a list of such maps;
`type: local` is stdio. A file that declares one shows Copilot is in use, so
the `instructions` collector then records the agent, the project's context,
the servers and their credentials; the server rules judge them. Copilot's
cloud agent calls a configured server's tools without asking, so in that
context they run unattended (`unattended_servers` on the agent, one server ID
a line). The mark is not on the server record, which another agent can share.
A list item that is only a name has no definition to read and is counted in an
`MS-900` note. The server's `tools` list is not read: every tool counts.

## Repository scan

`muster repo DIR` builds a **repo bundle** (same format, `bundle_kind=repo`)
from a checkout: allowlisted repo files (`.github/workflows/*.y*ml`,
`action.y*ml` of local composite actions, `package.json`, `pyproject.toml`,
`requirements*.txt`, `go.mod`, lock files' package names only, `Dockerfile*`,
the repo-local agent configs listed above), source files matched by extension
(`.py`, `.ts`, `.js`, `.mjs`, `.go`; first 256 KiB each, at most 5,000 files)
for the import scan. Commit authors (for owner attribution) come from a
`--authors FILE` the user produces with the documented command
`git log --format='%ae%x09%H' --name-only -- .github .claude .mcp.json`,
because Muster never runs `git` itself.

Workflow fields: `on` (string, list or map), `permissions` (workflow and job;
string or map), `jobs.<id>.steps[].uses`, `.with`, `.run` (text), `.env`,
`jobs.<id>.if`, `secrets.*` references anywhere in the job. No expression is
evaluated; `${{ ... }}` is text.

**Instruction files.** The scan looks for hidden text in them as it does in a
collected instruction file (`MS-062`, `MS-902` when cut at 64 KiB), and keeps
nothing else from them. They are, with names and folders matched without
case: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `AGENTS.override.md`,
`GEMINI.md`, `SKILL.md` and `.cursorrules` anywhere;
`.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`
and `.github/agents/**/*.md`; every file under `.cursor/rules/`; and every
`.md` or `.mdc` file under `.claude/`, `.cursor/`, `.codex/`, `.gemini/` or
`.agents/`. A file that could not be read, and a link that stands where
instructions would and does not lead to a file that was read, are `MS-902`.
Folders the scan never enters (`node_modules`, `vendor`, virtual
environments, `.git`) are not looked at.

Records: `Agent(kind=ci-agent)` per job that `uses:` a catalogued agent action
or `run:`s a catalogued agent CLI (`claude -p`, `codex exec`, `gemini -p`,
`npx @anthropic-ai/claude-code`, …); `Agent(kind=framework-app)` per
framework detected (dependency **and** import both present = `declared`;
only one = `inferred`).

## Parser differentials

Where our readers and the tools' own readers can disagree about the same
file, and which way we lean. Leaning "reads more" is safe: the census may
show a setting the tool ignores, never miss one the tool uses.

| Input | Tools | Muster |
|---|---|---|
| repeated JSON or YAML key | Node, Python and Go keep the last value; yaml.v3 into a map and some YAML tools refuse | keeps every value; `Get` gives the last; `All` and `Ambiguous` give all; note `duplicate-key`; analysis takes the riskiest |
| JSONC (VS Code, Zed) | comments and trailing commas only | read with the JSON5 reader, which also takes single quotes, bare keys and hex: reads more |
| byte order mark at the start | `JSON.parse` in Node fails on it unless the tool strips it | stripped; note `bom`: reads more |
| invalid UTF-8 | Node replaces it with U+FFFD; Python fails | replaced with U+FFFD; note `invalid-utf8` with the first position |
| YAML `on`, `yes`, `off` | YAML 1.1 readers (PyYAML) read them as booleans, also as keys; GitHub Actions and yaml.v3 read strings | strings (YAML 1.2); a workflow's `on:` key is the string `on` |
| YAML merge key `<<` | not in YAML 1.2; some tools keep `<<` as a key or refuse | applied (keys the map sets win); note `merge-key`: reads more |
| YAML anchors and aliases | expanded by most readers | expanded under the alias and node limits; a self-referencing alias is refused (`cycle`) |
| second YAML document | most tools read the first | first read; note `more-documents` |
| `.env` | dotenv libraries differ on `#` inside values, escapes in single quotes and `${VAR}` expansion | `#` starts a comment only after a space or tab; single quotes literal; no expansion (a `${VAR}` is kept as text and read as a reference) |
| CSV with a stray quote | some tools guess | refused (`MS-900`) rather than guess where a field ends |
| front matter closed by `...`, or a fence with trailing spaces | some readers want exactly `---` | accepted |
| a number longer than 1 MiB | parsed to a float | its text is cut; note `cut` |

## Fixtures needed (each from a real install, values replaced)

| Collector | Fixtures |
|---|---|
| claude-code | settings ×4 scopes, managed ×2, `~/.claude.json` with projects, `.mcp.json`, skills ×3, plugin, agents, hooks of every type |
| claude-desktop | config with stdio and remote servers; one extension manifest |
| cursor | user and project `mcp.json`, `envFile`, rules |
| vscode / copilot | legacy `mcp.json` with `inputs`, new `mcp-config.json`, both present at once |
| codex | config with profiles, sandbox settings, MCP tables, trusted projects |
| gemini | settings in both layouts with `trust`, `includeTools`, `httpUrl`, tool rules, approval mode and server filters |
| openclaw | JSON5 with comments, gateway on `0.0.0.0` and on `127.0.0.1`, literal and `env:` keys, channels, extra skill dirs |
| services | a systemd unit and a plist that run an agent; a compose file with an agent image |
| repo | the workflows in [testing.md](testing.md); Python and TypeScript projects for each framework in the research table |

Each fixture lives in `testdata/fixtures/<collector>/<tool-version>/` with a
`SOURCE.md` saying which version produced it and what was replaced.
