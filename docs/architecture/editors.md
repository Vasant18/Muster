# More editors

Seven more coding editors and editor agents join the census: Windsurf, Cline,
Roo Code, Continue, Goose, Zed and the JetBrains AI Assistant. This page fixes
what each collector reads, where, in which order the layers win, what is secret,
which records come out, which rules read them and what the collector refuses.
Nothing on this page is built yet. The rest of [collectors.md](collectors.md)
(allowlist, scaffold, parsers, limits, records) applies unchanged; this page adds
only what is specific to these tools.

Every file is hostile input: a repository can carry a `.zed/settings.json`, an
`.roo/mcp.json` or a `.devin/hooks.v1.json` that a person never wrote. Muster
reads files in the allowlist, opens no network connection, starts no process,
and never opens a file that a config only points to.

Vendor pages were read for this page. A line marked **[d]** comes from a vendor
page, not from a real install. A name, path or behaviour marked **unconfirmed**
is not on a vendor page, or the pages disagree, or the product has changed its
layout; it must be checked on a real install of each version before the
collector trusts it, and the fixture `SOURCE.md` says which. A collector never
guesses: a path that is unconfirmed is still in the allowlist only when reading
a wrong file there is harmless (the file is parsed, found to have no known
member, and noted).

## Contents

- [Decisions shared by all seven](#decisions-shared-by-all-seven)
- [Windsurf](#windsurf)
- [Cline](#cline)
- [Roo Code](#roo-code)
- [Continue](#continue)
- [Goose](#goose)
- [Zed](#zed)
- [JetBrains AI Assistant](#jetbrains-ai-assistant)
- [Agent servers (ACP)](#agent-servers-acp)
- [New and extended rules](#new-and-extended-rules)
- [Catalogue entries](#catalogue-entries)
- [Security properties and their tests](#security-properties-and-their-tests)
- [Not collected](#not-collected)
- [Build sessions](#build-sessions)

## Decisions shared by all seven

**Packages and names.** One collector package per tool, in
`internal/collect/`: `windsurf`, `cline`, `roo`, `continuedev` (the tool name is
`continue`; the package name avoids the Go keyword), `goose`, `zed`,
`jetbrains`. Each is `AgentKind` `coding-agent`. Each makes one `Agent` per
host and OS user, and a `Context` for the user layer and one per project with
files. Each new package is added to the layer table of the architecture test and
gets a fuzz target `FuzzCollect<Tool>`.

**One file, one collector.** The ingest stage gives a file to the first collector
that claims its allowlist `kind`. Roo Code keeps three settings in the VS Code
user settings file (`roo-cline.*`, see [Roo Code](#roo-code)); that file is
claimed by the `vscode` package, so the `vscode` collector reads those keys and
puts them into the `roo` agent's modes by a documented hand-over, not by a second
claim. The same rule applies to Windsurf's own app settings file, which is a
file of its own (kind `windsurf/settings`).

**Which editors are on the host.** As for the existing collectors, an agent
exists when its program, its extension folder or its user config folder is in
the bundle. A project file never makes an agent by itself; the context is
dropped, with a note, when no agent of that tool exists on the host
(`context-without-agent`).

**Limits.** Each collector uses the parser defaults of
[collectors.md](collectors.md) (depth 64, 200,000 nodes, 1,000 aliases, 1 MiB per
string, 2 s per file, 2 MiB per config file, 64 KiB per instruction file) and
these counts. A limit that is hit is reported with its count in the `MS-90x`
notes; it never silently hides anything.

| Limit | Count | When it is hit |
|---|---|---|
| servers per file | 2,000 | the rest are not read; the note gives the count; `unknown-tools` stays on for the context |
| readings of one server entry | 8 | the entry is read as every candidate reading, the loosest wins |
| pre-approved tools per server | 1,000 | the rest are counted and the server is treated as having every tool pre-approved |
| permission rules per file | 1,000 | an unread part of an allow list is read as allow-everything for that tool; an unread deny or ask list is read as empty |
| credentials per file | 5,000 | the rest are counted, not listed |
| rule or instruction files per tool and project | 200 | the rest are counted, not read |
| rule or instruction file | first 64 KiB | the file is marked truncated (`MS-902`) |
| hook or plugin script file | first 64 KiB | the file is read as text only for the textual pass; never executed or interpreted |
| extensions, agent servers or profiles per file | 500 | the rest are counted |
| projects per user | files of 200, those whose entry grants something first; entries in the state file of up to 2000 that grant something | the rest are counted; user-level findings stay, and nothing found in a granting one that is left out is closed |
| a string copied into a record | 255 bytes | longer URLs, binds and patterns are not copied; the record keeps a length and a hash |
| a regular expression from a config | 4 KiB | longer is read as match-all |

**Reference forms.** A value that points at a variable or a file is a reference,
not a secret. The existing reference reader (`mcpconf`) handles `${VAR}`,
`${env:VAR}`, `${input:ID}`, `{env:VAR}`, `env:VAR`, `$VAR` and
`${{ secrets.X }}`. These editors add two forms, which the build adds to the
reader before any collector uses it:

| Form | Used by | Read as |
|---|---|---|
| `${file:/path}` | Windsurf | a reference with place `platform-reference`; the file named is never opened and the path is not copied beyond 255 bytes |
| `${{ inputs.X }}` | Continue | a reference (the value is asked of the user when the block is used) |

A `${file:...}` that points inside a secret folder (for example under `~/.ssh`)
is still only a reference; the collector says only that the value is a file
reference. This is the "references to other files stay in their own folder"
rule: the reference is recorded, the file is never read.

**Maps that carry secrets.** These members hold secrets by name and by value,
and the collector reads them with the secret-in-key rules (a key can itself be a
token): `env`, `envs`, `headers`, `requestOptions.headers`,
`requestOptions.clientCertificate`, ACP agent `env`, and every `apiKey`,
`api_key`, `token` and `*_key` member. The key name is the evidence; a value
that is not a reference is redacted at the source and never stored.

**Key names added to the redaction list.** `oauthClientSecret` (Windsurf and
other tools lower-case it to `oauthclientsecret`) is not matched by the current
exact or suffix lists, because the suffix list covers `_secret` with an
underscore. The build adds `oauthclientsecret` to the exact names. The same
test builds a value for every key this page names, not only for this one.

**Instruction readers table.** Several tools read the same instruction files.
The file is collected once, under the tool that owns the allowlist kind, and the
catalogue gets an "instruction readers" table that lists, for each shared file
name, the tools that read it. One `Context` is made per tool present on the
host, so a tool that is not installed never gets a context.

| File | Read by (confirmed [d]) |
|---|---|
| `AGENTS.md` | Windsurf, Cline, Roo Code, Goose, Zed, JetBrains (agents), plus the tools already collected |
| `AGENT.md` | Windsurf, Roo Code, Zed |
| `CLAUDE.md` | Windsurf, Zed, JetBrains (Claude Agent) |
| `GEMINI.md` | Zed |
| `.cursorrules` | Cline, Zed |
| `.windsurfrules` | Windsurf, Cline, Zed |
| `.clinerules` | Cline, Roo Code (legacy), Zed |
| `.github/copilot-instructions.md` | Zed |
| `.rules` | Zed |
| `.goosehints` | Goose |

The instructions collector claims the kinds `windsurf/rules`, `cline/rules`,
`roo/rules`, `continue/rules`, `goose/hints`, `zed/instructions` and
`jetbrains/rules` (the JetBrains agent is `jetbrains-ai`). The sharing runs in
`internal/ingest` after every collector has run, so it sees which agents the
bundle shows.

Skill files follow the same idea: a `SKILL.md` under `.agents/skills/` is
collected once and gives one `Skill` record per tool present on the host that
reads that folder (Windsurf, Cline, Goose, Zed). The skill's digest is stored
once.

**Hooks and plugins are files that run.** A hook script, a plugin module or a
hook file is collected as text (first 64 KiB) for the textual pass and recorded
as a `Hook` whose handler is `command`. The file is never interpreted or run by
Muster. A binary file is skipped and noted (`MS-902`).

**Autonomy and state kept outside files.** Several tools keep the most important
switches in an app database, in the OS keychain or in an organization's server
(Cline's auto-approve toggles, Roo Code's auto-approve toggles, Windsurf's
Restricted Mode and team settings, Zed's worktree trust, Continue's tool
policies, JetBrains' brave mode). Muster does not read databases, keychains or
the network. For each of these the collector records `autonomy: unknown` for the
mode and says why in `modes` (`<mode>_state: not-in-files`); the analysis reads
unknown as the riskier reading, as it does for every unknown.

## Windsurf

Windsurf is now sold as Devin Desktop. The names "Windsurf" and "Devin Desktop"
are the same product: Cascade is the earlier agent; the newer agent is Devin
Local, which shares the harness of the Devin command-line agent. The collector
is called `windsurf` and reads both layouts. Product pages: the Devin Desktop
and Devin CLI pages on `docs.devin.ai` and the Windsurf pages on
`docs.windsurf.com` **[d]**.

### Files and allowlist entries

The home-relative paths for Windows use `AppData/Roaming/...` in the allowlist.
`$XDG_CONFIG_HOME` is honoured by the product on macOS and Linux; the collector
reads only the default `~/.config` and counts a bundle that came from a host
with a different value as a limit (`MS-900`).

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `windsurf/mcp` | macOS, Linux | home | `.config/devin/mcp_config.json` | user | json5 | config |
| `windsurf/mcp` | Windows | home | `AppData/Roaming/devin/mcp_config.json` | user | json5 | config |
| `windsurf/mcp` | all | home | `.codeium/windsurf/mcp_config.json` | user | json5 | config |
| `windsurf/mcp` | all | home | `.codeium/windsurf-next/mcp_config.json` | user | json5 | config |
| `windsurf/mcp` | all | project | `.devin/mcp_config.json` | project | json5 | config |
| `windsurf/mcp` | all | project | `.devin/mcp_config.local.json` | local | json5 | config |
| `windsurf/config` | macOS, Linux | home | `.config/devin/config.json` | user | json5 | config |
| `windsurf/config` | Windows | home | `AppData/Roaming/devin/config.json` | user | json5 | config |
| `windsurf/config` | all | project | `.devin/config.json` | project | json5 | config |
| `windsurf/config` | all | project | `.devin/config.local.json` | local | json5 | config |
| `windsurf/hooks` | all | project | `.devin/hooks.v1.json` | project | json5 | config |
| `windsurf/hooks` | all | project | `.windsurf/hooks.json` | project | json5 | config |
| `windsurf/rules` | all | project | `.devin/rules/*.md`, `.windsurf/rules/*.md` | project | front-matter | instructions |
| `windsurf/rules` | all | project | `.devin/global_rules.md`, `.windsurf/global_rules.md`, `AGENTS.local.md` | project | text | instructions |
| `windsurf/rules` | all | home | `.devin/rules/*.md`, `.devin/global_rules.md` | user | front-matter | instructions |
| `windsurf/rules` | macOS, Linux | home | `.config/devin/AGENTS.md` | user | text | instructions |
| `windsurf/rules` | Windows | home | `AppData/Roaming/devin/AGENTS.md` | user | text | instructions |
| `windsurf/skill` | all | project | `.devin/skills/*/SKILL.md`, `.windsurf/skills/*/SKILL.md` | project | front-matter | instructions |
| `windsurf/skill` | macOS, Linux | home | `.config/devin/skills/*/SKILL.md` | user | front-matter | instructions |
| `windsurf/policy` | macOS | fixed | `/Library/Application Support/Devin/system.json`, `/Library/Application Support/Windsurf/system.json` | managed | json | config |
| `windsurf/policy` | Linux | fixed | `/etc/devin/system.json`, `/etc/windsurf/system.json` | managed | json | config |
| `windsurf/policy` | Windows | fixed | `C:/ProgramData/Devin/system.json`, `C:/ProgramData/Windsurf/system.json` | managed | json | config |
| `windsurf/rules` | managed, per OS | fixed | `<system dir>/rules/*.md`, `<system dir>/workflows/*.md` | managed | front-matter | instructions |
| `windsurf/skill` | managed, per OS | fixed | `<system dir>/skills/*/SKILL.md` | managed | front-matter | instructions |
| `windsurf/hooks` | managed, per OS | fixed | `<system dir>/hooks.json` | managed | json5 | config |
| `windsurf/settings` | macOS | home | `Library/Application Support/Windsurf/User/settings.json`, `Library/Application Support/Devin/User/settings.json` | user | json5 | config |
| `windsurf/settings` | Linux | home | `.config/Windsurf/User/settings.json`, `.config/Devin/User/settings.json` | user | json5 | config |
| `windsurf/settings` | Windows | home | `AppData/Roaming/Windsurf/User/settings.json`, `AppData/Roaming/Devin/User/settings.json` | user | json5 | config |

Marks: the Devin config, hooks, rules, skills, system-directory and MCP paths
are **[d]**. The app data folder name of the settings file (`Windsurf` or
`Devin`) is **unconfirmed**, so both are listed; a wrong one costs nothing. The
legacy user hooks file `~/.codeium/windsurf/hooks.json`, the legacy global
rules file `~/.codeium/windsurf/memories/global_rules.md` and the Windows
location of `~/.codeium/windsurf` are **unconfirmed**: the first two are in the
allowlist (kind `windsurf/hooks` and `windsurf/rules`, home root) because a
wrong read is harmless; the Windows `.codeium` location is not listed until a
real install shows it. The legacy hooks file format is **unconfirmed**: the
reader takes the `hooks` object of the new format, and when the shape does not
match it records one `Hook` with handler `unknown` and the note `hook-file-shape`.

### Fields and records

MCP files (`mcp_config.json`):

| Member | Record |
|---|---|
| `mcpServers.<name>` | one `McpServer`, name = the key; the layer of the file is its scope |
| `command`, `args` | stdio server; package and pin read from the command line as for the other editors; `${env:X}` and `${file:...}` in `command` or `args` are references |
| `env` | credentials by location: literals (`env-literal`), references (`env-reference`); keys of the map are secret-capable |
| `url` or `serverUrl` | remote server; both present: both are read, the loosest reading wins |
| `transport` | `http` (default when a url is given) or `sse`; any other value is read as `unknown` and the server is kept |
| `headers` | `header-literal` or `header-reference` credentials; any `Authorization` member makes auth `header` |
| `oauthClientId`, `oauthClientSecret`, `oauthResource`, `oauthScopes` | auth `oauth`; the secret is a `config-literal` credential unless it is a reference; the other three are not stored |
| `disabled` | `true` removes the server from the active set, but the record is kept with `enabled: false` |
| `disabledTools` | recorded as `ToolsDeny` (a tool listed here is switched off); never used to narrow capability of the other tools by the analysis |

`config.json` files (JSON with comments):

| Member | Use |
|---|---|
| `permissions.allow`, `permissions.deny`, `permissions.ask` | `Permission` records, one per entry; entry syntax `Tool(specifier)` such as `Exec(git status)`, `Read(src/**)`, `Write(...)`, `Fetch(...)`, `mcp__<server>__<tool>`, `mcp__<server>__*`, `mcp__*`, `BrowserTab(*)`, `Computer(*)`; the pattern matcher is the one used for Claude Code style rules with the tool names above |
| `permission_mode` | modes `permission_mode`: `normal` (default), `accept-edits`, `smart`, `dangerous` (the first three are asked or judged; `dangerous` is approve-everything). Honoured by the product from the user layer only; a value in a project file is recorded as ignored by the product and read as the riskier reading (`MS-900`) |
| `local_tools_bypass_permissions` | mode `local_tools_bypass`; `true` is approve-everything for local tools. User layer only, same handling for a project file |
| `read_config_from` | evidence mode `read_config_from`: the product also reads the config of `agents_standard`, `cursor`, `windsurf`, `claude`, `copilot`, `codex`, `kiro`, `opencode`, `zed` and `cloud`; each defaults to `true`. The census does not copy the other tool's files; it records that the files of those tools also drive this agent |
| `hooks` | `Hook` records, see below |
| `mcpServers` (before the product moved the servers out of this file) | read like an MCP file; the product migrates them |
| `agent.model`, `devin.org_id` | evidence only |
| `sandbox` | members named, values not copied beyond a bool (shape **unconfirmed**) |

Hooks. The hooks object is the whole of `hooks.v1.json`, or the `hooks` member
of `config.json` and `config.local.json`, or of the Claude files the product
imports (collected by the Claude collector, not here). Events: `PreToolUse`,
`PostToolUse`, `PermissionRequest`, `UserPromptSubmit`, `Stop`, `PreCompact`,
`PostCompaction`, `SessionStart`, `SessionTitle`, `SessionEnd`. A handler has
`type` (`command` or `prompt`), `matcher` (a regular expression, capped at 4 KiB),
`command`, `prompt` and `timeout`. `command` gives a `Hook` with handler
`command`; `prompt` gives handler `prompt`; any other `type` gives handler
`unknown`. The product loads no hooks in Restricted Mode; that state is not in a
file, so Muster reads hooks as active. All hooks of all layers run (there is no
precedence), so all are recorded.

Rules and skills. Front matter `trigger` is `always_on`, `glob`,
`model_decision`, `manual` or `agent`, with `globs` and `description`. A rule
with `always_on` is a rule that loads into every request; the others are
recorded with their trigger in the context, and a `Skill` is made for each skill
folder with `name` and `description`. The rule is passed to the injection
scanners (`MS-062` hidden text, `MS-061` digest drift). `AGENTS.md`, `AGENT.md`,
`CLAUDE.md` and `.windsurfrules` are shared files, see the readers table above.
Nested `AGENTS.md` in sub-folders are found by the collector only to the depth
the project walker allows (2 levels), and the count of the rest is reported.

Managed files. `system.json` holds `enterprise_host`, `account_id` and `proxy`
(`mode`, `url`, `no_proxy`, `gzip`). The proxy URL can carry user and password:
the credential is stored as `config-literal` with the host only, and the URL is
never copied. The collector reads the other system-directory files like the user
files, with scope `managed`. Fallback between the `Devin` and `Windsurf` system
folders is evaluated per subfolder by the product, never merged; Muster reads
both and records both (the riskier reading), and notes when both exist
(`MS-900`).

App settings (`windsurf/settings`). The collector reads only
`devin.marketplaceExtensionGalleryServiceURL`,
`devin.marketplaceExtensionGalleryItemURL`, `extensions.gallery.serviceUrl` and
`extensions.gallery.itemUrl` (see `MS-064`). Any other member whose name starts
with `windsurf.`, `devin.` or `cascade` is named in the context as an unknown
setting (name only, value never copied), which is how a real install settles the
**unconfirmed** names of the legacy Cascade autonomy and command allow lists.

### Precedence

| Subject | Order (first wins) |
|---|---|
| MCP servers, same name | organization or team, project local, project, user; servers merge by name |
| permissions | organization or team; then user (and session); then project local; then project. A higher layer wins even when it allows what a lower layer denies; inside one layer deny beats ask beats allow. This is the opposite of Claude Code, where a repository cannot loosen the user's rules; the matcher keeps a per-layer rank in the permission record (`rank`) so the analysis uses this tool's order and not another tool's |
| `permission_mode`, `local_tools_bypass_permissions` | user only |
| `read_config_from` | user, project, local |
| `devin.org_id` | project, project local, user |
| hooks | none: all run |
| rules and skills | all layers apply; the workspace layer is listed after the user layer |

The analysis reads the loosest effective outcome for an unknown layer: when the
organization layer is server-side and is not in the bundle, an allow in a lower
layer stays an allow (the census says the organization layer is not seen).

### What is secret

Member names: `env` map (keys and values), `headers` map (keys and values),
`oauthClientSecret`, `proxy.url` (user and password inside it). Not secret:
`oauthClientId`, `oauthScopes`, `oauthResource`, URLs without user information.
A value that is a reference form is recorded as a reference.

### Mapping to existing records and rules

| Record | From |
|---|---|
| `Agent` (`windsurf`, `coding-agent`) | any Devin or Windsurf file in the bundle |
| `Context` user, project, local, managed | each layer with a file |
| `McpServer` | the MCP files and the `mcpServers` member of config files |
| `Permission` | `permissions.*` |
| `Hook` | hook files and `hooks` members |
| `Skill` | skill folders and workflows |
| `Credential` | `env`, `headers`, `oauthClientSecret`, `proxy.url` |
| modes | `permission_mode`, `local_tools_bypass`, `read_config_from`, `extension_gallery`, `sandbox` |

Rules that apply: `MS-001` and `MS-002` through the capability classes of the
servers and the built-in tools (the catalogue entry gives `Exec` execute-code,
`Read` read-private-data, `Write` write-data, `Fetch`, `BrowserTab` and
`Computer` ingest-untrusted and communicate-out); `MS-010`, `MS-011`, `MS-012`
(a hook or helper command that prints a secret), `MS-020` to `MS-023`, `MS-024`
(extended to `mcp__<server>__*`), `MS-030` (mode `dangerous` or
`local_tools_bypass`), `MS-031` (`Exec` allowed with no specifier or with
`*`, `mcp__*` allowed, `Fetch(*)` allowed), `MS-033` (a project or local layer
that loosens), `MS-050`, `MS-051`, `MS-060`, `MS-061`, `MS-062`, `MS-064`
(new). A new rule for the "project layer outranks user layer" order is not
needed: `MS-033` reads the `rank`.

### Refusals and hazards

- A `${file:...}` value is only a reference; the file is never opened.
- A `read_config_from: true` import is only recorded; other tools' files are
  read by their own collectors.
- A project `config.json` that sets `permission_mode` or
  `local_tools_bypass_permissions` is read as ignored by the product but is
  still noted, since a later version might honour it.
- A `hooks.v1.json` that is a list instead of an object, or an `mcpServers`
  that is an array, is read with each element kept and a `wrong-kind` note.
- A rule file with a hidden-text pattern is recorded; the text is not copied.
- A marketplace URL that is not the vendor's own is `MS-064`.

### Fixtures and tests

Fixtures live in `testdata/fixtures/windsurf/<version>/` with a `SOURCE.md`: a
layout of the Devin layer (`devin-1`), a layout of the earlier editor layer
(`codeium-1`) and a flat variant of each (all members at the top level). Tests:
`TestClaims`, `TestSecretAsMapKey`, `TestSecretInUnknownPlace`,
`TestUnknownKeysAreNamedNotCopied`, `TestLimitsAreSaid`,
`TestBadFileIsRefusedNotLost`, `TestManyServersAreCounted`,
`TestHugeListsAreNotQuadratic`, `TestAServerNamedTwiceTakesTheLooserSwitches`,
`TestLongValuesAreNotCopied`, `TestFileReferenceIsNotOpened`,
`TestProjectLayerCannotSetUserOnlyModes`, `TestPermissionRankFollowsThisToolsOrder`,
`TestSystemFoldersBothRecorded`, `TestHooksAllLayersRecorded`,
`TestOauthClientSecretRedacted`, `FuzzCollectWindsurf`.

## Cline

Cline is a coding agent that runs as a VS Code extension, as a command-line
agent and as a hub that other tools connect to. Product pages: `docs.cline.bot`
and the `cline/cline` repository **[d]**. (The `docs.cline.bot` pages begin with
a header that addresses agents with search instructions; it was ignored.)

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `cline/mcp` | all | home | `.cline/data/settings/cline_mcp_settings.json` | user | json5 | config |
| `cline/mcp` | macOS | home | `Library/Application Support/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | user | json5 | config |
| `cline/mcp` | Linux | home | `.config/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | user | json5 | config |
| `cline/mcp` | Windows | home | `AppData/Roaming/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` | user | json5 | config |
| `cline/providers` | all | home | `.cline/data/settings/providers.json` | user | json | config, credential |
| `cline/settings` | all | home | `.cline/data/settings/global-settings.json` | user | json5 | config |
| `cline/rules` | all | home | `.cline/rules/*.md`, `.cline/rules/*.txt` | user | front-matter | instructions |
| `cline/rules` | all | home | `Documents/Cline/Rules/*.md`, `Documents/Cline/Rules/*.txt`, `Cline/Rules/*.md` | user | front-matter | instructions |
| `cline/rules` | all | home | `.agents/AGENTS.md` | user | text | instructions |
| `cline/rules` | all | project | `.cline/rules/*.md`, `.cline/rules/*.txt`, `.clinerules/*.md`, `.clinerules/*.txt`, `.clinerules` | project | front-matter | instructions |
| `cline/rules` | all | project | `.cline/workflows/*.md`, `.clinerules/workflows/*.md` | project | text | instructions |
| `cline/skill` | all | project | `.cline/skills/*/SKILL.md`, `.clinerules/skills/*/SKILL.md` | project | front-matter | instructions |
| `cline/skill` | all | home | `.cline/skills/*/SKILL.md` | user | front-matter | instructions |
| `cline/hook` | all | project | `.cline/hooks/*`, `.clinerules/hooks/*` | project | text | instructions |
| `cline/hook` | all | home | `.cline/hooks/*`, `Documents/Cline/Hooks/*` | user | text | instructions |
| `cline/plugin` | all | project | `.cline/plugins/*.js`, `.cline/plugins/*.ts` | project | text | instructions |
| `cline/plugin` | all | home | `.cline/plugins/*.js`, `.cline/plugins/*.ts`, `Documents/Cline/Plugins/*.js`, `Documents/Cline/Plugins/*.ts` | user | text | instructions |

Marks: the `~/.cline/` layout, rules, workflows, hooks, skills, plugins and
`.clinerules` are **[d]**; the structure of `providers.json` is **[d]**
(`{version, lastUsedProvider, modes, providers: {<id>: {settings, updatedAt,
tokenSource}}}`, with `provider`, `apiKey`, `auth`, `model`, `baseUrl`,
`headers`, `timeout` and cloud-specific members inside `settings`). The path of
the MCP file under the VS Code extension's storage folder is **unconfirmed** for
current versions: it is listed because the file is parsed harmlessly if it is
wrong. The default folder moves with `CLINE_DIR` and `CLINE_DATA_DIR`; the
collector reads only the defaults and the folder under `$HOME`, and notes a
bundle that was collected from a host that sets either variable (`MS-900`),
because the script cannot read the environment of other users.
`Documents` may be redirected by the OS (for example to a cloud drive); the
collector reads only `~/Documents`.

### Fields and records

| Member | Record |
|---|---|
| `mcpServers.<name>` | one `McpServer` |
| `command`, `args`, `env` | stdio server; credentials by location |
| `type` | `streamableHttp` is http; absent with a `url` is read as `sse` (the product's legacy default); any other value is `unknown` and read as the riskier of http or sse |
| `url`, `headers` | remote server; header credentials |
| `disabled` | `enabled: false` |
| `autoApprove` | the list of tools of the server the product runs without asking; one `Permission` allow per entry, rule `mcp__<server>__<tool>` (`MS-025`). The older name `alwaysAllow` is **unconfirmed** for Cline; it is read as the same list, since reading it too is harmless |
| `timeout` | not stored |
| `providers.<id>.settings.apiKey` | credential, place `file`, metadata only; `providers.json` is a `credential: true` entry: the collector records the key names present and the permissions of the file, never a value |
| `providers.<id>.settings.baseUrl` | evidence mode `model_endpoints` (host only); a non-vendor host is shown in the report, no rule fires |
| `providers.<id>.settings.headers` | secret-capable map, names only |
| `global-settings.json` | the known keys `telemetryOptOut` and `autoUpdateEnabled` are named only; the approval and "yolo" keys are **unconfirmed**; every member whose name contains `approve` or `yolo` is named in the context so a real install settles them, and the autonomy is `unknown` |

Rules. Cline reads `.cline/rules/` and the older `.clinerules` (a single file or
a folder), global rules from `~/.cline/rules`, `~/Documents/Cline/Rules` and
`~/Cline/Rules`, `AGENTS.md`, and the Cursor and Windsurf rule files (readers
table). A conditional rule has front matter `paths:` (globs). Workflows are
instruction files that a person invokes; they are collected as instruction text.

Hooks. A hook is an executable file whose name is the event (`PreToolUse`,
`PostToolUse`, and the others the product lists) in a hooks folder, or named by
the hooks-folder environment variable or flag (not read). On Windows only a file
named `<event>.ps1` counts; on Unix an extensionless file with the execute bit.
The collector records a `Hook` for each file whose name is an event name, handler
`command`, event = name, the file collected as text; the execute bit is not
tested (the script cannot know it for another user's file), so a non-executable
file is read as a hook (the riskier reading). Plugins are JavaScript or
TypeScript modules in a plugins folder, recorded as `Hook` with event `plugin`,
handler `command`: a plugin runs code inside the agent.

Auto-approve and "yolo". The product's approval categories (read project or
all files, edit project or all files, safe or all commands, browser, MCP) and
the command-line "yolo" mode live in app state or in command-line flags, not in
files. The command-line agent runs in yolo mode by default when it is given a
prompt, `--auto-approve false` turns it off, and `CLINE_TRUST_WORKSPACE=1`
trusts the workspace; the vendor page says the command-line agent has no allow
or deny list for shell commands **[d]**. Muster cannot see these, so the
`Agent` is recorded with autonomy `unknown`, and the collector adds the mode
`approval_state: not-in-files`. Enterprise remote configuration
(`yoloModeAllowed`, `mcpMarketplaceEnabled`, `allowedMCPServers`,
`remoteMCPServers`, `blockPersonalRemoteMCPServers`) is delivered by a server,
not a file, and is listed as not read.

### Precedence

| Subject | Order |
|---|---|
| MCP servers | one file per user; a server in the extension's storage folder and a server in `~/.cline/data/settings` of the same name: both are recorded, the loosest wins (the product uses the one of the surface that runs) |
| rules | workspace rules win over global rules for the product; Muster records all |
| approvals | app state, not in files |

### What is secret

`env` and `headers` maps (keys and values); every `apiKey` and `auth` member of
`providers.json`; `headers` inside provider settings. Not secret: `baseUrl`,
`model`, `provider`.

### Mapping to existing records and rules

`Agent` `cline`; contexts user and project; `McpServer`; `Permission` (from
`autoApprove`); `Hook`; `Skill`; `Credential` (`env`, `headers`, provider keys).
Rules: `MS-001`, `MS-002` (the built-in tool classes of the catalogue entry:
read, edit, commands, browser), `MS-010` to `MS-012`, `MS-020` to `MS-023`,
`MS-024` where a pre-approved list is `*` or the server-wide form, `MS-025`
(new), `MS-050`, `MS-051` (a hook or plugin file), `MS-060` to `MS-062`.

### Refusals and hazards

- `providers.json` is never read for values. Its `credential: true` entry makes
  the collector open it for member names and the file's permission bits only.
- A hook file, a plugin file or a script a rule points to is text for the
  textual pass; a reference from a rule to another file is not followed.
- `autoApprove` that is not a list (a string or a map) is read as `*`
  (everything pre-approved) with a `wrong-kind` note.
- A `type` that is missing for a `url` is not read as http; it is read as `sse`
  and, when the server is also http-looking, as both.
- Extension marketplace: Cline's MCP marketplace and its remote configuration
  are server-side; nothing to read. The VS Code `extensions.gallery.serviceUrl`
  is read by the `vscode` collector and falls under `MS-064`.

### Fixtures and tests

`testdata/fixtures/cline/`: a layout of the unified folder (`cli-1`), a layout of
the extension storage folder (`vscode-1`), and a flat variant. Tests: the shared
list above plus `TestProvidersJSONNeverReadForValues`,
`TestAutoApproveBecomesPermissions`, `TestAutoApproveWrongKindIsEverything`,
`TestHookFilesAreRecordedNotRun`, `TestPluginIsAHook`,
`TestYoloStateIsUnknownNotAbsent`, `FuzzCollectCline`.

## Roo Code

Roo Code is a VS Code extension (`rooveterinaryinc.roo-cline`) that began as a
fork of Cline. Product pages: the Roo Code documentation repository **[d]**.

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `roo/mcp` | macOS | home | `Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | user | json5 | config |
| `roo/mcp` | Linux | home | `.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | user | json5 | config |
| `roo/mcp` | Windows | home | `AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json` | user | json5 | config |
| `roo/mcp` | all | project | `.roo/mcp.json` | project | json5 | config |
| `roo/modes` | per OS as above | home | `.../rooveterinaryinc.roo-cline/settings/custom_modes.yaml`, `custom_modes.json` | user | yaml | config |
| `roo/modes` | all | project | `.roomodes` | project | yaml | config |
| `roo/rules` | all | project | `.roo/rules/*.md`, `.roo/rules/*.txt`, `.roo/rules-*/*.md`, `.roo/rules-*/*.txt`, `.roorules`, `.roorules-*` | project | text | instructions |
| `roo/rules` | all | home | `.roo/rules/*.md`, `.roo/rules/*.txt`, `.roo/rules-*/*.md`, `.roo/rules-*/*.txt` | user | text | instructions |

Marks: `mcp_settings.json`, `.roo/mcp.json`, `custom_modes.yaml`, `.roomodes`
and the rules folders are **[d]**. The exact per-OS folder of the extension's
storage is **unconfirmed**: the vendor pages say only that the global file is
reachable from VS Code settings. It is the VS Code `globalStorage` folder of the
extension id, written with `*` for the app folder so that VS Code forks (Cursor,
VSCodium, Windsurf, Insiders) are covered. A `customStoragePath` setting in the
extension moves the folder (**unconfirmed** in the docs, present in the
extension code); the collector does not follow it and notes the setting if it
sees it in the VS Code settings (`MS-900`). The rules folders, the deeper
"read recursively" rule and the 200-file limit are as in the shared limits;
`.roo/rules-<slug>/` is a rule folder for the mode with that slug.

The three VS Code user settings, read by the `vscode` collector and handed to
`roo`:

| Setting | Use |
|---|---|
| `roo-cline.allowedCommands` | list of command prefixes the agent may run without asking; each entry is a `Permission` allow with rule `Exec(<prefix>)`; an entry `*` allows every command (`MS-031`) |
| `roo-cline.deniedCommands` | list of prefixes; each entry is a `Permission` deny `Exec(<prefix>)`. Deny entries never narrow an allow list in the analysis (a prefix cannot be proved to cover a command) |
| `roo-cline.commandExecutionTimeout` | not stored |
| `roo-cline.autoImportSettingsPath` | a path to a settings file the extension imports at start; such a file can hold provider profiles and keys. The path is recorded as a `platform-reference` (evidence mode `auto_import_settings`, path capped at 255 bytes) and the file is never opened. Reported as a context note, since a config outside Muster's allowlist drives the agent |

### Fields and records

| Member | Record |
|---|---|
| `mcpServers.<name>` | `McpServer`; the layer of the file is the scope |
| stdio: `command`, `args` (`${env:VAR}` allowed), `cwd`, `env` | stdio server; credentials by location |
| remote: `type` (`streamable-http` or `sse`), `url`, `headers` | the vendor says a url without a `type` is an error; Muster reads such an entry as an http and sse server both (the riskier reading) and notes it |
| `alwaysAllow` | pre-approved tools, one `Permission` allow each (`MS-025`) |
| `disabled`, `disabledTools` | `enabled: false`; `ToolsDeny` |
| `timeout`, `watchPaths` | not stored; `watchPaths` is not followed |
| custom mode: `slug`, `name`, `roleDefinition`, `groups`, `customInstructions` | a `Context` line per mode (slug and name only); the instructions are passed to the injection scanners and not copied; `groups` that include `command` or `mcp` or an `edit` with a `fileRegex` are noted as capabilities (`execute-code`, the server classes, `write-data`) for that mode |

A mode is not an `Agent`: the census has one Roo Code agent per host user, and
its modes are evidence. A project `.roomodes` can add a mode with
`groups: ["read","edit","command","mcp","browser"]`: the context records that it
is available, and the mode-level capability is the union of the groups of all
modes (the riskier reading).

MCP auto-approve needs two switches: a global "Always approve MCP tools" toggle
(app state, not in a file) and each tool's `alwaysAllow` **[d]**. Because the
global toggle is not visible, a non-empty `alwaysAllow` is read as active. The
same holds for all auto-approve toggles: autonomy `unknown`, mode
`approval_state: not-in-files`. API keys are in the VS Code secret storage and
not in files.

### Precedence

| Subject | Order |
|---|---|
| MCP servers, same name | project `.roo/mcp.json` wins over the global file **[d]** |
| rules | workspace rules before global rules; mode folders before the general ones; `.roorules` only when the folder is absent. Muster records all |
| modes | project `.roomodes` wins over global custom modes for the same slug |

### What is secret

`env` and `headers` maps (keys and values). Provider keys are not in files.
Settings imported by `autoImportSettingsPath` are not read.

### Mapping to existing records and rules

`Agent` `roo`; contexts user and project; `McpServer`; `Permission`; `Skill` is
not used (Roo Code has no skills folder in the vendor pages). Rules:
`MS-001`/`MS-002` (the built-in tools: read, edit, command, browser, MCP),
`MS-010` to `MS-012`, `MS-020` to `MS-023`, `MS-024`, `MS-025` (new), `MS-031`
(`roo-cline.allowedCommands` containing `*` or an interpreter or network
prefix), `MS-033` (`.roo/mcp.json` loosening), `MS-060` to `MS-062` for rule
files.

### Refusals and hazards

- `autoImportSettingsPath` is never followed. The file might hold keys; the
  census only says that such a path exists.
- A repository's `.roo/mcp.json` can start a program on the first open of the
  folder by an extension that trusts the workspace: reported as a project-scope
  server with `MS-033` when it is looser than the user's; the workspace-trust
  state is app state and is not read.
- `.roomodes` is YAML or JSON; the collector tries the parser by the first
  non-blank character and refuses a file that parses as neither. Anchors and
  aliases are capped (1,000).
- `alwaysAllow` that is a string or a map is read as `*`, with a `wrong-kind` note.
- `roo-cline.allowedCommands` that is not a list is read as `["*"]` with a note.
- The Roo Code marketplace for modes and MCP servers is server-side; nothing to
  read.

### Fixtures and tests

`testdata/fixtures/roo/<version>/`: global and project layouts, a flat variant,
an `.roomodes` in YAML and in JSON. Tests: the shared list plus
`TestAlwaysAllowBecomesPermissions`, `TestAutoImportPathIsNotOpened`,
`TestRooSettingsFromVSCodeFile`, `TestUrlWithoutTypeIsBothTransports`,
`TestRulesFoldersPerMode`, `TestDeniedCommandsNeverNarrow`, `FuzzCollectRoo`.

## Continue

Continue is an extension for VS Code and the JetBrains IDEs, and a command-line
agent (`cn`). Product pages: the `continuedev/continue` documentation **[d]**.

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `continue/config` | all | home | `.continue/config.yaml`, `.continue/config.yml` | user | yaml | config |
| `continue/config` | all | home | `.continue/config.json` | user | json5 | config |
| `continue/config` | all | project | `.continuerc.json` | project | json5 | config |
| `continue/block` | all | project | `.continue/mcpServers/*.yaml`, `.continue/mcpServers/*.yml`, `.continue/mcpServers/*.json`, `.continue/models/*.yaml`, `.continue/agents/*.yaml`, `.continue/rules/*.yaml` | project | yaml | config |
| `continue/block` | all | home | the same folder names under `.continue/` | user | yaml | config |
| `continue/rules` | all | project | `.continue/rules/*.md` | project | front-matter | instructions |
| `continue/rules` | all | home | `.continue/rules/*.md` | user | front-matter | instructions |
| `continue/script` | all | home | `.continue/config.ts` | user | text | instructions |
| `continue/credentials` | all | home | `.continue/.env` | user | env | config, credential |
| `continue/credentials` | all | project | `.env`, `.continue/.env` | project | env | config, credential |

Marks: `config.yaml` at `~/.continue/` (Windows `%USERPROFILE%\.continue`, which
is the same home-relative path), `config.json` as the older format,
`.continuerc.json`, workspace `.continue/rules`, `.continue/mcpServers` and the
`${{ secrets.NAME }}` lookup order (`<workspace>/.env`, `<workspace>/.continue/.env`,
`~/.continue/.env`, then the process environment for the command-line agent)
are **[d]**. User-level `models`, `agents`, `rules` and `mcpServers` folders
under `~/.continue/` are **unconfirmed**: listed because an unused path costs
nothing. `config.ts` is code; it is never parsed. It is recorded as a `Hook`
with handler `command`, event `config-script`, and its text goes to the textual
pass; the file's presence is noted (`MS-051`). The `.env` files are
`credential: true` entries: key names and the permission bits only.

### Fields and records

A config file and a block file have the same shape (`name`, `version`,
`schema: v1`, and lists `models`, `context`, `rules`, `prompts`, `docs`,
`mcpServers`, `data`), so one reader reads both.

| Member | Record |
|---|---|
| `mcpServers[]`: `name`, `type` (`sse`, `stdio`, `streamable-http`), `command`, `args`, `env`, `cwd`, `url`, `requestOptions`, `connectionTimeout` | `McpServer`; `requestOptions.headers` is a secret-capable map; `requestOptions.clientCertificate` members are secret; `requestOptions.verifySsl: false` is a context note (evidence mode `tls_verification`) |
| `mcpServers[].uses` | one `McpServer` with transport `unknown`, package = the slug (`owner/name`), pin from a version suffix (an exact version is `exact`, none is `none`), and the note that the definition lives on the hub or in another file and is not opened. `uses: file://...` is a reference to another file and is recorded as such |
| `models[]`: `provider`, `model`, `apiKey`, `apiBase`, `requestOptions`, `env`, `roles` | `apiKey` is a credential (`config-literal` or a `${{ secrets.X }}` reference); `apiBase` is evidence `model_endpoints` (host only) |
| `data[]`: `destination`, `apiKey`, `level` | the destination host is evidence `data_destinations` (a `file://` destination is a path, a URL is a host); development data may include code, so a non-local destination is shown in the report; no rule fires |
| `rules[]` (strings or `{name, rule, globs, regex, alwaysApply}`) | instruction text for the scanners; the text is not copied |
| `context[]`: `provider`, `params` | a context provider of type `http` has a url: evidence, host only; `mcp` providers are servers |
| `docs[]`: `startUrl` | not stored |
| `.continuerc.json`: `mergeBehavior` (`merge` or `overwrite`) | evidence; `overwrite` means the workspace file replaces the user's lists, which the precedence below records |
| `permissions` | none in files (tool policies Ask First, Automatic and Excluded are stored locally per user, file **unconfirmed**; the command-line agent's permissions file is **unconfirmed**). Autonomy is `unknown`, mode `tool_policy_state: not-in-files` |

### Precedence

| Subject | Order |
|---|---|
| config | `~/.continue/config.yaml` is the user's config; blocks in the workspace's `.continue/` folders are added to it; a workspace `.continuerc.json` merges into or replaces the older JSON config by `mergeBehavior` |
| secrets | `<workspace>/.env`, `<workspace>/.continue/.env`, `~/.continue/.env`, then the process environment |
| servers of the same name | all recorded, the loosest wins |

### What is secret

`apiKey` (models, data), `env` (models, servers), `requestOptions.headers`,
`requestOptions.clientCertificate`, every value in the `.env` files. A
`${{ secrets.X }}` or `${{ inputs.X }}` value is a reference.

### Mapping and rules

`Agent` `continue`; contexts user and project; `McpServer`; `Credential`;
`Hook` only for `config.ts`. Rules: `MS-001`/`MS-002` through the servers
(built-in tools are unknown: `unknown-tools` is on for the agent, since the
tool list is not in files), `MS-010` to `MS-012`, `MS-020` to `MS-023`, `MS-033`
(a project block that adds a server the user has not), `MS-060` to `MS-062`,
`MS-051`.

### Refusals and hazards

- `uses: file://...` and hub slugs are never opened or fetched.
- YAML anchors and aliases are capped at 1,000; a config that expands past the
  node limit is refused whole.
- `config.ts` and any TypeScript or JavaScript block are never interpreted.
- A `.env` file is read for key names only; a value is never stored, a name that
  looks like a secret is listed, and a file that is readable by other users
  gives `MS-011`.
- `data[].destination` hosts are shown, not judged.
- Prompts (`.continue/prompts`) are model-run instructions that a person
  invokes; they are not collected in this release (listed in [Not
  collected](#not-collected)).

### Fixtures and tests

`testdata/fixtures/continue/<version>/`: a `config.yaml` layout, a block
layout, the older `config.json` layout, and a flat variant. Tests: the shared
list plus `TestUsesBlocksAreReferencesNotOpened`, `TestEnvFilesNamesOnly`,
`TestSecretsReferenceFormsAreNotSecrets`, `TestRequestOptionsHeadersAreSecret`,
`TestConfigTsIsAHookNotParsed`, `TestMergeBehaviorOverwriteIsRecorded`,
`TestDataDestinationNamedNotCopied`, `FuzzCollectContinue`.

## Goose

Goose is an open-source agent with a command-line and a desktop app. Product pages: the `goose` repository
documentation **[d]**.

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `goose/config` | macOS, Linux | home | `.config/goose/config.yaml` | user | yaml | config |
| `goose/config` | Windows | home | `AppData/Roaming/Block/goose/config/config.yaml` | user | yaml | config |
| `goose/permission` | macOS, Linux | home | `.config/goose/permission.yaml` | user | yaml | config |
| `goose/permission` | Windows | home | `AppData/Roaming/Block/goose/config/permission.yaml` | user | yaml | config |
| `goose/secrets` | macOS, Linux | home | `.config/goose/secrets.yaml` | user | yaml | config, credential |
| `goose/secrets` | Windows | home | `AppData/Roaming/Block/goose/config/secrets.yaml` | user | yaml | config, credential |
| `goose/hints` | macOS, Linux | home | `.config/goose/.goosehints` | user | text | instructions |
| `goose/hints` | Windows | home | `AppData/Roaming/Block/goose/config/.goosehints` | user | text | instructions |
| `goose/hints` | all | project | `.goosehints` | project | text | instructions |
| `goose/skill` | all | home | `.agents/skills/*/SKILL.md` | user | front-matter | instructions |
| `goose/skill` | all | project | `.agents/skills/*/SKILL.md` | project | front-matter | instructions |
| `goose/plugin` | all | home | `.agents/plugins/*/plugin.json`, `.agents/plugins/*/hooks/hooks.json` | user | json5 | config |
| `goose/plugin` | all | project | `.agents/plugins/*/plugin.json`, `.agents/plugins/*/hooks/hooks.json` | project | json5 | config |

Marks: the `config.yaml` paths and keys, the hints files, the skill and plugin
folders and the hooks shape are **[d]**. The format of `permission.yaml` is
**unconfirmed**: the product page names the three levels (always allow, ask
before, never allow) but not the file layout, so the reader takes member names
that look like a tool and one of those three levels and records what it
understands; anything else is named only (`unknown-permission-shape`). The
Windows hints path is derived from the config folder and is **unconfirmed**.
`GOOSE_PATH_ROOT` moves everything; `GOOSE_DISABLE_KEYRING` turns the system
keychain off, in which case `secrets.yaml` holds provider keys in plain text;
neither variable is readable for other users, so a `secrets.yaml` that exists is
treated as plaintext and given `MS-011`'s file check; `.claude/skills/` is read
by Goose too and is collected by the Claude collector (readers table).

### Fields and records

`config.yaml` root keys:

| Key | Use |
|---|---|
| `GOOSE_MODE` | mode `permission_mode`: `auto` is autonomous (approve-everything), `approve` asks every tool call, `smart_approve` asks only for risky calls, legacy `chat` reads as `approve`. The product's default is `auto` **[d]**, so an unset key on a host with a config reads as `auto`; the collector does not know that the key was removed by hand and says only that the value is the default (mode `permission_mode_source: default`) |
| `GOOSE_PROVIDER`, `GOOSE_MODEL` | evidence |
| `GOOSE_MAX_TURNS`, `GOOSE_SEARCH_PATHS`, `GOOSE_RECIPE_GITHUB_REPO` | not stored; a recipe repository is evidence (host only) |
| `SECURITY_PROMPT_ENABLED`, `SECURITY_PROMPT_CLASSIFIER_ENDPOINT`, `SECURITY_PROMPT_CLASSIFIER_TOKEN` | the token is a secret; `SECURITY_PROMPT_ENABLED: false` is a context note |
| slash command entries with `recipe_path` | references to other files; recorded, never opened |
| `extensions.<key>` | one `McpServer` (stdio, remote) or a built-in; see below |

Extension entries:

| Member | Record |
|---|---|
| `type` | `stdio`, `streamable_http`, `builtin`, `platform`; a `type: sse` is read as an sse server and noted (the product does not support it); an unknown `type` is `unknown` |
| `name`, `enabled`, `bundled`, `timeout` | name; `enabled: false` is `enabled: false`; `bundled` extensions are the product's own: `McpServer` with package `bundled`, no pin rule |
| `available_tools` | the tools the extension exposes; narrowing evidence only, the loosest reading ignores it |
| `cmd`, `args`, `envs`, `env_keys` | stdio server; `envs` is a literal map (credentials by location); `env_keys` lists names whose values are fetched from the secrets store: a reference |
| `uri`, `headers`, `envs`, `env_keys` | remote server; `headers` credentials by location |

`permission.yaml`: each entry that names a tool and a level becomes a
`Permission` record (`always_allow` allow, `ask_before` ask, `never_allow`
deny). An allow on a shell or developer tool is `MS-031`. The level names above
are the reader's guess at the layout and are **unconfirmed**.

`secrets.yaml` (credential entry): key names and permission bits only; a key
name that matches a known provider variable (`OPENAI_API_KEY`,
`ANTHROPIC_API_KEY`, `GOOGLE_API_KEY` and similar) is recorded as a credential
of place `file`; the value is never read into a record.

Hooks and plugins: a plugin folder `plugin.json` names the plugin; its
`hooks/hooks.json` has the shape `{"hooks": {"<Event>": [{"hooks": [{"type":
"command", "command": "..."}]}]}}`. Each handler gives a `Hook`; `${PLUGIN_ROOT}`
in a command is a reference to the plugin's own folder. A plugin may also carry
skills and MCP files inside its folder; those are not read in this release (a
note `plugin-contents-not-read` gives the count of plugin folders).

Hints and skills: `.goosehints` and `AGENTS.md` are instruction files (the
product's `CONTEXT_FILE_NAMES` defaults to both and an environment variable can
add more, so a hints file that another name adds is not seen); skills follow the
shared skill rule.

`GOOSE_ALLOWLIST` (extension install link allow list) is an environment value
and is not read.

### Precedence

| Subject | Order |
|---|---|
| config | one user file; environment variables override file keys (not readable) |
| hints | the global hints file, then the project's, nested folders loaded lazily |
| permissions | per tool, by `permission.yaml`, under the global mode |
| plugins, skills | user and project folders both apply |

### What is secret

`secrets.yaml` (all values); `envs` and `headers` maps; `SECURITY_PROMPT_CLASSIFIER_TOKEN`.
Provider keys are not in `config.yaml`.

### Mapping and rules

`Agent` `goose`; contexts user and project; `McpServer`; `Permission`; `Hook`;
`Skill`; `Credential`. Rules: `MS-001`/`MS-002` (the catalogue entry's classes:
the `developer` extension gives execute-code and write-data, the
`computercontroller` extension gives ingest-untrusted and communicate-out,
`memory` gives persist; extension names are **[d]**, tool names inside them are
**unconfirmed**), `MS-010` to `MS-012`, `MS-020` to `MS-023`, `MS-030`
(`auto`), `MS-031`, `MS-050`, `MS-051`, `MS-060` to `MS-062`. There is no
operating-system sandbox in the product **[d]**; the sandbox reading is `none`.

The `.agents` folders are shared with other editors, so a skill or plugin file
there does not show that Goose is installed; a skill is still listed for the
other editors that read it. The collection scripts take the names of
`secrets.yaml` from the top-level lines of the map.

### Refusals and hazards

- `secrets.yaml` and `permission.yaml` values are never stored.
- `recipe_path` and `${PLUGIN_ROOT}` references are not followed.
- A config whose `extensions` is a list instead of a map is read element by
  element with a `wrong-kind` note.
- A key that is a secret (a token as a map key under `envs`) is redacted at the
  source.
- A project cannot set `GOOSE_MODE`: there is no project config file. A
  project `.goosehints` can only add text, which goes to the scanners.

### Fixtures and tests

`testdata/fixtures/goose/<version>/`: a desktop layout, a command-line layout
with a keyring-off `secrets.yaml`, and a flat variant. Tests: the shared list
plus `TestGooseModeDefaultIsAuto`, `TestSecretsYamlNamesOnly`,
`TestEnvKeysAreReferences`, `TestSseTypeIsNotSilentlyDropped`,
`TestPluginHooksRecorded`, `TestRecipePathIsNotOpened`,
`TestPermissionShapeUnknownIsNamed`, `FuzzCollectGoose`.

## Zed

Zed is a code editor with a built-in agent (the Zed Agent), a Model Context
Protocol client and an Agent Client Protocol host for outside agents. Product
pages: the `zed-industries/zed` documentation **[d]**.

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `zed/settings` | macOS, Linux | home | `.config/zed/settings.json` | user | json5 | config |
| `zed/settings` | Windows | home | `AppData/Roaming/Zed/settings.json` | user | json5 | config |
| `zed/settings` | all | project | `.zed/settings.json`, `*/.zed/settings.json`, `*/*/.zed/settings.json` | project | json5 | config |
| `zed/instructions` | macOS, Linux | home | `.config/zed/AGENTS.md` | user | text | instructions |
| `zed/instructions` | Windows | home | `AppData/Roaming/Zed/AGENTS.md` | user | text | instructions |
| `zed/instructions` | all | project | `.rules` | project | text | instructions |

The skills of `.agents/skills/` have no entry of their own: the allowlist names
a path once, so they are collected under `goose/skill` and copied to Zed when
the bundle shows it.

An older layout writes `command` as an object holding `path`, `args` and `env`;
it is read as those members (unconfirmed on a real install). What agent profiles
turn on is the evidence mode `agent_profiles`. A tool default of `deny` or
`confirm`, and a deny or confirm pattern that matches everything, is not counted
when a repeated member has a reading without it.

Marks: the file locations, JSON-with-comments format and `.zed/settings.json` in
sub-folders are **[d]**. `$XDG_CONFIG_HOME` is honoured by the product on Linux;
the collector reads the default and notes a host with another value (`MS-900`).
Zed's rule files other than `.rules` are the shared instruction files (readers
table). Zed uses the first file that matches, in the order `.rules`,
`.cursorrules`, `.windsurfrules`, `.clinerules`, `.github/copilot-instructions.md`,
`AGENT.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` **[d]**; Muster scans all of
them and does not choose, because the first match depends on a file that may
change between collection and use: a context with every candidate is the
riskier reading.

### Fields and records

| Member | Record |
|---|---|
| `context_servers.<name>`: `command`, `args`, `env` (stdio); `url`, `headers` (remote; OAuth is used when there is no `Authorization` header, so a remote server without that header is auth `oauth`, not `none`) | `McpServer`. A server provided by an extension is named by its extension id (shape **unconfirmed**): it is recorded as a server with transport `unknown` and the extension id as the package |
| `agent.tool_permissions.default` | mode `tool_permission_default`: `confirm` (the product's default), `allow` or `deny`. `allow` is approve-everything (`MS-030`). The product asks for confirmation by default, but does not ask for edits inside the project |
| `agent.tool_permissions.tools.<tool>` with `default`, `always_allow`, `always_deny`, `always_confirm` | for each tool (`terminal`, `edit_file`, `write_file`, `delete_path`, `move_path`, `copy_path`, `create_directory`, `fetch`, `search_web`, `skill`, and MCP tools as `mcp:<server>:<tool>`): a per-tool `default` is a `Permission` with decision allow, ask or deny; each entry of the lists is a `Permission` with the pattern |
| `agent.always_allow_tool_actions` (before the permissions object) | `true` is read as `tool_permission_default: allow` |
| `agent.profiles.<id>` (`tools`, `enable_all_context_servers`, `context_servers.<server>.tools`) | the tools an agent profile turns on; `enable_all_context_servers: true` is a note that every server is on; no Permission |
| `agent.sandbox_permissions`: `network_hosts`, `allow_all_hosts`, `write_paths`, `allow_fs_write_all`, `allow_unsandboxed` | evidence mode `editor_sandbox` and one `editor_sandbox_openings` line per opening; `allow_unsandboxed: true` reads as sandbox `off`; the default state of the sandbox is **unconfirmed** on the vendor pages, so an absent object reads as `unknown`. The sandbox applies only to the Zed Agent's terminal and fetch **[d]** |
| `agent_servers.<id>` | see [Agent servers (ACP)](#agent-servers-acp) |
| `language_models.<provider>.api_url` | evidence `model_endpoints` (host only) |
| `session.trust_all_worktrees` | evidence mode `trust_all_worktrees` |
| `auto_install_extensions` | evidence mode `extensions` (ids) |

A tool pattern is a regular expression of the Rust `regex` syntax with a
`case_sensitive` flag. The collector does not run a pattern against any
content. A pattern is classified as match-all by shape (`.*`, `^.*$`, `.+`,
`(?s).*`, an empty pattern with a flag set) and by two probe strings checked
with the Go `regexp` package (RE2, linear time), at most 4 KiB per pattern.
A pattern that does not compile is read as match-all. A deny or confirm pattern
takes a tool away only when its shape matches every input, lines and the empty
one included: an empty pattern, `.*`, `^.*`, `.*$` or `(?s).*`. A rule shows a
character it cannot hold, such as a hidden one or a bracket in a name, as
U+FFFD; a rule with that mark can allow and never refuses. Only an allow pattern for
a command interpreter or a network tool, or a match-all allow, is `MS-031`.
Precedence inside a tool: built-in hard rules, then `always_deny`, then
`always_confirm`, then `always_allow`, then the tool's `default`, then the
global `default` **[d]**. This holds since the permissions object was added;
before that only the boolean existed.

### Precedence

| Subject | Order |
|---|---|
| settings | built-in defaults, then user, then project (merged) |
| project settings | the product restricts a project file to editor-behaviour keys; whether `agent.*` and `context_servers` are honoured from a project is **unconfirmed** (the trust page says project settings can define servers once the folder is trusted). The collector reads them as applied and notes it, since a settings file that is not honoured is harmless and one that is honoured is the risk |
| trust | a new folder starts in Restricted Mode: project settings, tasks, language servers and servers are not applied until trusted; the trust state is not in a readable file, so project servers are read as applied |
| instructions | project over personal; the first matching file wins in the product |
| permissions | within a tool: the order above; a project `default: allow` is not narrowed by the user's `default: confirm`, since the merge takes the project value |

### What is secret

`env` and `headers` maps; every `api_key` member; the remote server's
`Authorization` header. Provider keys are in the OS keychain or environment
variables, not in files.

### Mapping and rules

`Agent` `zed` (`coding-agent`); contexts user and project; `McpServer`;
`Permission`; `Skill`; `Credential`. Rules: `MS-001`/`MS-002` (the catalogue
entry: `terminal` execute-code; `edit_file`, `write_file`, `delete_path`,
`move_path`, `copy_path`, `create_directory` write-data; the read, list, grep and
diagnostics tools read-private-data; `fetch` and `search_web` ingest-untrusted
and communicate-out; `skill` loads instructions), `MS-010` to `MS-012`,
`MS-020` to `MS-023`, `MS-024` (`mcp:<server>:*`), `MS-025` (a tool allow of the
form `mcp:<server>:<tool>`), `MS-030` (`default: allow`), `MS-031`, `MS-033`
(project `.zed/settings.json` loosening), `MS-060` to `MS-062`.

### Refusals and hazards

- A pattern is never evaluated against content; there is no catastrophic
  backtracking since only RE2 is used on short probe strings.
- `agent_servers` entries run commands; they are agents, not servers.
- A project settings file of 2 MiB or more is refused; one that is not an
  object is refused whole.
- A comment, trailing comma or unknown key is tolerated (JSON with comments);
  duplicate keys read both values and keep the looser.
- Extensions are installed from Zed's own registry; the list in
  `auto_install_extensions` is recorded.

### Fixtures and tests

`testdata/fixtures/zed/<version>/`: a layout from before the permissions object
(`always_allow_tool_actions`), a layout with the permissions object, a project
file, and a flat variant. Tests: the shared list plus
`TestLegacyAllowBooleanIsDefaultAllow`, `TestMatchAllPatternShapes`,
`TestPatternIsNeverRunOnContent`, `TestPatternThatDoesNotCompileIsMatchAll`,
`TestRemoteServerWithoutAuthHeaderIsOAuth`, `TestProjectSettingsLoosenAreNoted`,
`TestFirstMatchInstructionAllCandidatesKept`, `FuzzCollectZed`.

## JetBrains AI Assistant

The AI Assistant runs inside the JetBrains IDEs and can start outside agents
through the Agent Client Protocol. Product pages: the JetBrains AI Assistant
documentation **[d]**.

### What is collected and what is not

The assistant's own MCP servers are configured in
Settings, Tools, AI Assistant, Model Context Protocol, as JSON with an
`mcpServers` member and a choice of global or project level. **The file where
these settings are stored is not documented, so the path and format are
unconfirmed**; the IDE keeps its settings under a per-product, per-version
folder (`~/Library/Application Support/JetBrains/<product><version>` on macOS,
`~/.config/JetBrains/<product><version>` on Linux, `%APPDATA%\JetBrains\<product><version>`
on Windows), probably as XML under `options/` (unconfirmed). Muster has no general XML
reader (only the property-list one) and no allowlist entry for these files. The first release of the collector therefore
does not read the assistant's MCP servers; it says so for every host that has
the assistant (note `jetbrains-mcp-not-read`, count of product folders) and does
not count the agent as having no servers. A later release can add a reader once
a real install gives the file and its shape.

To know that a host has the assistant, two files are collected by name, mode and
size only, like a credential file, and are never opened: the plugin's
`lib/ml-llm.jar` and `options/llm.mcpServers.xml` in an IDE's config folder
(kind `jetbrains/product`). Both names are unconfirmed; a wrong one costs
nothing but the detection. An assistant bundled in the IDE's own installation,
with no MCP server ever configured, is not detected.

### Files and allowlist entries

| Kind | os | root | path | scope | format | read |
|---|---|---|---|---|---|---|
| `jetbrains/acp` | all | home | `.jetbrains/acp.json` | user | json5 | config |
| `jetbrains/rules` | all | project | `.aiassistant/rules/*.md`, `.aiassistant/rules/*/*.md` | project | front-matter | instructions |
| `jetbrains/rules` | all | project | `.junie/guidelines.md` | project | text | instructions |
| `jetbrains/product` | macOS | home | `Library/Application Support/JetBrains/*/options/llm.mcpServers.xml`, `.../*/plugins/ml-llm/lib/ml-llm.jar` | user | text | name only |
| `jetbrains/product` | Linux | home | `.config/JetBrains/*/options/llm.mcpServers.xml`, `.local/share/JetBrains/*/ml-llm/lib/ml-llm.jar` | user | text | name only |
| `jetbrains/product` | Windows | home | `AppData/Roaming/JetBrains/*/options/llm.mcpServers.xml`, `.../*/plugins/ml-llm/lib/ml-llm.jar` | user | text | name only |

Marks: `~/.jetbrains/acp.json`, `.aiassistant/rules` and the rule types are
**[d]**; the Junie guidelines path is **[d]** as a legacy file, and Junie's MCP
files are **unconfirmed** and out of scope. `AGENTS.md` and `CLAUDE.md` are
shared files. The assistant is found by its folders under the per-OS IDE
configuration folder (or the plugin folder), and the agent exists when any of
them is in the bundle; the `acp.json` file alone makes an agent for the outside
agents (see [Agent servers (ACP)](#agent-servers-acp)).

### Fields and records

| Member | Record |
|---|---|
| `default_mcp_settings.use_custom_mcp`, `use_idea_mcp`, `idea_mcp_allowed_tools` | modes `acp_custom_mcp` and `acp_idea_mcp`; `use_idea_mcp: true` hands the IDE's own MCP server to the outside agents. The IDE's server can run terminal commands and run configurations; with its "brave mode" switch (settings of the IDE, not in files) it does so without confirmation. `idea_mcp_allowed_tools` becomes `Permission` allow entries `mcp__idea__<tool>` (`MS-025`); an absent list with `use_idea_mcp: true` is every tool |
| `agent_servers.<name>` | see below |
| rule files | rule type is front matter or a UI setting **unconfirmed**: `Always`, `Manually`, `By model decision`, `By file patterns`, `Off` are the vendor's names; every file is recorded as available, the loosest reading is "always" |

Brave mode and "Auto-configure" (which writes the IDE's MCP server into other
clients' project config files) are IDE settings in XML and are not read. Muster
collects the files that auto-configure writes through the collectors of the
tools that own them (`.mcp.json`, `.cursor/mcp.json` and the others), so the
server shows up there.

### Precedence, secrets, mapping and rules

Rules: project rules add to user rules; there is no managed layer in files
(administration is server-side, in JetBrains' IDE services). Secret: `env`
under each agent server; `API_KEY` style values are `env-literal`. Records:
`Agent` `jetbrains-ai` (`coding-agent`) with a project context for the rules;
`Permission`; `Credential`. Rules: `MS-010`, `MS-012`, `MS-024`, `MS-025`,
`MS-030` (not available: the mode is `unknown`), `MS-060` to `MS-062` for rules.

### Refusals and fixtures

A custom agent's `command` is never run or resolved on disk; its text goes
through the usual command-line reader (package, pin, interpreter). Fixtures
`testdata/fixtures/jetbrains/<version>/`. Tests: the shared list plus
`TestIdeaMcpAllowListBecomesPermissions`, `TestNoXmlFileIsRead`,
`TestMcpNotReadIsSaidPerProductFolder`, `FuzzCollectJetBrains`.

## Agent servers (ACP)

Zed's `agent_servers` and JetBrains' `~/.jetbrains/acp.json` `agent_servers` both
configure an outside agent that the editor starts and talks to. Each entry has a
name, a `command`, `args` and an `env` map. These are agents the census would
otherwise not see.

| Member | Record |
|---|---|
| entry name | an `Agent` with tool `acp:<name>`, kind `coding-agent`, confidence `declared`, the host and OS user as the owner scope |
| `command`, `args` | evidence `acp_command` (the command text through the command-line reader; a package runner such as `npx` or `uvx` gives a package and a pin as for MCP servers, so `MS-020` and `MS-021` apply to the agent's own package) |
| `env` | credentials by location (a variable that holds an API key is `env-literal` or `env-reference`) |
| a Zed entry with `type: custom` or a registry entry | `type` and registry id are evidence |

The agent's own configuration (for example the Claude Code files an ACP adapter
reads) is collected by the collector of that tool, which already exists for
Claude Code and others; no record is merged by name alone. An ACP agent that
has no tool of its own in the catalogue has `unknown-tools` on.

The entry name comes from a file, so the tool is `acp:<name>` only while the
name is plain letters, digits, `-`, `_` and `.` and at most 64 long; otherwise
the other characters become `_` and a digest of the name is added. The agent's ID
also holds the editor, so two editors' entries are two agents. A project file's
entry is kept only when its own editor is shown. The launch with its package
and pin is the mode `acp_launch`, which `MS-020` and `MS-021` read.

## New and extended rules

New rules take the unused numbers next to their family; each needs a standards
label, a score, a line in `fixes.json` and `plain.json`, and a positive and a
negative fixture.

### MS-025: pre-approved tools of an MCP server

- **Condition.** An MCP server of a seven-editor agent has a pre-approved tool
  list (Cline `autoApprove`, Roo Code `alwaysAllow`, JetBrains
  `idea_mcp_allowed_tools`, Zed's `mcp:<server>:<tool>` allow entries and the
  Windsurf `permissions.allow` entries of the form `mcp__<server>__<tool>`), and
  the server is not in the catalogue as read-only, or the tool named is not
  listed as read-only for the server in the catalogue, or the list is wider
  than the 1,000 tools the collector reads.
- **Severity.** Medium. High when the server's capability classes include
  execute-code, write-data or communicate-out and the list is `*` or is over
  the limit.
- **Evidence.** The server, the layer, and the count of pre-approved tools (not
  the tool names beyond the first five, which are short strings and go through
  `safeout`).
- **Labels.** The same labels as `MS-024` and `MS-031` (`ASI02`,
  `AML.T0053`); the score follows `MS-031`'s medium row.
- **Positive fixtures.** A Cline server with an `autoApprove` of an unknown
  tool; a Roo `alwaysAllow` `["*"]`; a Zed `mcp:db:run_query` allow.
- **Negative fixtures.** An empty list; a list of catalogued read-only tools; a
  deny entry; a disabled server.
- **Scope.** The rule runs for the seven editors only, so the existing golden
  results of the other tools do not change.

### MS-064: extension gallery redirected

- **Condition.** A setting in the user or project layer sets the extension
  gallery's service or item URL (`extensions.gallery.serviceUrl`,
  `extensions.gallery.itemUrl` in the VS Code family, `devin.marketplaceExtensionGalleryServiceURL`
  and `devin.marketplaceExtensionGalleryItemURL` in Windsurf) to a host that is
  neither the vendor's default nor a host on the `skill_sources_allowed` list of
  the policy.
- **Severity.** Medium.
- **Evidence.** The setting name, the host (not the URL), the layer.
- **Why only user and project.** A value from the managed layer
  (`/etc/vscode/policy.json` `ExtensionGalleryServiceUrl`, the registry
  policy, the configuration profile, or a team setting) is the organization's
  choice and is recorded as evidence but does not fire the rule.
- **Labels.** `ASI04` and `AML.T0010` as the supply-chain rules; the score
  follows `MS-021`.
- **Positive fixtures.** A user setting to a host that is not on the list; a
  project setting. **Negative fixtures.** The default host; a listed host; a
  managed value.
- **Applies to** the `vscode`, `cursor` (if the same setting appears in its
  user settings) and `windsurf` collectors.

### Extensions to existing rules

| Rule | Extension |
|---|---|
| `MS-024` | a server-wide allow (`mcp__<server>__*`, `mcp__*`, `mcp:<server>:*`) and Zed's per-server default allow |
| `MS-030` | each editor's approve-everything mode: Windsurf `dangerous` or `local_tools_bypass_permissions: true`; Zed `tool_permissions.default: allow`; Goose `GOOSE_MODE: auto` (also when unset) |
| `MS-031` | allow-all patterns: Windsurf `Exec` allowed with no specifier or `*`, `Fetch(*)`, `mcp__*`; Roo `roo-cline.allowedCommands` containing `*` or an interpreter or network prefix; Zed an allow pattern that matches all, or one for an interpreter; Goose an always-allow on the shell tool |
| `MS-033` | a project or local layer that loosens: `.zed/settings.json`, `.devin/config.json`, `.devin/mcp_config.json`, `.roo/mcp.json`, a Continue block, each read with the layer rank of the product |
| `MS-050`, `MS-051` | Windsurf hooks, Cline hook and plugin files, Goose plugin hooks and Continue's `config.ts` as hooks that run commands |
| `MS-060` to `MS-062` | the new rule, workflow, skill and hint kinds |
| `MS-010` to `MS-012`, `MS-020` to `MS-023` | the new credential places and servers; provider key files use place `file`, so `MS-011` applies and `MS-010` does not |

The catalogue gets an entry for each editor (`tools` list: names, classes,
whether the tool asks by default) and `model_endpoints`, `data_destinations`,
`extension_gallery`, `read_config_from`, `editor_sandbox`,
`editor_sandbox_openings`, `tool_permission_default`, `trust_all_worktrees` and
`approval_state` are added to the evidence modes in [analysis.md](analysis.md).
Model endpoints and data destinations are shown but no rule reads them in this
release.

## Catalogue entries

| Product | Built-in tools and classes | Asks by default |
|---|---|---|
| Windsurf (Devin) | `Exec`: execute-code; `Read`: read-private-data; `Write`: write-data; `Fetch`: ingest-untrusted, communicate-out; `BrowserTab`: ingest-untrusted, communicate-out; `Computer`: unconfirmed, read as `unknown-tools` | yes in `normal`; accept-edits and smart relax it |
| Cline | read files, list and search: read-private-data; edit: write-data; commands: execute-code; browser: ingest-untrusted, communicate-out | by app toggles |
| Roo Code | as Cline, plus subtasks | by app toggles |
| Continue | not in files | by tool policy |
| Goose | `developer` extension: execute-code, write-data; `computercontroller`: ingest-untrusted, communicate-out; `memory`: persist | by `GOOSE_MODE` |
| Zed | as in the Zed section | `confirm` |
| JetBrains | not in files | by IDE settings |

Class mappings that are not on vendor pages are **unconfirmed** and checked on a
real session before the entry ships; an unknown tool is `unknown-tools`.

## Security properties and their tests

These run for every editor. Each rule has a positive and a negative fixture per
editor that evaluates it, and a planted mistake in each condition must make a
test fail. Fixtures are written by hand from the documented shapes, hold no real
data, build every secret-shaped value at run time, and are committed (a global
ignore can hide `.claude/settings.local.json`, so the tests run in a fresh
clone).

| Property | Test |
|---|---|
| a secret in an unread member or map key is nowhere under `MUSTER_HOME` or in output | `TestSecretAsMapKey`, `TestSecretInUnknownPlace` |
| unknown members are named, not copied | `TestUnknownKeysAreNamedNotCopied` |
| every limit reports itself with a count | `TestLimitsAreSaid`, `TestManyServersAreCounted` |
| a bad file is refused, not lost | `TestBadFileIsRefusedNotLost` |
| a value of the wrong kind never hides an element | `TestWrongKindKeepsElement` per editor |
| lists and patterns are not quadratic | `TestHugeListsAreNotQuadratic`, `TestPatternIsNeverRunOnContent` |
| a server named twice takes the looser switches | `TestAServerNamedTwiceTakesTheLooserSwitches` |
| long values are not copied | `TestLongValuesAreNotCopied` |
| a reference to another file is recorded and not opened | `TestFileReferenceIsNotOpened`, `TestUsesBlocksAreReferencesNotOpened`, `TestAutoImportPathIsNotOpened`, `TestRecipePathIsNotOpened` |
| a link or a path outside the folder is not followed | the shared walker tests, with a fixture per allowlist pattern that has `*` |
| a file larger than the limit is refused and counted | `TestOversizeRefused` per kind |
| a file that is not a regular file is skipped | the shared walker tests |
| hostile JSON, JSON5, YAML and TOML stay bounded | `FuzzCollect<Tool>` and `TestHostileConfigBounded` |
| credential files give names and permissions only | `TestProvidersJSONNeverReadForValues`, `TestEnvFilesNamesOnly`, `TestSecretsYamlNamesOnly` |
| the secret key names of this page are redacted | `TestOauthClientSecretRedacted` and a table test over every key named here |
| one tenant's data never reaches another's output | the shared tenant isolation test, run with an editor fixture |
| bundle order never decides a conflict | `TestOrderIndependent` per editor |
| strings from files go out only through `safeout` | the shared output escaping test with hostile names |
| a context without an agent is dropped with a note | `TestContextWithoutAgentDropped` |
| the collectors open no network connection and start no process | `internal/archtest` |
| the collection scripts list exactly the allowlist paths | `TestScriptsMatchAllowlist` after `go generate ./scripts` |
| the schemas still validate | the repository's schema checks |

The collection script and bundle allowlist entries are the tables above. New
entries with `*` are limited to one name per `*`. The script must not follow
links and must skip a file over 2 MiB (or take 64 KiB of an instruction file) as
for the existing tools.

## Not collected

| Item | Why |
|---|---|
| Windsurf team and organization settings; Cline enterprise remote configuration; JetBrains administration | server-side; not in files |
| Cline and Roo Code auto-approve toggles; Windsurf Restricted Mode; Zed worktree trust; Continue tool policies; JetBrains brave mode | app state, keychain or database; Muster reads none of them |
| the JetBrains assistant's MCP settings | file unconfirmed and XML; no reader |
| Continue prompts, `docs`, and hub block bodies | not agent configuration or not on disk |
| Goose plugin contents other than hooks; recipes | not opened; `recipe_path` is a reference |
| plugin and hook scripts as code | read as text only; never run or interpreted |
| other tools' files that an editor imports (`read_config_from`, Goose reading `.claude/skills`) | read by the collector of that tool |
| language-model provider keys in keychains and secret storage | not files |
| the legacy Cascade command lists and autonomy levels | key names unconfirmed; named in the context so a real install settles them |
| editor extension lists other than `auto_install_extensions` | the `vscode` collector owns extension folders |

## Build sessions

The groundwork must be done first; the four sessions after it touch different
packages and can run in parallel. The groundwork changes shared code (the
reference reader, redaction, the catalogue, analysis), so it is one session.

| Session | Builds | Touches |
|---|---|---|
| groundwork | `${file:...}` and `${{ inputs.X }}` in the reference reader; `oauthclientsecret` in the exact key names; the instruction readers table and the new instruction kinds; the new evidence modes and the `rank` of a permission; `MS-025` and `MS-064` with their labels, scores, fixes and plain text; extensions to `MS-024`, `MS-030`, `MS-031`, `MS-033`; catalogue entries; archtest layer rows | `internal/collect/mcpconf`, `internal/catalog`, `internal/analyze`, `internal/model` |
| Windsurf | the `windsurf` collector and the `windsurf/settings` extension gallery keys | `internal/collect/windsurf`, the `vscode` gallery keys |
| Cline and Roo Code | the `cline` and `roo` collectors and the `roo-cline.*` hand-over from the `vscode` collector | `internal/collect/cline`, `internal/collect/roo`, `internal/collect/vscode` |
| Continue and Goose | the `continuedev` and `goose` collectors | `internal/collect/continuedev`, `internal/collect/goose` |
| Zed and JetBrains | the `zed` and `jetbrains` collectors and the ACP agent reader both use | `internal/collect/zed`, `internal/collect/jetbrains` |

Each session: fixtures per version with `SOURCE.md`, the tests in its section,
the shared properties above, a fuzz target, the allowlist entries and the
regenerated scripts, and the review-findings checklist other collectors
followed. A session that finds an unconfirmed item settled by a real install
updates its section and removes the mark.
