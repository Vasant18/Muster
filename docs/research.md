# Muster — research notes

What these notes are: the evidence behind `DESIGN.md`. They list where each agent
tool keeps its configuration, how an organisation can export its SaaS and
identity inventory offline, what network logs can show, which CI patterns put an
agent next to secrets, and what other tools already do.

Research date: 2026-12-25. Sources are web search summaries and pages, plus a
read-only look at the structure of the author's own agent tool directories
(field names only, no values).

## How far to trust this

- The official Claude Code documentation host was not reachable from the
  research session (connection error). Claude Code facts come from search
  summaries of the official pages, third-party guides and local structure.
  Each item is marked **verified locally**, **docs summary** or **third party**.
- Vendor pages and "best tools" lists are marketing grade. They are used only
  for what a product claims to discover, never for numbers.
- Config formats change fast. The collectors treat every format as "best
  effort, versioned": an unknown key is kept and reported, never an error that
  stops the scan.
- Muster must work from the formats, not from this document. Part of the
  evaluation is a corpus of real-format fixtures (see `DESIGN.md`).

---

## 1. Agent tool configuration and state

### 1.1 Common shape

Most tools keep MCP servers in a JSON object. The names differ:

| Key | Used by |
|---|---|
| `mcpServers` | Claude Code, Claude Desktop, Cursor, Windsurf, Gemini CLI, Cline, Roo, JetBrains Junie, Copilot (new files) |
| `servers` (+ `inputs`) | VS Code legacy `mcp.json` |
| `context_servers` | Zed |
| `[mcp_servers.<name>]` TOML table | Codex CLI |
| `mcpServers` list in YAML | Continue |
| `extensions` with `cmd` | Goose |

A server entry is one of two kinds:

- **local (stdio):** `command`, `args`, `env`, sometimes `cwd`, `envFile`;
- **remote:** `url` (or `serverUrl`, `httpUrl`), `type` (`http`, `sse`, `ws`),
  `headers`, sometimes an `oauth` block.

Variable expansion exists in several tools (`${VAR}`, `${env:NAME}`,
`${input:id}`, `${workspaceFolder}`). A value that is a variable reference is
not a secret in the file; a literal value in `env` or `headers` may be.

### 1.2 Per tool

**Claude Code** (docs summary, verified locally for the keys listed)

- Settings: user `~/.claude/settings.json`; project `.claude/settings.json`;
  local `.claude/settings.local.json`. Managed policy `managed-settings.json`
  in `/Library/Application Support/ClaudeCode/` (macOS), `/etc/claude-code/`
  (Linux, WSL), `C:\ProgramData\ClaudeCode\` (Windows). Precedence: managed,
  command-line flags, local, project, user.
- Verified-local top-level keys in user settings: `permissions`, `hooks`,
  `env`, `enabledPlugins`, `extraKnownMarketplaces`, `model`, `autoMode`,
  `skillOverrides`, `attribution`, `cleanupPeriodDays`.
- Permissions: `allow`, `ask`, `deny` arrays, evaluated deny, then ask, then
  allow; `permissions.defaultMode` is one of `default`, `acceptEdits`, `plan`,
  `auto`, `dontAsk`, `bypassPermissions`. Docs summary: `bypassPermissions` and
  `auto` are ignored when set in project or local settings. Admin keys include
  `disableBypassPermissionsMode` and `allowManagedPermissionRulesOnly`.
- MCP: project `.mcp.json` (`mcpServers`; stdio `command/args/env`, remote
  `type` + `url` + `headers`, `${VAR}` and `${VAR:-default}`, `oauth`,
  `alwaysLoad`). User and local scope servers live in `~/.claude.json`
  (verified locally: top-level `mcpServers`, plus a `projects` map whose
  entries carry their own `mcpServers`, `enabledMcpjsonServers`,
  `disabledMcpjsonServers`, `disabledMcpServers`, `allowedTools`,
  `hasTrustDialogAccepted`). A remote entry may carry a `headersHelper`
  (a command that prints headers) — a command Muster must record, never run.
  `mcpServers` is not valid inside `settings.json`.
- Managed MCP: `managed-mcp.json` next to the managed settings;
  `allowedMcpServers` / `deniedMcpServers` (entries by `serverUrl`,
  `serverCommand` or `serverName`), `allowManagedMcpServersOnly`,
  `enableAllProjectMcpServers`.
- Hooks: `hooks` key in settings; events such as `PreToolUse`, `PostToolUse`,
  `SessionStart`, `Stop`; matcher groups; handler types command, HTTP, MCP
  tool, prompt, agent; exit code 2 blocks; `disableAllHooks`.
- Skills: `~/.claude/skills/<name>/SKILL.md` and `.claude/skills/`; subagents
  `.claude/agents/*.md`; plugins with `.claude-plugin/plugin.json`,
  marketplaces, `enabledPlugins`.
- Credentials (third party, Atomic Agent and Netwrix write-ups, verified
  locally that the file exists): `~/.claude/.credentials.json` on Linux and
  Windows (a 0600 file); on macOS the login Keychain item
  `Claude Code-credentials`; `CLAUDE_CODE_OAUTH_TOKEN` from `claude
  setup-token`; `ANTHROPIC_API_KEY` outranks a stored login. **Muster records
  presence, location kind and file mode only.**
- Other state (verified locally, names only): `history.jsonl`, `projects/`
  (transcripts), `sessions/`, `plugins/`, `hooks/`, `skills/`,
  `mcp-needs-auth-cache.json`, `scheduled-tasks/`. Transcripts hold prompts
  and tool output and may hold secrets; Muster does not read them.

**Claude Desktop** (third party)

- macOS `~/Library/Application Support/Claude/claude_desktop_config.json`;
  Windows `%APPDATA%\Claude\claude_desktop_config.json`; Linux path is not
  confirmed (`~/.config/Claude/` is the likely one). `mcpServers` with
  `command/args/env`; newer versions keep `preferences` in the same file.
- Extensions are `.mcpb` (earlier `.dxt`) archives with a `manifest.json`;
  fields marked sensitive go to the OS Keychain or Credential Manager. The
  install directory was not confirmed.

**Cursor** (docs summary)

- `~/.cursor/mcp.json` and project `.cursor/mcp.json` (project wins);
  `mcpServers`; `command/args/env/envFile`, remote `url` + `headers`;
  `${env:NAME}`, `${userHome}`, `${workspaceFolder}`; an `auth` object for
  OAuth. Rules live in `.cursor/rules/` and the older `.cursorrules`
  (not verified in this research; treat as instruction files).
- Credentials: not confirmed. Cursor is an editor fork; its account token is
  in its application state database. Muster does not look there.

**VS Code / GitHub Copilot** (docs summary, in flux)

- Legacy `.vscode/mcp.json` and the user-profile `mcp.json`: top-level
  `servers` and `inputs` (`${input:id}` prompts for secrets).
- Newer Copilot harness reads `~/.copilot/mcp-config.json` and a workspace
  `.mcp.json` (`mcpServers`, `${NAME}`). Reported: the older files are
  deprecated and removed from February 2027.
- Verified locally: `~/.copilot/` holds `config.json`, `installed-plugins`,
  `session-state`. Copilot CLI keeps its GitHub login in the OS keychain with
  a plaintext fallback in `~/.copilot/config.json`; the legacy files are
  `~/.config/github-copilot/hosts.json` and `apps.json` (third party).
- Instruction files: `.github/copilot-instructions.md`, custom agents under
  `.github/agents/` (not verified in this research).

**Windsurf / Devin Desktop** (third party)

- `mcp_config.json` under `~/.codeium/windsurf/`; newer builds reportedly
  `~/.config/devin/mcp_config.json` and `%APPDATA%\devin\`. `serverUrl` or
  `url` plus `headers`. Verify before relying on the new path.

**Gemini CLI** (docs summary)

- `~/.gemini/settings.json`, `mcpServers.<name>` with `command` or `url`
  (SSE) or `httpUrl` (streamable HTTP), `args`, `env`, `cwd`, `timeout`,
  `headers`, `trust` (skips confirmations), `includeTools`, `excludeTools`.
- Credentials: `~/.gemini/oauth_creds.json`, `~/.gemini/.env`,
  `~/.gemini/gemini-credentials.json`; a project `.gemini/.env` travels with
  a clone (third party). Reported: Gemini CLI documentation says a successor
  product replaced it in June 2026; its tokens live in an application state
  database. Both layouts are treated as "may exist".
- Context file `GEMINI.md`.

**Codex CLI** (docs summary, verified locally for names)

- `~/.codex/config.toml`; project `.codex/config.toml` only when the project
  is trusted. `[mcp_servers.<name>]` with `command`, `args`, `env`, `url`,
  `enabled`, `enabled_tools`, `disabled_tools`,
  `default_tools_approval_mode`. Top-level `approval_policy` and
  `sandbox_mode` (`read-only`, `workspace-write`, `danger-full-access`).
- Instruction files `AGENTS.md`, `AGENTS.override.md`. Verified locally:
  `~/.codex/` has `config.toml`, `AGENTS.md`, `rules/`, `skills/`, `plugins/`,
  `sessions/`, `history.jsonl`, `mcp-oauth-locks/`.
- Credentials: `~/.codex/auth.json` by default
  (`cli_auth_credentials_store = "file"`), or the keyring; `OPENAI_API_KEY`
  is also read (third party).

**Others** (third party unless noted)

- Cline: `cline_mcp_settings.json` under the VS Code global storage of the
  `saoudrizwan.claude-dev` extension. Roo: `.roo/mcp.json` and a global
  `mcp_settings.json`. Continue: `~/.continue/config.yaml` and
  `.continue/mcpServers/*.yaml`. Goose: YAML `extensions`. Zed:
  `~/.config/zed/settings.json` `context_servers`. JetBrains Junie:
  `.junie/mcp/mcp.json` and `~/.junie/mcp/mcp.json`.
- OpenCode: `~/.local/share/opencode/auth.json`. Aider: keys in
  `~/.aider/oauth-keys.env` when the OpenRouter login is used.
- **OpenClaw** (docs summary, MIT, very large user base): JSON5 config
  `~/.openclaw/openclaw.json` (`OPENCLAW_CONFIG_PATH`, `OPENCLAW_STATE_DIR`
  move it); skills in `~/.openclaw/skills`, `<workspace>/skills`, bundled, and
  extra directories from `skills.load.extraDirs`; default workspace
  `~/.openclaw/workspace`; ClawHub installs skills into the workspace or
  `--global`; `security.installPolicy` can gate installs. The file stores API
  keys in plaintext unless a value is `env:NAME`; the `gateway` section holds
  bind address, port and sometimes an auth token (should bind `127.0.0.1`);
  channel config holds bot tokens. Skill-level `skills.entries.<key>.env` /
  `.apiKey` also exist. This is the closest thing to a "personal agent running
  all day with credentials" and the most important local agent after the
  coding tools.

### 1.3 Where secrets live (report presence only)

| Place | What Muster records |
|---|---|
| Literal value in `env` / `headers` / `apiKey` | the key name, "literal", a keyed hash prefix, never the value |
| `${VAR}` / `env:NAME` / `${input:id}` reference | the reference name, "by reference" |
| `*.env`, `.gemini/.env`, `envFile` target | file exists, mode, key names only |
| Auth files (`auth.json`, `oauth_creds.json`, `.credentials.json`, `hosts.json`) | exists, mode, owner, age, no content read beyond "is JSON with a token-shaped key" |
| OS keychain items | not read; presence is inferred from the tool and platform ("probably in Keychain") |
| `headersHelper`, `apiKeyHelper` | the command string is recorded, never run |

### 1.4 Agent frameworks in code (static recognition)

Install name versus import name matters (third party, py-code.org study and
guides):

| Framework | Python install → import | npm |
|---|---|---|
| OpenAI Agents SDK | `openai-agents` → `agents` (generic: require the dependency too) | `@openai/agents` (to verify) |
| LangChain / LangGraph | `langchain`, `langchain_*`, `langgraph` (v1 `langchain` depends on `langgraph`, so the dependency alone does not prove direct use) | `langchain`, `@langchain/*` |
| CrewAI | `crewai`; agents also in `config/agents.yaml` | — |
| AutoGen / AG2 / Agent Framework | `autogen-agentchat`, `autogen-ext`, `autogen`, `ag2`, `agent-framework` | — |
| Claude Agent SDK | `claude-agent-sdk` → `claude_agent_sdk` (older `claude_code_sdk`) | `@anthropic-ai/claude-agent-sdk` (to verify) |
| Vercel AI SDK | — | `ai`, `@ai-sdk/*`, `ToolLoopAgent` |
| Mastra | — | `@mastra/core` |
| Strands Agents | `strands-agents` → `strands` | to verify |
| Google ADK | `google-adk` → `google.adk` | to verify |
| Others | `pydantic_ai`, `llama_index`, `dspy`, `agno`, `smolagents`, `deepagents` | — |

Also a "raw SDK" category: `openai`, `anthropic`, `google-genai`, `ollama`
with a tools list in the call is an agent even with no framework. Static
analysis cannot know a model name read from an environment variable; Muster
reports "model: dynamic".

---

## 2. SaaS and identity exports (offline collection)

The rule: Muster never holds API credentials to a customer's SaaS. The
customer's admin runs an export and hands over files.

| Source | What to export | How (docs summary unless noted) |
|---|---|---|
| **Microsoft Entra** | Delegated grants (who consented to which scope) | `Get-MgOauth2PermissionGrant -All \| Select ClientId, ConsentType, PrincipalId, ResourceId, Scope \| Export-Csv`; REST `GET /v1.0/oauth2PermissionGrants?$top=999`. Needs `Application.Read.All`, `DelegatedPermissionGrant.Read.All`, `Directory.Read.All` |
| | Application permissions | `GET /v1.0/servicePrincipals/{id}/appRoleAssignments`, resolve role ids to names |
| | Whole-tenant snapshot | the EntraExporter module, `Export-Entra -Path <dir> -All` (third party) |
| | Agent identities | Graph `agentIdentity` (inherits `servicePrincipal`; `agentIdentityBlueprintId`, `createdByAppId`, `managerApplications`, `tags`, sponsors); Entra portal Agents > Agent identities and Agent blueprints. Agent Registry APIs moved to Agent 365 from May 2026 (beta page) |
| **Copilot Studio / Power Platform** | Every Copilot Studio or Agent Builder agent | Power Platform admin center, Inventory, Download CSV (whole inventory); inventory API and Azure Resource Graph type `microsoft.copilotstudio/agents`; fields `entraAgentId`, `entraAgentBlueprintId`, `entraAppId` |
| **Google Workspace** | Who granted which OAuth scopes | Admin console, Security, API controls, App access control, export "Configured apps" and "Accessed apps"; Directory API `tokens.list` per user (include suspended users); Reports API `applications/token` events (180 days); GAM `gam report tokens` (third party). Key on OAuth client ID, app names are not unique |
| **Slack** | Installed apps | Enterprise admin dashboard, Installed apps, Export CSV (Enterprise only); `admin.apps.approved.list`, `admin.apps.restricted.list`, `admin.apps.requests.list` |
| **GitHub** | Installed GitHub Apps | `GET /orgs/{org}/installations`; enterprise endpoints under `/enterprises/{enterprise}/apps/...`. OAuth app authorisations and the audit log were **not** confirmed in this research |
| **Atlassian** | Connected apps | Admin, Apps, site, Connected apps. No CSV export was found; manual list or screenshot-grade input only |
| **Okta** | All app integrations | `GET /api/v1/apps?limit=200`, follow the `Link: rel=next` header as an opaque URL; Okta describes the export-to-CSV method |

Notes for the design:

- These exports find **agents that act through SaaS** (OAuth clients, bot
  users, Agent IDs). Local config scans find **agents on machines**. A third
  view, CI workflows, finds **agents in pipelines**.
- Normalising "an OAuth client with scopes" into the same Agent and
  Capability model is the point. A scope list maps to capabilities (read
  mail, send mail, read files, write repo, admin).
- Several exports are CSV with changing column names. The importers need a
  header-alias table and must report "unmapped column" instead of failing.

---

## 3. Network and gateway evidence

- Egress destination capture (proxy plus DNS) is the standard shadow-AI
  method (Data443 article, May 2026): count lookups to LLM API domains per
  source host; sample rule: five or more lookups in seven days.
- LLM API domains named in sources: `api.openai.com`, `api.anthropic.com`,
  `generativelanguage.googleapis.com`, `aiplatform.googleapis.com`,
  `api.mistral.ai`, `api.cohere.com`, `api.cohere.ai`, `api.together.xyz`,
  `api.together.ai`, `api.groq.com`, `openrouter.ai`, `ollama.com`; patterns
  `*.openai.azure.com` and `bedrock-runtime.<region>.amazonaws.com`;
  inference hosts `runpod.io`, `modal.run`, `replicate.com`, `huggingface.co`.
- Catalogues to seed a built-in list (all small or new; licences checked):
  `nullgen-inc/ai-blocklist` (CC0-1.0, 14 stars, daily updates, lists only
  AI-dedicated apexes and never shared ones such as `github.com`);
  `radiusmethod/shadowai-domains` (MIT, 1 star, CSV);
  `getshadow.dev` catalogue (288 services, 368 hosts). Commercial feeds exist
  (13k+ domains) and are not needed.
- Caveats from the sources: OpenRouter is a single-endpoint bypass for
  provider-by-provider blocking; blocking `*.openai.azure.com` can break
  legitimate Azure use; DNS evidence is bypassed by public resolvers and
  DNS-over-HTTPS; a domain proves "something talked to it", not "an agent".
- Log fields that matter: Zeek `dns.log` (`id.orig_h`, `query`, `qtype_name`,
  `ts`), Zeek `conn.log` and `ssl.log` (`server_name`), proxy logs (user,
  host, URL, user agent, bytes out), firewall deny/allow logs, CASB exports.
  The **user agent** is strong evidence: many agent SDKs and CLIs send
  identifiable ones (for example `claude-cli`, `openai-python`,
  `anthropic-typescript`). To verify per product before shipping the list.
- VEIL's audit log already records every call that passes through the
  gateway with the calling client. That list is the "known, governed" set;
  traffic to AI domains from a host that VEIL never saw is the unmanaged set.

---

## 4. CI/CD: agents in GitHub Actions

Pattern (Aikido "PromptPwnd" 2025, Comment and Control by Aonan Guan in 2026,
Clinejection in February 2026, the arXiv paper 2605.07135 and Cloud Security
Alliance notes):

> untrusted GitHub text (issue title/body, PR title/body, comments, branch
> names) enters an AI agent's prompt, the agent has shell or tool access, and
> the job holds secrets or a write token.

Facts from the sources:

- Actions that run agents: `anthropics/claude-code-action` (appears in 5,212
  downstream workflows in the paper), `google-github-actions/run-gemini-cli`,
  `openai/codex-action`, `actions/ai-inference`, GitHub Copilot coding agent,
  Claude Code Security Review. The paper reports zero-days in repositories
  with over 130K combined stars.
- Clinejection: an injected issue title against a triage workflow plus cache
  poisoning led to a stolen npm publish token and a bad package release
  (reported about eight hours live).
- Comment and Control: a PR title made the agent print its environment and
  post the API key back as a "finding"; a hidden HTML comment in an issue
  body steered a coding agent. Reported accepted at ACM CCS 2026.
- Action-level guards named in the sources: `allowed_non_write_users` for
  claude-code-action (`"*"` is critical), `allow-users` and
  `safety-strategy` for codex-action.
- Triggers to treat as untrusted-input sources: `issues`, `issue_comment`,
  `pull_request_target`, `pull_request` from forks, `discussion*`,
  `workflow_run` fed by those, `repository_dispatch`.
- Standard mitigations in the sources: read-only `permissions:`; keep
  organisation secrets away from agent jobs; gate on author association;
  split "read untrusted text" from "privileged action". All are
  architectural, none complete.

Detection plan for Muster: parse `.github/workflows/*.yml` and composite
actions; find `uses:` references to agent actions (also by name pattern
`claude`, `gemini`, `codex`, `copilot`, `ai-inference`, `openai`); record the
trigger set, `permissions:`, secrets referenced in the same job, and guard
inputs. No network, no execution, no expression evaluation.

---

## 5. Prior art and competition

Star counts from the GitHub API on 2026-12-25.

### Open source

| Project | What it does | Licence | Stars |
|---|---|---|---|
| `snyk/agent-scan` (was Invariant Labs `mcp-scan`) | discovers agent configs (Claude Code/Desktop, Cursor, Gemini CLI, Windsurf), scans MCP servers, tools, prompts and skills for poisoning and unsafe flows. Needs a Snyk token; tool names, descriptions and skill text are sent to Snyk's API with secrets redacted | Apache-2.0 | 3,395 |
| `cisco-ai-defense/mcp-scanner` | scans MCP tools, prompts, resources with YARA, an LLM and a Cisco API; one server at a time, no machine discovery | Apache-2.0 | 1,165 |
| `cisco-ai-defense/defenseclaw` | bundle of skills scanner, MCP scanner, AI-BOM, code guard (RSAC 2026) | Apache-2.0 | 940 |
| `cisco-ai-defense/aibom` | AI bill of materials of a codebase | Apache-2.0 | 120 |
| `macadmins/osquery-extension` (`mcp_servers` table) | osquery table listing MCP servers from client configs: fleet-scale discovery for managed Macs | Apache-2.0 | 135 |
| `trailofbits/mcp-context-protector` | a security wrapper that sits between client and MCP server | Apache-2.0 | 228 |
| NVIDIA SkillSpector, Tencent A.I.G, MCP-Shield, Nova Proximity | skill/MCP scanners of mixed activity (MCP-Shield idle since April 2025; Proximity GPL-3.0) | mixed | not measured |
| `openclaw/openclaw` | the local agent itself (not a scanner); shows the size of the population | MIT | 396,791 |

### Commercial (claims only)

- **Microsoft Agent 365** (GA 1 May 2026, USD 15 per user per month, or in
  M365 E7): one registry; each agent gets an Entra Agent ID; Defender and
  Entra Global Secure Access detect 60+ local agents (Claude Code, Copilot
  CLI) and their MCP servers; local discovery GA, network and shadow-AI
  discovery in preview at Ignite 2026. Strong inside Microsoft estates only.
- **Okta for AI Agents** (GA 30 April 2026): finds agents through OAuth
  grants, a browser plug-in and agent builders; endpoint discovery through a
  CrowdStrike integration (early access).
- **Noma, Zenity, Wiz AI-SPM**: cloud, SaaS and developer-environment
  discovery of agents, models, MCP servers; Zenity stresses low-code agents
  and device agents. Enterprise priced.
- **NHI vendors**: Astrix (acquired by Cisco, closed 29 June 2026, standalone
  sales ended 30 June 2026), Oasis (acquired by Cyera, 3 September 2026),
  Aembit (access broker, USD 20 per agent per month listed).
- **Browser and usage tools**: Push Security, Harmonic, Island, LayerX (now
  Akamai Workforce Protector): find employee use of AI apps through a
  browser, not agents with their own credentials.

### What this means

- The open tools scan *MCP servers for tool poisoning*. They do not produce
  an organisation-wide *census with owners, drift and an MSP view*.
- The commercial products produce a census but need an agent on each
  endpoint, a cloud connection to the customer's SaaS, and a large budget.
  Many are being acquired, so independent small-business coverage is thin.
- The gap for Muster: **offline, read-only, bundle-in-bundle-out census for
  SMBs and the MSPs that serve them**, with deterministic capability
  analysis and no data leaving the customer.

---

## 6. Standards used for finding labels

Identifiers (versions and the last check are in
[analysis.md](architecture/analysis.md#standards-labels)):

- OWASP Top 10 for Agentic Applications: ASI01 Goal Hijack, ASI02 Tool
  Misuse, ASI03 Identity and Privilege Abuse, ASI04 Agentic Supply Chain,
  ASI05 Unexpected Code Execution, ASI06 Memory and Context Poisoning, ASI07
  Insecure Inter-Agent Communication, ASI08 Cascading Failures, ASI09
  Human-Agent Trust Exploitation, ASI10 Rogue Agents.
- OWASP MCP Top 10 (beta): includes MCP09 Shadow MCP Servers.
- MITRE ATLAS: AML.T0051 prompt injection, AML.T0053 AI agent tool
  invocation, AML.T0086 exfiltration via tool invocation, AML.T0110 agent
  tool poisoning, AML.T0080 memory poisoning, AML.T0010 supply chain
  compromise.
- Lethal trifecta (Simon Willison): private data, untrusted content, external
  communication. Meta "Agents Rule of Two" is the same idea as a design rule.

---

## 7. Open questions this research did not close

- Windsurf/Devin Desktop current config path; Cursor credential location;
  Claude Desktop install and extension directories; Linux paths for Claude
  Desktop.
- npm package names for the OpenAI Agents SDK, Strands and Google ADK.
- GitHub OAuth app authorisations and audit-log exports.
- Exact user-agent strings of each agent product for network matching.
- Whether `.cursor/rules`, Copilot custom agents and `GEMINI.md` should count
  as "instruction files that can be poisoned" (they should; formats are
  plain Markdown, only the paths need checking).
- The Muster fixtures must be regenerated from real, current tool output
  before release; this document is a starting map, not a specification.

## Sources

- Claude Code settings, permissions, MCP, hooks, plugins (search summaries of
  the official docs, 2026-12): code.claude.com/docs (host unreachable from the
  session), plus local structure.
- Atomic Agent, "Where 13 Coding Agents Store API Keys (2026)"; Netwrix and
  NHI Management Group write-ups on coding assistant credential storage.
- OpenClaw documentation: docs.openclaw.ai (configuration, skills, skills
  config); Steve Kinney's OpenClaw course page on ClawHub.
- Cursor, VS Code, Windsurf, Gemini CLI, Codex, Cline, Roo, Continue, Goose,
  Zed, JetBrains MCP configuration guides (search results, 2026-12).
- py-code.org, "AI agent frameworks PyPI projects actually import"; Towards
  AI, "Find every AI agent in your Python code" (Nov 2026).
- Microsoft Learn: Entra "Review permissions granted to enterprise
  applications"; Microsoft Graph Entra Agent ID APIs and `agentIdentity`;
  Copilot Studio agent inventory schema; Power Platform inventory.
- Google for Developers: Reports API authorization tokens activity report.
- Slack help: manage apps in an Enterprise organisation; Slack API methods.
- Okta Support: export all applications using the Okta API.
- GitHub community discussion 150630 (listing GitHub Apps in an org).
- Atlassian Support: manage your organisation's third-party apps.
- Data443 "Shadow AI detection" (May 2026); `nullgen-inc/ai-blocklist`;
  `radiusmethod/shadowai-domains`; getshadow.dev provider reference.
- Aikido "PromptPwnd"; Aonan Guan "Comment and Control"; Cloud Security
  Alliance research notes (June and August 2026); arXiv 2605.07135
  "Demystifying and Detecting Agentic Workflow Injection Vulnerabilities in
  GitHub Actions".
- GitHub repositories: `snyk/agent-scan`, `cisco-ai-defense/mcp-scanner`,
  `cisco-ai-defense/defenseclaw`, `cisco-ai-defense/aibom`,
  `macadmins/osquery-extension`, `trailofbits/mcp-context-protector`,
  `openclaw/openclaw` (stars and licences by API, 2026-12-25).
- Vendor roundups: Lyzr, CloudEagle, Rework, Push Security, SecuritySenses,
  SACR; Noma product page (claims only).
