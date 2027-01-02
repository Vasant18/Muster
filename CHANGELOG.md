# Changelog

## Unreleased

### Fixed

- At most 200 rule or instruction files are read per tool and project (the
  user's folder and the system folders count apart), and at most 200 listed
  projects per user. A note counts what was left out, and the bundle names the
  rule files left out (up to 5000 and 1.5 MiB of paths, none over 1 KiB). Copilot agent files and Continue rule blocks
  can declare servers and are not counted. A census still scans every bundled
  rule file for hidden text. The collector reads every home and the system
  files before any project, so projects cannot fill a bundle ahead of them.
- A collector writes no bundle that `muster import` refuses. `notes.txt`, the
  file contents, the manifest's file and skipped entries and a single file and
  path are each held under their limit, with a note; a bundle that would be
  refused for how well it packs is packed less tightly, by the binary and by
  both scripts. `muster import` cuts a sender's notes to make room for its own,
  so that secret findings are kept.
- A census of thousands of projects no longer slows down with the square of
  their number, and at most 2000 listed projects that grant something are read
  from a tool's state file.
- A finding or capability of one project no longer cites the files and state
  file entries of every other project, so a snapshot no longer grows with the
  square of the number of projects and is not refused as too large for it.
- A project name with a line break is refused with a note, and a line break in
  any name cannot start a line of `notes.txt`.

- What a census did not fully read is not reported as gone. A finding or a
  record in a file that a limit cut, or that could not be read, is listed as not
  checked in `diff`, `watch` and the reports, and `siem-jsonl`, `siem-cef` and
  `tickets-csv` do not write it as closed. A "not checked" finding is
  listed in the first diff only and is not carried to later ones.
- A limit one machine met no longer keeps another machine's fix from being
  reported closed. Snapshots are written as `muster.snapshot/1.6`, which lists
  what a machine that met a limit did read.
- `muster msp` does not count a finding that was not checked as closed, and says
  how many there are. Nor does it count an agent that was not checked as gone.
- A project entry of a tool's state file that grants something, such as an MCP
  server, an allow rule or every server of its `.mcp.json` switched on, is read however many quiet projects are listed
  before it, and the files of projects that grant something are collected first,
  by the binary and by both scripts. The files of at most 200 listed projects
  are collected; the rest are counted and up to 100 of them are named.
- A tool's single rule files, such as `.cursorrules`, are read before the files
  of its rule folders, so a full folder cannot push one out.
- The search for rule files past a limit stops after 5000 were left out, and the
  note says that it did.
- The Windows script measures a path in bytes, as `muster import` does.
- `muster import` gives every file with a secret its own finding, however long
  the paths are.

### Added

- Windsurf and Devin desktop setups are read: MCP servers, permissions and
  permission modes, hooks, the system policy file, gallery settings, rules and
  skills. The collection scripts collect these files.
- Cline and Roo Code setups are read: MCP servers and the tools they run
  without asking, Cline's provider file (its credentials are counted, no value
  is stored), hooks, plugins, rules and skills, Roo's custom modes and the
  Roo settings an editor's settings file holds. The collection scripts collect
  these files.
- Continue and Goose setups are read: MCP servers and extensions, Continue's
  blocks and config script, Goose's permission mode, permission rules and plugin
  hooks, rules, hints and skills. A block used by reference is named and never
  opened, and the `.env` files and `secrets.yaml` give key names and permission
  bits only. The collection scripts collect these files.
- Zed setups are read: context servers, tool permissions and patterns, agent
  profiles, sandbox openings, model endpoints and project settings. Patterns are
  never run on collected content.
- Outside agents that Zed and JetBrains start over the Agent Client Protocol are
  listed as agents of their own, with the package and pin of what starts them.
- The JetBrains AI Assistant's `acp.json` and rule files are read. Its own MCP
  servers are not: each host with the assistant gets a note that says so. Files
  that show the assistant is installed are collected by name only.
- A skill in a folder several editors share is listed for each editor the bundle
  shows, also when the editor that owns the file is not there.
- `muster watch` is one scheduled run, started by the operator's own scheduler:
  it imports what it is given (`--collect`, `--inbox`, bundle arguments), takes
  a census and writes what changed since the census before to a folder, once,
  under a name that carries the census time and a digest of the content
  (`muster.watch/1.0` for JSON). The first run writes a baseline. With
  `--expect-every` a gap longer than the interval is a missed run: it is said
  in the file and on stderr and exits 5, and the diff covers the whole gap.
  A bundle that is refused, an inbox with more bundles than a run reads and a
  list of changes too long for a file each exit 3 and do not stop the census.
  Another run of the tenant in progress exits 6. No network code, loop, sleep
  or process start was added, and an architecture test now bans them.
- Signed and encrypted bundles. A kit made with `muster tenant kit --signed`
  makes `muster collect` write `<tenant>-<host>-<time>.muster.sealed`, a bundle
  signed with the kit's key and encrypted to the tenant's key with KRYPT
  v0.1.1 (`muster.sealed/1.0`). With `require_signed_bundles = true` in
  `tenant.toml` (`muster.tenant/1.3`) `muster import` refuses a plain bundle, a
  changed one, one from an unknown, retired or other tenant's key, a weaker
  suite, and a bundle older than one already imported for the host. Every
  refusal names its reason, and a sealed bundle is verified before it is
  decrypted. The collection scripts still write plain bundles. Muster depends
  on KRYPT for the first time (four library packages, pinned in `go.sum`).
- `muster collect --processes FILE` keeps a process list that the operator made
  (`ps` text or JSON lines) in the bundle, redacted and hashed, and the census
  marks an agent as seen running only when a line shows its program with a full
  path or the command of its MCP server. An agent the list does not show stays
  unknown. Muster still reads no process table and starts no process. The
  collection scripts do not take the option.
- Shared groundwork for more coding editors (Windsurf, Cline, Roo Code,
  Continue, Goose, Zed, JetBrains AI Assistant): `${file:...}` and
  `${{ inputs.X }}` are read as references and the file is never opened;
  `oauthClientSecret` is a secret name; a permission can carry the rank of its
  layer; `MS-025` reports tools of an MCP server an editor runs without
  asking, and `MS-064` an extension gallery that is not the product's own.
  `MS-024`, `MS-030`, `MS-031` and `MS-033` read the editors' approval
  settings and project layers. The collectors for the editors follow.
- `docs/data-handling.md` states what Muster reads, never reads, stores and
  deletes. A test fails when a path, symbol, test name or link in it is wrong.
- `make dist` also writes a CycloneDX SBOM for each archive and one SLSA v1
  provenance statement, and `make verify-release REF=<tag> RELEASE=<dir>`
  rebuilds a release from its tag in a clean checkout and compares every file
  byte for byte. A release workflow to sign them is written but has not run.
  See `docs/release.md`.
- `muster import-saas` reads Microsoft Entra, Copilot Studio, Google Workspace,
  Slack, GitHub and Okta exports (CSV and JSON) into a stored import. An app
  that is an AI agent, or holds a broad permission, becomes an agent in the
  census. The original files are not kept: only the fields Muster reads are
  stored, redacted. The tenant lists the accounts it owns in `saas_accounts`
  (`muster.tenant/1.1`).
- `muster export siem-jsonl`, `siem-cef` and `tickets-csv` write the findings of
  the latest census as JSON lines (`muster.siem-finding/1.0`), as CEF events,
  and as a CSV for a ticket system's import with one ticket per finding and the
  fix for it. A finding has the same ID in every export and in every census, and
  another ID in another tenant. Open findings are written by default;
  `--include accepted,closed` adds the accepted ones and the ones the census
  closed, written as closed. A file holds at most 100 000 findings, and what is
  left out is counted. Text from files is escaped for each format, and a CSV
  cell never starts as a formula, even after spaces or quotes.
- The catalogue holds a fix for every rule (`fixes.json`).
- `muster report --format client` writes `client-report.html` and
  `client-report.md`, a summary an MSP hands its client: the risk in plain
  words, the trend since the last check, what changed and the five things to
  fix first, with the meaning from `plain.json` and the fix from `fixes.json`.
  It carries the MSP's name and logo from the tenant's new `msp_name` and
  `msp_logo` (`muster.tenant/1.2`). The logo is read inside the tenant folder only, must be
  a PNG or JPEG within size and pixel limits (SVG is refused), and is written
  again so the report embeds only the image. The HTML still has no script and
  keeps its CSP.
- `muster import-saas` reads Microsoft Entra and Google Workspace exports
  (CSV and JSON) into a stored import. An app that is an AI agent, or holds a
  broad permission, becomes an agent in the census. The original files are not
  kept: only the fields Muster reads are stored, redacted. The tenant lists the
  accounts it owns in `saas_accounts` (`muster.tenant/1.1`).
- Three rules: `MS-080` for broad SaaS permissions, `MS-081` for a SaaS agent
  with no accountable owner, `MS-082` for access granted to the whole account.
- A census files each SaaS account as a scope of its own and reports it as
  such (snapshots are written as `muster.snapshot/1.2`). The report and
  `census.json` say which rules an import could not evaluate.
- `muster msp` prints one summary per tenant: agents, unknown agents, open
  findings by severity, new this week, top score and score bands, coverage, and
  the change since the census before. It holds no evidence, path or name unless
  the tenant allows it: `msp_share_names` for agent, repository and account
  names, `show_hostnames_in_msp_view` for hostnames (`muster.tenant/1.1`). A
  tenant that cannot be read is listed with a reason code and never stops the
  others. Output is a table, JSON (`muster.msp/1.0`) or Markdown.
- Gemini CLI settings are read: the approval mode, tool rules, MCP servers
  (`url`, `httpUrl`, `trust`, `includeTools`, `excludeTools`) and the lists that
  say which servers connect, in both the sections and the flat layout. A
  trusted server raises `MS-024`. `GEMINI.md` is scanned for hidden text.
- OpenClaw configuration is read: the gateway's address and whether it asks for
  authentication (`MS-090`), the keys and tokens it holds (`MS-091` for a
  literal one), and each chat channel as a way for outside text to come in and
  answers to go out. OpenClaw skills are read like other skills.
- The ingest of a bundle no longer lists Gemini CLI and OpenClaw files as not
  parsed. The extra skill folders OpenClaw names are counted in a note and not
  collected.

- `muster export veil-policy` writes a starting policy for VEIL from the
  census: `veil-seed-policy.draft.toml` (an allow list of the MCP servers the
  agents use, denied shell, identity and credential-read tools, and log rules
  for what asks first) and `veil-seed-authz.draft.toml` (AgentShield roles
  and rules that ask before a send or a store). Both are drafts in monitor
  mode, hold no text from a file but escaped server names, stop at 100
  servers and say so. `make test-veil` loads them with VEIL's own loaders.
- `muster import-lowcode` reads n8n workflows, Zapier exports and Salesforce
  Agentforce metadata into a stored import. A workflow that is an AI agent
  becomes a `workflow-agent` in the census, with its tools, credential
  references and owners. Workflows and code are data and are never run, and no
  credential value is stored. The tenant lists the accounts it owns in
  `lowcode_accounts` (`muster.tenant/1.2`).
- Four rules: `MS-086` for an agent that anyone can start and that can act,
  `MS-087` for a model that can choose to run code, `MS-088` for an agent that
  runs as a highly privileged identity, `MS-089` for a low-code agent with no
  accountable owner.
- A census files each low-code account as a scope of its own (snapshots are
  written as `muster.snapshot/1.3`) and the report lists the rules a platform's
  files cannot decide.

- `muster import-network` reads Zeek `dns.log` and `conn.log` (TSV or JSON),
  proxy and DNS-filter CSV exports and the VEIL audit log into a stored import
  of counts per client, AI service and day. The original logs are not kept, and
  a log that names another tenant's addresses is refused. The tenant lists its
  sources, scope and shared addresses (`muster.tenant/1.2`).
- A built-in list of the names AI services use (`ai-domains.json`), with the
  catalogue's older AI domains moved into it.
- `MS-040` for AI traffic that no known agent explains. A client is joined to
  a collected host only by evidence: its name, an address the host recorded, or
  a row of `network-clients.csv`. The report has a "Network evidence" section
  (snapshots are written as `muster.snapshot/1.3`).
- `docs/support.md` says which versions get fixes, which older and newer file
  versions each command reads or refuses, how a security fix reaches you and
  how to report one. A test keeps its schema table in step with the code.

- `muster import-cloud` reads exports of AWS (Bedrock agents and AgentCore),
  Azure (AI Foundry agents), Google Cloud (Vertex AI agents) and Kubernetes
  (workloads that run known agent images or frameworks) into a stored import.
  The original files are not kept; the tenant lists the accounts it owns in
  `cloud_accounts`. Cloud agents are in the census, with owners from tags,
  labels, audit events or `owners.csv`.
- Three rules: `MS-083` for an agent with administrator permissions, `MS-084`
  for an endpoint open to anyone, `MS-085` for an agent that can read every
  secret in its scope.
- An agent seen in the cloud and in code is one record, when a `muster-repo`
  tag or a row of `code-links.csv` says so; a matching name alone never merges
  them.
- Snapshots are written as `muster.snapshot/1.5`: a cloud account is a scope of
  its own, and reports and `census.json` count and name cloud accounts.

### Fixed

- A Google token's user was stored redacted, so an owner could not be matched to
  a user. It is now stored under a name the redaction pass leaves alone.
- Reading a large JSON file no longer takes time that grows with the square of
  its size when it has many lines.
- Redaction now treats `botToken`, `appToken`, `accessToken`, `refreshToken`,
  `authToken`, `idToken`, `apiToken`, `sessionToken`, `clientSecret`,
  `signingSecret`, `appSecret`, `privateKey`, `secretKey` and `secretAccessKey`
  as secret names. Before, a value under one of them (an OpenClaw channel
  token, for example) was copied into a bundle as written. Bundles made by an
  earlier version may hold such values.

### Collection script digests

SHA-256 of the scripts as they stand:

```
38ed34a4cf3a7711cefbaf69071ae160b4420cb20fb289d158965ca7dbd91a35  collect-unix.sh
e9c821f7f370ecd5d12726198c0edfb4696cd6eaba3480f7aba9b6d89d70e993  collect-windows.ps1
```

## v0.1.1 - 2026-12-29

### Added

- Bundles name the files in each skill folder (`muster.bundle/1.1`), so a
  skill with a script beside `SKILL.md` is said to have scripts. An older
  Muster reads these bundles and ignores the names.
- `muster repo` looks for hidden text in `CLAUDE.md`, `AGENTS.md`, rules,
  skills and other instruction files, and says when one of them was not read.
- Claude Code read rules that keep reading inside a project (a relative
  `Read(...)` allow, with everything else refused) narrow the private data
  leg. A filesystem server in a home folder no longer counts as narrowed.
- A skill's and a plugin's declared version is recorded, and a change that
  comes with a new version is no longer reported as an unannounced one
  (MS-061).
- Claude Code's `sandbox`, `autoMode` and `skillOverrides` settings are read.
- What a plugin loads from its own directory is collected and read: its
  servers, hooks, language servers, monitors, commands, skills and agents.
  Installed plugins (`plugins/cache`) were not collected before.
- Cursor rules, Copilot instruction and agent files and Codex `AGENTS.md` are
  scanned for hidden text, and Codex skills are listed with their declared
  tools. They were listed as not parsed before.
- MCP servers declared in a Copilot agent file are read and judged, as servers
  Copilot runs without asking.
- The front matter of skill and subagent definitions is scanned for hidden
  text as well as the body, including hidden characters spelled as YAML
  escapes.
- A report names the file of a finding about a file.
- Copilot's `.github/instructions/*.instructions.md` files are collected, and so
  are Cursor rules up to two folders deep inside `.cursor/rules/` and in the
  `.cursor/rules/` of a folder up to two levels below a project's root. That
  search passes over `node_modules` and home folders, and is not made in a
  project that is a home folder. Deeper rules are not collected.

### Changed

- A Claude Code with no `defaultMode` is read as being in auto mode, as current
  versions start, so MS-030 appears for it and its verdicts can rise. The first
  census after upgrading shows this. `disableAutoMode` in managed settings is
  read and turns it off; set `defaultMode` to say which mode is meant.
- The HTML report no longer splits IDs and short words across lines; long paths
  wrap after a separator.
- A scheme word before a token, as in `Authorization: Bearer <token>`, is kept
  and only the token is replaced. Such a credential now carries the fingerprint
  of the token, so it matches the same token written elsewhere; the first
  census after upgrading reports it as changed.
- `collect-unix.sh` and `collect-windows.ps1` write a bundle, as
  `muster collect` does. They redact line by line; `muster import` does the
  structural pass for them.
- `muster collect` notes in the bundle when a count limit left matching files,
  projects or key names out.
- A plugin that no settings file enables no longer adds servers or hooks.
- `muster accept` records the findings it accepts and their severity, and an
  acceptance reaches only those. An entry written before this keeps working,
  except for an MS-110 about a setting and a critical MS-030: accept those
  again.

### Fixed

- Files that give a different permission mode are all kept and judged, so
  neither an unknown value nor a mode that refuses hides a looser one. Merging
  other settings no longer depends on which file was read first.
- MS-061 compares each instruction file's path on its own host or repository.
  Files of the same content or the same path elsewhere no longer hide a change
  or look like one. Snapshots are written as `muster.snapshot/1.1`.
- On Windows, `muster collect` run as Administrator collects every home, as the
  documentation says; before, it read only the Administrator's own.
- On Windows, `collect-windows.ps1` no longer stops on a project whose name
  Windows does not allow; it reports the project as unreadable. A project
  spelled with both kinds of slash is read once.
- A project that one user's state file names in another user's home is no longer
  read, by the binary or the scripts.
- Run as Administrator on Windows, the binary and `collect-windows.ps1` now
  check who owns each file under a home, as root does elsewhere.

### Collection script digests

SHA-256 of the scripts as they stand:

```
ddfc361b17c2f41d1f634ffcb61bab292e559b541879b3a9ce31c4b73ed43e4f  collect-unix.sh
9ba71c2dad1d177da0fd7d2c66261b1c2bbed86ad87a7a5ded16e3773bd0e3a9  collect-windows.ps1
```

## v0.1.0 - 2026-12-27

The first release. It is an early release and has had no independent audit.

### What it does

- Reads the configuration of Claude Code, Claude Desktop, Cursor, VS Code with
  GitHub Copilot, and Codex CLI, plus systemd units, launchd property lists and
  Compose files that run an agent.
- Scans a repository checkout for agent workflows, agent frameworks and agent
  configuration files.
- Redacts every secret before anything is written; keeps a placeholder and a
  keyed fingerprint.
- Builds a census: agents, owners, capabilities, findings and scores, with
  week-to-week diffs, accepted risks and a comparison against a registry file.
- Writes reports as HTML, Markdown, JSON and CSV, and a plan file for
  AgentShield.
- Collects from other machines with the `muster` binary, one bundle per
  machine. A `sh` script and a PowerShell script list the same paths and redact
  one file the same way; they do not write bundles. The PowerShell script has
  not been run.
- Keeps one directory and one key per customer.

### Not in this release

- Interpreting Gemini CLI and OpenClaw files, Cursor rules, Copilot
  instructions, and Codex `AGENTS.md` and skills. They are collected and listed
  as not parsed.
- Windsurf.
- Importers for SaaS grant exports and network logs.
- A consolidated view across customers.

### Collection script digests

SHA-256 of the scripts as they ship in this release and in every collection
kit built by it:

```
8d55dca4d14ed2da45c09831fe73d6f8a4b1ae9605876a4a89daa205ac0eb1f0  collect-unix.sh
ec5108b0e5a129330f5d8abfeefc87fb3c4f93ebc602e3a75623af9a98bee004  collect-windows.ps1
```
