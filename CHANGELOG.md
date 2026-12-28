# Changelog

## Unreleased

### Added

- Cursor rules, Copilot instruction and agent files and Codex `AGENTS.md` are
  scanned for hidden text, and Codex skills are listed with their declared
  tools. They were listed as not parsed before. MCP servers declared in a
  Copilot agent file are reported as not read.
- The front matter of skill and subagent definitions is scanned for hidden
  text as well as the body, including hidden characters spelled as YAML
  escapes.
- A report names the file of a finding about a file.

### Changed

- A scheme word before a token, as in `Authorization: Bearer <token>`, is kept
  and only the token is replaced. Such a credential now carries the fingerprint
  of the token, so it matches the same token written elsewhere; the first
  census after upgrading reports it as changed.
- `collect-unix.sh` and `collect-windows.ps1` write a bundle, as
  `muster collect` does. They redact line by line; `muster import` does the
  structural pass for them.
- `muster collect` notes in the bundle when a count limit left matching files,
  projects or key names out.

### Collection script digests

SHA-256 of the scripts as they stand:

```
ee24fa30394a07326217baddd0a6e296bb53a140ce8fffbe663e4e62c9efea0e  collect-unix.sh
df5d14051a9ae1a172186668242646b6c315a3da3d8c2825ba823436907e52fe  collect-windows.ps1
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
