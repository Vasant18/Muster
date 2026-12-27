# Collect

A bundle is one `.muster.tgz` holding the configuration files of one machine or
one repository, with secrets replaced, plus a manifest and a `.sha256`.

## A machine

With a kit from `muster tenant kit`, in the kit folder:

```
./muster-darwin-arm64 collect --list --tenant acme
./muster-darwin-arm64 collect --tenant acme
```

Use the binary named for your platform. `--list` shows every path Muster would
read, and reads nothing. The second command writes the bundle to the current
directory, or to `--out DIR`.

As an ordinary user you collect your own home. As root or Administrator you
collect every home under `/Users`, `/home` or `C:\Users`, and the system files.
`--home DIR` picks homes yourself. A file that belongs to someone other than the
home's owner is skipped, and the bundle says so.

Project folders come from the list Claude Code keeps in `.claude.json`, up to
200 per user. Add others with `--projects DIR`.

## A repository

```
muster repo PATH --tenant acme
```

Run it on a checkout on the analyst machine. It reads workflows, composite
actions, package manifests, Dockerfiles and agent framework imports, writes a
repository bundle and imports it. Agent configuration files inside a repository
are only recorded as present.

## What is read

Paths are under a home folder.

| Tool | Paths |
|---|---|
| Claude Code | `.claude/settings.json`, `.claude.json`, `.claude/CLAUDE.md`, `.claude/skills/*/SKILL.md`, `.claude/agents/*.md`, plugin manifests under `.claude/plugins/` |
| Claude Desktop | `claude_desktop_config.json` |
| Cursor | `.cursor/mcp.json` |
| VS Code | `Code/User/mcp.json` and `settings.json` |
| GitHub Copilot | `.copilot/mcp-config.json`, `.copilot/config.json` |
| Codex CLI | `.codex/config.toml`, `AGENTS.md`, `AGENTS.override.md`, `skills/*/SKILL.md` |
| Gemini CLI | `.gemini/settings.json`, `GEMINI.md` |
| OpenClaw | `.openclaw/openclaw.json`, `skills/*/SKILL.md` |
| Services | `.config/systemd/user/*.service`, `Library/LaunchAgents/*.plist` |

Claude Desktop and VS Code keep their folders under `Library/Application
Support` on macOS, `.config` on Linux and `AppData/Roaming` on Windows.

System files: Claude Code's `managed-settings.json` and `managed-mcp.json`,
units in `/etc/systemd/system`, and property lists in `/Library/LaunchDaemons`.

Project files: `.claude/` settings, skills and agents, `.mcp.json`, `CLAUDE.md`,
`.cursor/mcp.json`, Cursor rules, `.vscode/mcp.json` and `settings.json`,
`.github/copilot-instructions.md`, `.github/agents/*.md`, `.codex/config.toml`,
`AGENTS.md`, `.gemini/settings.json`, `GEMINI.md`, `skills/*/SKILL.md` and
Compose files.

Credential files (`.claude/.credentials.json`, `.codex/auth.json`, the Copilot
`hosts.json` and `apps.json`, the Gemini credential and `.env` files) are
recorded by size, mode, time and top-level key names only. Their values are
never copied.

History, transcripts, sessions, todo lists and caches are never read.

Gemini CLI, OpenClaw, Cursor rules, Copilot instruction and agent files, and
Codex `AGENTS.md` and skills are collected and listed as **not parsed**. Claude
Desktop extensions are not collected.

## Check what you send

```
muster verify BUNDLE
```

This prints the digest, the tenant, the machine, the collector version, the
number of files, skipped files, credential files and redactions. A bundle is an
ordinary gzipped tar, so you can also unpack it into an empty directory and read
it. Send the bundle and its digest by different channels.

## The scripts

`collect-unix.sh` and `collect-windows.ps1` are for people who want to read
what a collector does before running a binary. They **do not write bundles**.

```
sh collect-unix.sh --list
sh collect-unix.sh --redact-only FILE
```

The first prints the paths it would read. The second prints one file as it would
look in a bundle; set `MUSTER_COLLECT_KEY` to the key file to get the same
fingerprints. The shell script's redaction is tested to match the binary's
textual pass byte for byte. The PowerShell script takes the same two options
and **has not been run**.

## Tool versions behind each collector

Every collector is tested against made-up files. This table says where their
shapes came from. Tools change their formats; a key Muster does not know is
not interpreted, and a file it cannot parse is reported.

| Collector | Version | Where the shape came from |
|---|---|---|
| Claude Code | 2.1 | A 2.1 install and its documentation; field names checked against a real install |
| Claude Desktop | config file; extension manifest 0.3 | The file as the application writes it |
| Codex CLI | 0.x | Written to the `config.toml` format; key names checked against a real install |
| Cursor | 1.x | Documentation only; not confirmed on a current install |
| VS Code and Copilot | 1.10x | Documentation; the Copilot `config.json` key names seen on a real install. The `chat.tools.*` and `chat.mcp.*` settings are not confirmed |
| Services | systemd, launchd, Compose | Documentation; image names not confirmed |
| Repository scan | GitHub Actions and common manifests | Documentation and made-up repositories |
