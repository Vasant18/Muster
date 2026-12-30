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
`--home DIR` picks homes yourself. As root or Administrator, a file in a home,
or in a project it names, is read only where it belongs to the home's own user;
any other is skipped, and the bundle says so. On Windows the home's user is the
one the profile list gives the folder to, or else whoever owns the folder. A
file that SYSTEM or Administrators own is then skipped too, such as one made in
an elevated shell.

Project folders come from the list Claude Code keeps in `.claude.json`, up to
200 per user. A listed folder that lies in another user's home, links followed,
is not read. Add others with `--projects DIR`; those are read as named, whoever
owns them.

### Which agents were running

A configuration file shows that an agent is installed, not that it ran. To have
the census say which agents were running, make a process list with the tools of
the machine and give the file to `collect`. Muster does not read the process table
and starts no program, so the list is yours to make:

```
ps -axww -o pid=,user=,args= > processes.txt          # macOS and Linux
muster collect --tenant acme --processes processes.txt
```

On Windows, [the format](architecture/collectors.md#process-list) shows a
PowerShell command that writes JSON lines. The list is redacted like every other
file, a command line that holds a secret included, and bounded: at most 4 MiB and
20,000 lines, with a note saying what was cut. An agent is marked running only
when a line of the list shows its program with a full path, run by the account the
agent belongs to, or the command of one of its MCP servers word for word. An agent
the list does not show stays unknown: the report never says "not running". The
collection scripts do not take a process list.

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
| Claude Code | `.claude/settings.json`, `.claude.json`, `.claude/CLAUDE.md`, `.claude/skills/*/SKILL.md`, `.claude/agents/*.md`, plugin manifests under `.claude/plugins/` and the skills folders, and each plugin's `.mcp.json`, `hooks/hooks.json`, `.lsp.json`, `monitors/monitors.json`, `commands/`, `agents/` and `skills/` |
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
`.github/copilot-instructions.md`, `.github/instructions/*.instructions.md`,
`.github/agents/*.md`, `.codex/config.toml`,
`AGENTS.md`, `.gemini/settings.json`, `GEMINI.md`, `skills/*/SKILL.md` and
Compose files.

Cursor rules are read in the project's `.cursor/rules/` and up to two folders
deep inside it, and in the `.cursor/rules/` of any folder one or two levels
below the project's root. Rules deeper than that are not collected. The search
for those folders passes over `node_modules` and home folders, follows no link,
and is not made at all in a project that is itself a home folder.

Credential files (`.claude/.credentials.json`, `.codex/auth.json`, the Copilot
`hosts.json` and `apps.json`, the Gemini credential and `.env` files) are
recorded by size, mode, time and top-level key names only. Their values are
never copied.

History, transcripts, sessions, todo lists and caches are never read.

For each `SKILL.md`, the bundle also names the files in that skill's folder
and two levels of folders below it (at most 100 names a skill, and 4 MiB of
names in one bundle), so that Muster can say
whether the skill has scripts. Those files are not opened. A name that looks
like a secret, is over 255 bytes or cannot be written is left out, and the
bundle says that names are missing. File names can say something about your
work: check them in `bundle.json` before you send it.

OpenClaw's extra skill folders (`skills.load.extraDirs`), its workspace skills
outside `.openclaw/skills`, and a config named by `OPENCLAW_CONFIG_PATH` are not
collected. Claude Desktop extensions are not collected.

`CLAUDE.md`, Cursor rules, Copilot instruction and agent files, `AGENTS.md` and
`GEMINI.md` are scanned for hidden text (the first 64 KiB); what they say is not judged.
Skill and subagent definitions are scanned the same way, front matter included.
Such a file is tied to its tool only when the bundle also shows that tool's
configuration or skills; its hidden-text findings are reported either way. MCP servers declared in a Copilot agent file are
read like other MCP configuration, and their secrets are redacted.

## Check what you send

```
muster verify BUNDLE
```

This prints the digest, the tenant, the machine, the collector version, the
number of files, skipped files, credential files and redactions. A bundle is an
ordinary gzipped tar, so you can also unpack it into an empty directory and read
it. Send the bundle and its digest by different channels.

## The scripts

`collect-unix.sh` and `collect-windows.ps1` are for machines where the binary
cannot run, and for people who want to read what a collector does before they
run it. They write the same bundle as `muster collect`: the same files from the
same homes and projects, redacted the same way, with a manifest and notes.

```
sh collect-unix.sh [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]
pwsh -File collect-windows.ps1 [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]
sh collect-unix.sh --list
sh collect-unix.sh --redact-only FILE
```

`--list` prints the paths it would read and reads nothing. `--redact-only`
prints one file as it would look in a bundle. The PowerShell script takes the
same options.

The key is read from the file `MUSTER_COLLECT_KEY` names, else from
`collect.key` next to the script, as in a collection kit. The tenant is taken
from `--tenant`, `MUSTER_TENANT` or the name of the kit folder.

`collect-unix.sh` builds the bundle in a work folder under `--out` and removes
it when it ends. Run as root, give `--out` a folder that no other user owns or
can write to.

**What a script bundle lacks.** A script redacts line by line. It has no
structural pass, so a secret that only parsing shows stays in the bundle: a
token written with escapes, a value under a `<key>` and `<string>` pair in a
property list, an `Environment=` line in a systemd unit. `muster import` runs
that pass before it stores anything, removes what it finds and reports MS-903.
The secret has still left the machine inside the bundle. Use the binary where
you can.

| Script | Needs | Has been run on |
|---|---|---|
| `collect-unix.sh` | `sh`, `awk`, `od`, `gzip`, and `sha256sum`, `shasum` or `openssl` | macOS and Linux |
| `collect-windows.ps1` | on Windows, Windows PowerShell 5.1 or PowerShell 7; elsewhere, PowerShell 7.3 or newer | PowerShell 7 on Linux only. **Never on Windows** |

PowerShell cannot open a file or folder whose name is not UTF-8. It leaves it
out and adds a `bad-path` note to the bundle; `collect-unix.sh` and the binary
read it.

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
| Gemini CLI | 0.x, sections and flat settings layouts | Documentation and the published settings schema; not confirmed on a current install |
| OpenClaw | 2026.x | Documentation only; not confirmed on a current install. Gateway `bind` names and `auth` modes are the least certain |
| VS Code and Copilot | 1.10x | Documentation; the Copilot `config.json` key names seen on a real install. The `chat.tools.*` and `chat.mcp.*` settings are not confirmed |
| Services | systemd, launchd, Compose | Documentation; image names not confirmed |
| Repository scan | GitHub Actions and common manifests | Documentation and made-up repositories |
