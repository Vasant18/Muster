# Muster

A census of the AI agents in your company and what each one can reach, built
from configuration files, offline.

Coding agents and assistants now run on laptops, servers and build runners.
Each has its own settings file that says which tools it may use, which servers
it talks to and when it asks first. Muster reads those files and answers: which
agents exist, who owns them, what can they reach, and which of them hold private
data, take in text a stranger could write, and can send data out, all at once.

It is for the one person who looks after IT and security at a company of 50 to
500 people, and for the managed-service provider who does that for several such
companies. There is no server, no account and no agent to install.

![Where Muster sits: bundles are collected on customer machines and repositories, carried by hand to an analyst machine, and turned into reports](docs/diagrams/muster-where.png)

The diagram shows where the design goes. In this release the only hand-off to
another product is to AgentShield.

## Three days with it

The output below comes from the made-up office in [examples/](examples/).

**Day 1: the first census.** One developer's Claude Code runs shell and web
tools without asking. A repository starts an agent on issue comments.

```
| Agent | Tool | Host | Owner | Trifecta | Score | Registry | Open findings |
|---|---|---|---|---|---|---|---|
| ` agt_20d35a8195f8 ` | ` anthropics/claude-code-action ` | repository ` shop-web ` | none | ` trifecta ` | 100 | ` not-compared ` | 5 |
| ` agt_ca9314b98cf0 ` | ` claude-code ` | ` hst_18c7351ee06e ` | ` dana@example.com ` | ` trifecta ` | 100 | ` not-compared ` | 5 |
| ` agt_67367fb1fb46 ` | ` claude-code ` | ` hst_18c7351ee06e ` | ` sam@example.com ` | ` none ` | 0 | ` not-compared ` | 0 |
```

**Day 30: something loosened.** Sam set `defaultMode` to `bypassPermissions`
and allowed `Bash(*)`. After collecting again, `muster diff` says so:

```
## Mode and permission changes

- ` agt_67367fb1fb46 ` ` /modes/user.permission_mode `: ` default ` to ` bypassPermissions `
...
## New findings

- **high, MS-030** ` fnd_fc5937e66f4e ` on ` ctx_22beeabd4b33 `: ` permission mode bypassPermissions lets tools that write or run code act without asking `
- **high, MS-110** ` fnd_d00c81e72b62 ` on ` prm_16fda4958824 `: ` new allow rule Bash(*) allows every command or tool `
```

**A bad day: a workflow a stranger can talk to.** The example workflow runs on
`issue_comment` with `contents: write` and an `NPM_TOKEN`. As a check in a
build, this exits 1:

```
$ ./muster repo examples/office/shop-web --tenant acme --fail-on critical
repo shop-web: 1 file(s) read, 1 agent(s), 5 finding(s)
...
critical MS-070 .github/workflows/triage.yml:8  untrusted trigger issue_comment starts an agent with secrets NPM_TOKEN and a token that may write (contents: write)
         subject agt_20d35a8195f8
...
[exit 1]
```

## A first census in five minutes

Download the archive for your machine and `SHA256SUMS` from the
[v0.1.1 release](https://github.com/Vasant18/Muster/releases/tag/v0.1.1), check
it, then unpack it **as yourself**. Muster refuses to read files that belong to
another account. You can also build the same archives from a checkout with
`make dist` (Go 1.27 or later); two builds come out byte for byte the same.

```
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf muster-v0.1.1-linux-arm64.tar.gz
cd muster-v0.1.1-linux-arm64
export MUSTER_HOME=$PWD/demo-home

./muster tenant init acme --name "Acme Ltd"
./muster collect --key demo-home/tenants/acme/keys/collection.key --tenant acme \
    --home examples/office/homes/dana --home examples/office/homes/sam --out bundles
./muster import --tenant acme bundles/*.muster.tgz
./muster repo examples/office/shop-web --tenant acme
cp examples/office/owners.csv demo-home/tenants/acme/
chmod 600 demo-home/tenants/acme/owners.csv
./muster census --tenant acme
./muster report --tenant acme
```

The last two commands print:

```
snapshot 20261227T072932Z-cbe22783d653.json.gz: 1 host(s), 1 repo(s), 10 finding(s)
.../demo-home/tenants/acme/reports/20261227T072932Z/audit.csv
.../demo-home/tenants/acme/reports/20261227T072932Z/census.json
.../demo-home/tenants/acme/reports/20261227T072932Z/report.html
.../demo-home/tenants/acme/reports/20261227T072932Z/report.md
```

Open `report.html`. To hand a client a summary in plain words, with your own
name and logo (`msp_name` and `msp_logo` in `tenant.toml`), run
`./muster report --tenant acme --format client`. For a quick look at your own machine instead:
`./muster collect --list` shows every path Muster would read, then
`./muster scan` and `./muster report --tenant local`. To run the census on a
schedule, have your own scheduler start `muster watch`, which writes what
changed to a folder and says when a run was missed
([operate.md](docs/operate.md#on-a-schedule)).

## How it works

**Collect, then carry.** On each machine, `muster collect` reads a fixed list of
paths, replaces secrets, and writes one `.muster.tgz` with a manifest and a
`.sha256`. A secret becomes `MUSTER-REDACTED-<length>-<fingerprint>`. The
fingerprint is keyed with the customer's own key, so the census can say two
places hold the same token without knowing the token. You move the file; Muster
never does. With `--processes FILE` it also keeps a process list that you made,
so that the census can mark the agents it shows running; Muster never reads the
process table itself.

![Collection: an allow list, a check of each path before opening it, redaction, and one bundle per machine](docs/diagrams/muster-collect.png)

Where the binary cannot run, the two scripts in the diagram write the same
bundle. They redact line by line; the import does the second, structural pass
for them.

**Verify, then analyse.** The analyst machine checks the digests, limits, tenant
and key of each bundle before reading it. Files are parsed into records, and
49 rules run over them. Every string that came from a customer file is escaped
on the way out and shown as quoted data.

![The pipeline from an allow list on the customer host to escaped reports on the analyst machine](docs/diagrams/muster-pipeline.png)

**Keep every census.** Each run writes a new snapshot. `muster diff` compares
two of them field by field, and a loosened mode, a re-pointed server or a weaker
pin becomes a finding of its own.

![Snapshots, the changes that raise findings, and the order of the weekly diff](docs/diagrams/muster-census.png)

## What it reads

| Tool | Files | State |
|---|---|---|
| Claude Code | settings (user, project, managed) with the sandbox, auto mode and skill overrides; `.claude.json`, `.mcp.json`, `CLAUDE.md`, skills, subagents; plugins and what each loads | ready |
| Claude Desktop | `claude_desktop_config.json` | early |
| Cursor | `mcp.json`, rules | early |
| VS Code | `mcp.json`, `settings.json` | early |
| GitHub Copilot | `mcp-config.json`, `config.json`, instruction and agent files | early |
| Codex CLI | `config.toml`, `AGENTS.md`, skills | early |
| Gemini CLI | `settings.json` with approval mode, tool rules and servers; `GEMINI.md` | early |
| OpenClaw | `openclaw.json` with the gateway, channels and keys; skills | early |
| Background services | systemd units, launchd property lists, Compose files that run an agent | early |
| Repositories | workflows, composite actions, package manifests, Dockerfiles, agent framework imports; hidden text in instruction, rule and skill files | ready |

"Early" means the file shapes come mostly from documentation and have not been
confirmed against many real installs. [docs/collect.md](docs/collect.md) lists
the version behind each.

Instruction files (`CLAUDE.md`, Cursor rules, Copilot instruction and agent
files, `AGENTS.md`, `GEMINI.md`) are scanned for hidden text only; Muster does
not judge what they say, except that MCP servers declared in a Copilot agent
file are read and judged like any other server.

A Claude Code with no `defaultMode` is read as being in auto mode, which is how
current versions start; set it to say which mode you mean
([why](docs/architecture/collectors.md#claude-code-the-starting-mode)).

Credential files such as `.codex/auth.json` are never copied. Only their size,
mode, time and top-level key names are recorded. History, transcripts, sessions
and caches are never read.

## What it never does

- It never opens a network connection. The binary contains no network code, and
  a test fails the build if some appears.
- It never runs a command, hook or server named in a file, and starts no other
  program.
- It never follows a symbolic link, and never changes a file it reads.
- It never writes a secret it recognised into a bundle, snapshot, report or log.
- It never mixes two customers: each has its own directory and key, and a bundle
  from another tenant is refused.

## What you get

| Capability | State |
|---|---|
| Census of agents, owners, tools, servers and credentials | ready |
| Trifecta check and 49 rules, labelled with OWASP Agentic, OWASP MCP and MITRE ATLAS IDs ([rules](docs/architecture/analysis.md)) | ready |
| Reports in HTML, Markdown, JSON and CSV | ready |
| Differences between censuses, and accepted risks with an expiry date | ready |
| Comparison with a registry file (unknown and stale agents) | ready |
| Collection kit holding the binary and one customer's key | ready |
| Plan file that registers agents in AgentShield, for a person to review and run | early |
| Findings for a SIEM (JSON lines, CEF) and a CSV that ticket systems import, one ticket per finding with its fix | ready |
| `sh` and PowerShell scripts that write a bundle | early |
| Windsurf, Cline, Roo Code, Continue and Goose setups, read from their documented file layouts | early |
| Zed setups, and the outside agents Zed and JetBrains start, read from their documented file layouts | early |
| JetBrains AI Assistant rules; its own MCP servers are reported as not read | early |
| Importing SaaS grant exports | planned |
| Importing Zeek, proxy and VEIL network logs, and `MS-040` for AI traffic nobody explains | early |
| One summary per customer for an MSP (`muster msp`): counts and scores, no names unless a customer allows it | ready |
| Importing n8n, Zapier and Agentforce exports | ready |
| Importing cloud inventories (AWS, Azure, Google Cloud, Kubernetes) | ready |

## Configuration

Muster works with no configuration file. All settings and file formats are in
[docs/configure.md](docs/configure.md).

| Setting | Default | Meaning |
|---|---|---|
| `MUSTER_HOME` | `~/.muster`, `%LOCALAPPDATA%\muster` on Windows | Where tenants, keys, bundles and reports live |
| `MUSTER_TENANT` | none | Tenant to use; not needed when there is only one |
| `MUSTER_COLLECT_KEY` | `collect.key` beside the binary | File holding the collection key |
| `host_stale_days` | 30 | Days before an uncollected machine counts as stale |
| `registry_stale_days` | 30 | Days before an unmatched registry entry is reported |
| `accept_max_days` | 365 | Longest life of an accepted risk |
| `expected_hosts` | not set | Lets the report say how many machines are missing |
| `msp_name`, `msp_logo` | not set | Your name and a PNG or JPEG logo on the client report (`--format client`) |
| `--fail-on` | `none` | Exit 1 when `scan`, `repo`, `census` or `report` finds this severity or worse |

## Running it for real

- **Needs:** one analyst machine (macOS, Linux or Windows), no database, no
  server, no network. Collection needs only the binary on each machine.
- **Size:** a simulated company of 500 machines and 3000 agents took 34.5 s and
  243 MB of memory, including writing the test world.
- **One company:** `muster tenant kit` makes a folder to hand out; each person
  sends back one file. **A service provider:** one tenant per customer.
- **Data:** everything is under `MUSTER_HOME`, readable by you only. Back up
  that directory; it holds the keys.
- **Logs:** messages go to stderr; there are no log files. Exit codes are 0 ok,
  1 findings, 2 usage, 3 refused, 4 internal error.

Install and topologies are in [docs/deploy.md](docs/deploy.md). Upgrades,
backup, restore and common failures are in [docs/operate.md](docs/operate.md).

## Security model

Every file Muster reads is treated as written by an attacker. Reads are limited
in size and depth, links are recorded and not followed, and report text is
escaped for the place it lands. Details are in
[docs/threat-model.md](docs/threat-model.md). What Muster reads, keeps and
deletes is in [docs/data-handling.md](docs/data-handling.md).

It does **not** protect you from these:

- A machine you never collected, or a tool Muster does not know. Absence from
  the census is not proof of absence.
- Someone who controls a machine and changes its files before you collect.
- A secret in a shape no redactor recognises. Treat bundles as sensitive.
- What an agent actually did. This is configuration, not behaviour, and not a
  replacement for runtime controls, tool-poisoning scanners or secret scanners.

Other limits: tool formats change between versions, the catalogue of known
servers is finite, the trifecta check is about which tools exist rather than
what a model will do, and owner attribution is a hint to confirm.

## Measured

`muster eval <world>` builds a made-up company with known answers and scores the
census against it. **One author wrote both the detection rules and the simulated
worlds**, so these numbers show the rules do what was intended, not how they do
on your machines. Measured on an 8-core Apple M2 laptop with 16 GB.

| World | Findings matched | Trifecta matched | Harmless look-alikes flagged |
|---|---|---|---|
| small-office | 13 of 13 | 5 of 5 | 0 of 1 |
| lookalikes | 10 of 10 | 4 of 4 | 0 of 4 |
| large (500 machines) | 100 of 100 | 100 of 100 | 0 of 2900 |

## Works with

**AgentShield**: `muster registry FILE` compares the census with an export of
its agent list, and `muster export agentshield-plan` writes a script of
registration commands. `muster export veil-policy` writes a draft starting
policy for VEIL from the servers the agents use (an allow list, denied
tools, and what to ask a person about). Muster never runs or applies them.
Anything else can read
`census.json` or `audit.csv`.

**A SIEM and a ticket system**: `muster export siem-jsonl`, `siem-cef` and
`tickets-csv` write the open findings of the latest census, each with a stable
ID, so the same finding is never opened as a ticket twice. `--include
accepted,closed` adds the accepted findings and the ones the census closed
since the one before, so a ticket can be closed. A finding in a file that was
not fully read this time is not written as closed. Text from files is made safe
for each format.

## Inside

![Package layers: the command, the packages that touch files, the pure core and the base](docs/diagrams/muster-packages.png)

[DESIGN.md](DESIGN.md) explains the problem and the data model,
[docs/architecture/](docs/architecture/) the formats, commands and test plan,
and [docs/research.md](docs/research.md) the research behind them.
`make check` runs vet, tests, safety tests, fuzzing, a format check and a
repository audit; the script tests take about 60 minutes on a Mac.

## Status and support

Version 0.1.1, an early release that has had **no independent audit**. It has
been run on macOS and Linux (arm64). The amd64 and
Windows binaries are built but have not been run. The PowerShell script has
been run with PowerShell 7 on Linux and never on Windows. No archive is
code-signed.

What comes next, with what each part must prove before it ships, is in the
[roadmap](docs/architecture/build-plan.md#after-v010).

Report security problems as described in [SECURITY.md](SECURITY.md).
Which versions get fixes, how files change between releases and how a fix
reaches you are in [docs/support.md](docs/support.md).
Changes are in [CHANGELOG.md](CHANGELOG.md), and
[CONTRIBUTING.md](CONTRIBUTING.md) says how to help.

## Licence

See [LICENSE](LICENSE).
