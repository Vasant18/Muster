# Configure

Muster works with no configuration file. Everything here is optional except the
tenant, which `muster scan` makes for you.

## Environment variables

| Name | Default | Meaning |
|---|---|---|
| `MUSTER_HOME` | `~/.muster`; `%LOCALAPPDATA%\muster` on Windows | Directory holding tenants, keys, bundles, snapshots and reports. It must not be readable by group or others |
| `MUSTER_TENANT` | none | Tenant to use. `--tenant` wins over it. With only one tenant, neither is needed |
| `MUSTER_COLLECT_KEY` | none | Path of the collection key file, used by `collect`. The variable holds a path, never the key |
| `SOURCE_DATE_EPOCH` | none | Fixes the date of `muster sim` worlds and of builds |

## The collection key

`muster collect` takes the key from the first of: `--key FILE`,
`MUSTER_COLLECT_KEY`, a file named `collect.key` beside the binary. The file
holds 1 to 64 bytes. It is refused if it is a link, is not a regular file, or can
be read by group or others.

With no key, the bundle is still written, but its fingerprints match nothing
outside it and no tenant will import it.

## Command options

| Option | Commands | Default | Meaning |
|---|---|---|---|
| `--tenant SLUG` | most | the only tenant | Which customer |
| `--fail-on LEVEL` | `scan`, `repo`, `census`, `report` | `none` | Exit 1 if an open finding is at `info`, `low`, `medium`, `high` or `critical`, or worse |
| `--out DIR` | `collect`, `tenant kit`, `sim` | | Where to write |
| `--home DIR` | `collect` | your home, or every home as root or Administrator | Collect this home; may repeat |
| `--projects DIR` | `collect` | the projects Claude Code lists | Also collect this project; may repeat |
| `--list` | `collect` | | Show what would be read, and read nothing |
| `--authors FILE` | `repo` | | Who committed the workflows, for owner hints |
| `--format LIST` | `report` | `html,md,json,csv` | Which reports to write |

The full command line is in [architecture/cli.md](architecture/cli.md).

## Files in a tenant

Each tenant is the directory `MUSTER_HOME/tenants/<slug>/`. `tenant init` writes
`tenant.toml` and the key. The other files are yours to add. Every one of them
must be a regular file that only you can read (`chmod 600`), or the command
stops with `refused: loose-mode`.

### tenant.toml

```toml
schema = "muster.tenant/1.3"
name = "Acme Ltd"
slug = "acme"
created = "2027-01-02T09:00:00Z"
host_stale_days = 30
registry_stale_days = 30
accept_max_days = 365
expected_hosts = 12
require_signed_bundles = false
show_hostnames_in_msp_view = false
msp_share_names = false
skill_sources_allowed = ["github.com/acme/skills"]
saas_accounts = ["google:acme.example", "github:acme"]
lowcode_accounts = ["n8n:automation.acme.example", "zapier:acme", "agentforce:00D5g000001AbCdEAK"]
network_sources = ["zeek:hq-sensor", "proxy:zscaler", "veil:ci-runners"]
network_scope = ["10.20.0.0/16", "2001:db8:20::/48", ".corp.acme.example"]
network_shared = ["10.20.0.53"]
msp_name = "Northwind IT"
msp_logo = "branding/logo.png"
cloud_accounts = ["aws:123456789012", "gcp:acme-agents"]
```

| Key | Default | Range | Meaning |
|---|---|---|---|
| `name` | set by `tenant init` | | Name shown in reports |
| `slug` | set by `tenant init` | `a-z`, `0-9`, `-`; up to 40 | Must match the directory name |
| `host_stale_days` | 30 | 1 to 365 | A machine not collected for longer is "stale" |
| `registry_stale_days` | 30 | 1 to 365 | A registry entry with no matching agent for longer is reported |
| `accept_max_days` | 365 | 1 to 730 | Longest life of an accepted risk |
| `expected_hosts` | not set | | How many machines you expect; reports show how many are missing |
| `require_signed_bundles` | `false` | `true` or `false` | `muster import` takes only sealed bundles signed by a key of this tenant's signed kits (`muster tenant kit --signed`); a plain bundle is refused as `unsigned`. A value that is not `true` or `false` counts as `true`, as does the key written in other capitals or placed under a table such as `[[saas_accounts]]`, and a `tenant.toml` that cannot be read stops the import. A build from before `muster.tenant/1.3` ignores the key |
| `show_hostnames_in_msp_view` | `false` | | `muster msp` may name this tenant's stale hosts. Off: counts only |
| `msp_share_names` | `false` | | `muster msp` may name this tenant's top agents and its stale repositories and accounts. Off: counts only |
| `msp_name` | not set | up to 100 characters, one visible line | Your name, as the MSP, on the client report. A value with a control or invisible character stops every command with `refused: bad-name` |
| `msp_logo` | not set | a path under the tenant folder | A PNG or JPEG for the client report's header, up to 256 KiB and 1024 by 1024 pixels. Put it in a folder of the tenant (`branding/logo.png`) with mode 600. SVG is not accepted. A logo that cannot be used does not stop the report: the report says so and `muster report` names the reason on stderr |
| `skill_sources_allowed` | none | | Skill sources you trust, added to the built-in `github.com/anthropics/skills`. An entry covers the paths under it |
| `network_sources` | none | up to 100 | The sensors, proxies and VEIL planes `import-network` may read: `zeek:NAME`, `proxy:NAME`, `veil:PLANE` |
| `network_scope` | none | up to 1,000 | The addresses (CIDR) and name suffixes (with a leading dot) that are yours. An import with none is refused |
| `network_shared` | none | up to 1,000 | Addresses that stand for many machines (a resolver, a NAT gateway, a proxy). Their traffic is reported, never joined to a machine |
| `network_window_days` | 30 | 1 to 90 | How far back network usage counts |
| `network_address_days` | 1 | 1 to 7 | How long a machine's recorded address is evidence of it |
| `cloud_accounts` | none | `provider:account` | Cloud accounts and clusters this tenant owns; `import-cloud` takes only these. The provider is `aws`, `azure`, `gcp` or `kubernetes` |

Keys that Muster does not know are ignored, so check the spelling.

### owners.csv

Says who owns each account. UTF-8, with a header row.

```
account,email,team,shared
dana,dana@example.com,platform,false
build,,,true
```

| Column | Also accepted | Meaning |
|---|---|---|
| `account` | `user`, `username`, `login`, `sam_account_name` | Account name on the machine |
| `owner` | `email`, `mail`, `upn`, `person` | The person |
| `team` | `department`, `group` | Optional |
| `shared` | `is_shared` | `true` marks a shared account, which is never an owner |

Other columns are ignored and listed. A cell starting with `=`, `+`, `-`, `@`, a
tab or a carriage return is treated as text.

For a cloud agent, `account` is `cloud:<provider>:<account>:<resource>`, as the
census names it; the row is used when the resource has no owner tag.

### code-links.csv

Says which repository holds the code that a cloud agent runs, when the resource
carries no `muster-repo` tag, label or annotation. UTF-8, with a header row and
the two columns `agent` (`cloud:<provider>:<account>:<resource>`) and `repo`
(the repository's name as `muster repo` scanned it).

```
agent,repo
cloud:aws:123456789012:arn:aws:bedrock:us-east-1:123456789012:agent/ABCDEFGHIJ,support-bot
```

A row that names a repository that was not scanned, or whose agent does not
start with `cloud:`, is listed and ignored. A name that only looks like the
agent's name never links them.

### accepted.toml

Risks you have decided to live with. `muster accept` writes this file; you can
also edit it.

```toml
schema = "muster.accepted/1.0"

[[accept]]
rule = "MS-031"
match = { tool = "claude-code", rule_text = "Bash(npm test:*)" }
reason = "Allowed test command"
by = "bob@example.com"
created = "2027-01-08"
expires = "2027-07-08"
```

Each entry needs `rule`, `reason`, `by`, `created`, `expires` and either
`subject` (a record ID from the report) or `match`. `match` takes `tool`,
`agent_name`, `server_package`, `rule_text`, `repo` and `workflow`, compared
exactly. `expires` may be at most `accept_max_days` after `created`. Accepted
findings stay in the report and do not count towards `--fail-on`.

### registry.json and registry-map.toml

`muster registry FILE` loads a list of the agents you have registered:

```json
[
  {"name": "release-bot", "owner": "dana@example.com", "roles": ["ci"],
   "attrs": {}, "status": "active"}
]
```

The next census reports agents that are not on the list. Where the names differ,
tie them together:

```toml
schema = "muster.registry-map/1.0"

[map]
"agt_3f9a0c1d2e4b" = "release-bot"
```

### weights.toml

Changes how findings are scored. The score only sorts the report.

```toml
schema = "muster.weights/1.0"

[points]
"MS-001.critical" = 40
"MS-020.stdio" = 12

[modifiers]
autonomous_outbound = 1.5
sandboxed_no_network = 0.5
```

A point key is a rule ID and one of `info`, `low`, `medium`, `high`, `critical`,
`stdio` or `remote`, with a value from 0 to 100. `autonomous_outbound` is from 1
to 2 and `sandboxed_no_network` from 0 to 1. Unknown keys are refused.
`muster rules` lists each rule with its points.

## Catalogue

The list of known servers and agents is built into the binary. A local
`catalog.local.toml` is described in the design documents but is **not read by
this release**.
