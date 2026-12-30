# Operate

Muster runs only when you run it. There is no service to watch and nothing to
restart.

## Health

| Check | How |
|---|---|
| Which build is this | `muster version` |
| Is a bundle intact | `muster verify BUNDLE` |
| Did every machine report | the coverage line at the top of each report; set `expected_hosts` |
| Which machines are old | the report lists hosts not collected within `host_stale_days` |
| Were files missed | `muster verify` shows the files a bundle skipped; reports list files that could not be parsed |

`muster collect` exits 0 even when it had to skip every file. Read its messages,
or check the bundle with `muster verify`.

## Logs and exit codes

Messages go to stderr. There are no log files. When you run Muster on a
schedule, keep the output with your scheduler.

| Exit | Meaning |
|---|---|
| 0 | done |
| 1 | done, with findings at or above `--fail-on` |
| 2 | usage error |
| 3 | input refused |
| 4 | internal error |
| 5 | `muster watch` only: done, and a run was missed |
| 6 | `muster watch` only: another run of the tenant was in progress |

## A weekly round

```
muster import --tenant acme inbox/*.muster.tgz
muster census --tenant acme
muster diff --tenant acme
muster report --tenant acme
```

Importing the same bundle twice does nothing and says `already imported`.

## On a schedule

`muster watch` is one run: it imports what you give it, takes a census, and writes
what changed since the census before to a folder. It never loops and never
schedules itself; your scheduler starts it. The full steps are in
[cli.md](architecture/cli.md#watch-in-detail).

```
muster watch --tenant acme --out /var/muster/acme-watch --inbox /var/muster/inbox \
  --expect-every 25h --format md,json
```

Each run writes `acme-diff-<census time>-<digest>.md` (and `.json`); the first run
of a tenant writes `acme-baseline-…` instead of an empty diff. Run the same census
again and it writes nothing and says `nothing new`. Keep the folder private: the
files name agents, owners and paths. Muster deletes no bundle of the inbox, no
snapshot and no watch file, so remove old ones yourself; `--collect` stores one
more bundle each run. The inbox takes plain and sealed bundles. When you turn on
`require_signed_bundles`, take the plain ones out of it: each would be refused in
every run.

A run is **missed** when the time since the last census is longer than
`--expect-every`. Set it a little above the interval of the schedule (25h for a
daily job). The run still happens, the header of its file says `MISSED RUN` with
the gap, the diff covers the whole gap, and the exit code is 5. Make your
scheduler alert on a code other than 0. Code 6 means the tenant's previous run
had not finished, so this run did nothing; code 3 means something was refused or
left out (read stderr); a run is never retried by Muster.

A bundle stays in the inbox after it is imported. Muster reads the ones it does
not hold yet first, so old ones do not get in the way, but remove them from time
to time: at most 1000 are read in a run. A bundle that is refused stays too, and
makes every run exit 3 until you remove it.

The launchd example was run once on macOS from a throwaway folder and label (with
`RunAtLoad` in place of the calendar trigger, and other paths) and removed
again: it imported a bundle, wrote the baseline, and a second start wrote a diff.
The cron, systemd and Task Scheduler examples were not run: read them as a
starting point and test them on your own machine first. Change every path.

cron (`crontab -e`), every day at 02:30; `MAILTO` receives what cron captures:

```
MUSTER_HOME=/var/muster
30 2 * * * /usr/local/bin/muster watch --tenant acme --out /var/muster/acme-watch --inbox /var/muster/inbox --expect-every 25h
```

launchd (`~/Library/LaunchAgents/com.example.muster-watch.plist`; load it with
`launchctl bootstrap gui/$(id -u) <file>`):

```
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.muster-watch</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/muster</string><string>watch</string>
    <string>--tenant</string><string>acme</string>
    <string>--out</string><string>/Users/me/muster/acme-watch</string>
    <string>--inbox</string><string>/Users/me/muster/inbox</string>
    <string>--expect-every</string><string>25h</string>
  </array>
  <key>EnvironmentVariables</key><dict><key>MUSTER_HOME</key><string>/Users/me/.muster</string></dict>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>2</integer><key>Minute</key><integer>30</integer></dict>
  <key>StandardErrorPath</key><string>/Users/me/muster/watch.log</string>
</dict></plist>
```

systemd (`muster-watch.service` and `muster-watch.timer` in
`~/.config/systemd/user/`; enable with `systemctl --user enable --now
muster-watch.timer`). A service that exits with 5 shows as failed, which is what
you want to see:

```
# muster-watch.service
[Unit]
Description=Muster watch run
[Service]
Type=oneshot
Environment=MUSTER_HOME=%h/.muster
ExecStart=/usr/local/bin/muster watch --tenant acme --out %h/muster/acme-watch --inbox %h/muster/inbox --expect-every 25h

# muster-watch.timer
[Unit]
Description=Muster watch, daily
[Timer]
OnCalendar=*-*-* 02:30:00
Persistent=false
[Install]
WantedBy=timers.target
```

Leave `Persistent` off: a timer that runs missed jobs when the machine wakes
would hide the missed run behind a late one.

Windows Task Scheduler (PowerShell, run as the user that owns `MUSTER_HOME`):

```
$action  = New-ScheduledTaskAction -Execute 'C:\muster\muster.exe' -Argument 'watch --tenant acme --out C:\muster\acme-watch --inbox C:\muster\inbox --expect-every 25h'
$trigger = New-ScheduledTaskTrigger -Daily -At 2:30am
Register-ScheduledTask -TaskName 'Muster watch' -Action $action -Trigger $trigger
```

Set the task's "do not start a new instance" option, and do not let it run
missed starts. The Windows lock is built and cross-compiled, and has not run.

## A report for your client

Set `msp_name` and, if you have one, `msp_logo` in the client's `tenant.toml`
([configure.md](configure.md#tenanttoml)), then:

```
muster report --tenant acme --format client
```

This writes `client-report.html` and `client-report.md` next to the other
report files. The page is for the client: the risk in plain words, the change
since the last check, and at most five things to fix first. If the logo cannot
be used (an SVG, a file that is too large, a path outside the client's folder),
the command says why on stderr and the report is made without it.

## SaaS exports

List the account in `tenant.toml` (`saas_accounts = ["microsoft:<directory ID>"]`),
export the files as [saas.md](architecture/saas.md) describes, then:

```
muster import-saas microsoft --tenant acme --account <directory ID> \
  entra-service-principals=sp.json entra-grants=grants.csv entra-users=users.csv
muster census --tenant acme
```

The account is the directory ID for `microsoft`, the primary domain for `google`,
the workspace ID for `slack`, the organisation login for `github` and the org
host name for `okta`. Copilot Studio uses `microsoft` and
`copilot-studio-inventory=inventory.json`; GitHub uses `github-installations`
(save with `gh api --paginate --slurp`) and `github-audit`; Slack uses
`slack-apps` and `slack-approved-apps`; Okta uses `okta-apps`, `okta-grants`,
`okta-users`, `okta-owners` and `okta-ai-agents`.

The command prints what it could not read. A set cut short (a next-page marker
still open) is refused unless you give `--partial`; such an import never removes
an agent an earlier complete import had. Run it again with a newer export to
update an account.

## Low-code platform exports

List the account in `tenant.toml` (`lowcode_accounts = ["n8n:<instance>"]`,
`zapier:<account>` or `agentforce:<org ID>`), export the files as
[lowcode.md](architecture/lowcode.md) describes, then:

```
muster import-lowcode n8n --tenant acme --account <instance> \
  n8n-workflows=n8n-workflows.json n8n-users=n8n-users.json
muster import-lowcode agentforce --tenant acme --account <org ID> \
  sf-org=sf-org.json agentforce-metadata=./metadata
muster census --tenant acme
```

A workflow, a Zap or an agent is read as data and never run. The command stores
only the fields Muster reads; credential values and code are not kept. An
export cut short (a next-page marker, or a Zapier export without `--complete`)
is refused unless you give `--partial`; a partial import never removes an agent
that an earlier complete import had. An Agentforce metadata folder is read
without following links: a link makes the import partial. The report lists the
rules the platform's files cannot decide.

## Network logs

List the source, the addresses and names that are yours, and any shared address
(a resolver, a NAT gateway) in `tenant.toml`:

```
network_sources = ["zeek:hq-sensor", "proxy:zscaler"]
network_scope   = ["10.20.0.0/16", ".corp.acme.example"]
network_shared  = ["10.20.0.53"]
```

Export the logs as [network.md](architecture/network.md) describes, then:

```
muster import-network --tenant acme --source zeek:hq-sensor \
  zeek-dns=dns.log.gz zeek-conn=conn.log.gz
muster import-network --tenant acme --source proxy:zscaler --tz Europe/Berlin \
  --covers 2027-01-07T00:00:00Z..2027-01-08T00:00:00Z proxy-csv=urls.csv
muster census --tenant acme
```

The logs are read once and not kept; the import holds counts. A set that may be
cut short is refused unless you give `--partial`, a window that overlaps an
earlier import of the same source is refused, and the same files again do
nothing. A client is joined to a host by its name, or by a row of
`tenants/<slug>/network-clients.csv` (header `client,host`, a client such as
`addr:10.20.1.5` and a host ID); never by a guess. A log shows only what its
sensor saw, so a host with no traffic is "not seen", not "does not use AI".

## Cloud exports

List the account in `tenant.toml` (`cloud_accounts = ["aws:123456789012"]`; the
provider is `aws`, `azure`, `gcp` or `kubernetes`), run the export steps of
[cloud.md](architecture/cloud.md) as the cloud's administrator, then:

```
muster import-cloud aws --tenant acme --account 123456789012 \
  aws-agents=agents.json aws-roles=roles.json aws-tags=tags.json
muster census --tenant acme
```

The command prints what it could not read. A set cut short is refused unless
you give `--partial`; such an import never removes an agent an earlier import
had. `--location` says which places (regions, clusters' namespaces) the set
covers: a newer import removes agents only from the places it covers. To say
that an agent runs the code of a scanned repository, tag the resource
`muster-repo` or add a row to `tenants/<slug>/code-links.csv` with the columns
`agent` (`cloud:<provider>:<account>:<resource>`) and `repo`.

## Accept a risk

```
muster accept MS-020 mcp_0123456789ab --reason "Reviewed" --by alice@example.com --days 90
```

The subject is the record ID shown with the finding. The next census applies it,
and it ends on the date printed.

## Change the collection key

Do this when a kit or `collect.key` may have reached someone who should not have
it.

```
muster tenant rotate-key --tenant acme
muster tenant kit --tenant acme
```

From then on, bundles made with the old key are refused. Hand out the new kit.

## Disk

Bundles, snapshots and reports are kept until you delete them. Old report
directories under `tenants/<slug>/reports/` can be removed at any time. Keep the
snapshots you want to compare against.

## Upgrade

1. Back up `MUSTER_HOME`.
2. Replace the binary. There is nothing to migrate within version 0.
3. Run `muster version`, then a census, then `muster diff`.
4. Make a new kit, so that collected machines use the same version.

A file written by a later major format is refused, not guessed at. To go back,
restore the backup and the old binary. [support.md](support.md) lists what each
file does when it is older or newer than the program.

## Back up and restore

Everything is in `MUSTER_HOME`. It holds the collection keys, so protect the
backup like a password store.

```
tar -czf muster-backup.tar.gz -C "${MUSTER_HOME:-$HOME/.muster}" tenants
```

Restore drill, worth doing before you need it:

```
mkdir -m 700 restored
tar -xzpf muster-backup.tar.gz -C restored
export MUSTER_HOME="$PWD/restored"
muster verify "$MUSTER_HOME"/tenants/acme/bundles/*/*.muster.tgz
muster census --tenant acme
muster diff --tenant acme
```

Every bundle should verify and the diff should show no change you cannot
explain. Then delete `restored` and unset `MUSTER_HOME`.

## Common failures

| Message | Cause | Fix |
|---|---|---|
| `refused: loose-mode` | A file or `MUSTER_HOME` can be read by group or others | `chmod 600` the file, `chmod 700` the directory |
| `refused: wrong-tenant` | The bundle was made for another customer, by `muster scan`, or without the collection key | Collect again with the key from the right tenant |
| `already imported` | The same bundle again | Nothing to do |
| `skipped …: foreign-owner` | The file belongs to another account than the home it was found through | Give the file back to the home's user, then collect again |
| `skipped …: other-home` | A user's project list names a folder in another user's home | Collect that home too, or name the folder with `--projects` |
| `no collection key` | No `--key`, `MUSTER_COLLECT_KEY` or `collect.key` | Pass the key, or use the kit |
| `no release binaries next to muster` | The kit holds only this platform | See [deploy.md](deploy.md#a-company-of-50) |

## Remove Muster

Delete the binary and `MUSTER_HOME`. On collected machines, delete the kit and
the bundles; nothing else was written.
