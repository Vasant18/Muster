# Deploy

Muster is one program with no server, database or network use. Deploying it
means putting the binary on an analyst machine and getting one bundle back from
each machine you want in the census.

## Requirements

| Where | Needs |
|---|---|
| Analyst machine | macOS, Linux or Windows; room for bundles, snapshots and reports |
| Collected machine | the binary; nothing is installed and nothing stays running |
| Building from source | Go 1.27 or later, `make` |

Builds exist for macOS, Linux and Windows on amd64 and arm64. Only macOS arm64
and Linux arm64 have been run. The archives are not code-signed, so macOS
Gatekeeper and Windows SmartScreen may warn about or block a binary that was
downloaded.

## Install

Download the archive for the machine and `SHA256SUMS` from the
[v0.1.1 release](https://github.com/Vasant18/Muster/releases/tag/v0.1.1), check
it and install the binary:

```
shasum -a 256 -c SHA256SUMS --ignore-missing
tar -xzf muster-v0.1.1-linux-arm64.tar.gz
sudo install -m 755 muster-v0.1.1-linux-arm64/muster /usr/local/bin/muster
```

The same archives can be built from a checkout of the `v0.1.1` tag with
`make dist`; `make reproducible` checks that two builds are byte for byte equal.
Later releases also carry an SBOM and a build provenance statement, and
`make verify-release` rebuilds a release and checks them: see [release.md](release.md).

To try the examples in the archive, unpack it as yourself: Muster skips files in
a home folder that belong to another account.

### Container image

For the analyst side only; collecting needs the files of the real machine.

```
make docker
docker run --rm --network none --user "$(id -u):$(id -g)" \
    -e MUSTER_HOME=/data/muster -v "$PWD/data":/data muster:v0.1.1 version
```

Create `data/` first, so that it belongs to you. There is no compose file
because there is no service to run.

## Choose how to run it

| Topology | Use it when | Commands |
|---|---|---|
| One machine | a first look | `muster scan`, `muster report --tenant local` |
| One company | you look after your own people | `tenant init`, `tenant kit`, `import`, `census`, `report` |
| Service provider | several customers | the same, one tenant per customer |

A service provider keeps every customer apart: each tenant has its own
directory and collection key, and a bundle made for one is refused by another.
There is no view across customers in this release.

## A company of 50

1. **Set up the analyst machine.**

   ```
   muster tenant init acme --name "Acme Ltd"
   muster tenant kit --out ./kits
   ```

   The kit is a folder with the binary, the two scripts, a `README.txt` for the
   person running it and `collect.key`. It carries the platforms whose binaries
   sit next to `muster` under the names `muster-darwin-arm64`,
   `muster-darwin-amd64`, `muster-linux-amd64`, `muster-linux-arm64` and
   `muster-windows-amd64.exe`. With none there, it carries only the running
   build. Copy the binaries out of the other archives under those names before
   making a kit for a mixed fleet. Windows on arm64 has no kit binary.

2. **Hand out the kit privately.** It holds the customer's collection key.

3. **Each person runs two commands** in the kit folder, shown in its
   `README.txt`: first with `--list`, which reads nothing, then without. They
   send back the `.muster.tgz`, and give the digest in the `.sha256` file by a
   different channel. Then they delete the kit.

4. **Add the repositories.** For each checkout: `muster repo PATH --tenant acme`.

5. **Name the owners.** Export accounts from your directory into `owners.csv`
   (see [configure.md](configure.md)), put it in the tenant directory and
   `chmod 600` it. Set `expected_hosts = 50` in `tenant.toml`, so the report
   says how many machines are still missing.

6. **Take the census.**

   ```
   muster verify inbox/*.muster.tgz
   muster import --tenant acme inbox/*.muster.tgz
   muster census --tenant acme
   muster report --tenant acme
   ```

7. **Repeat** weekly or monthly, then `muster diff --tenant acme`.

## Sizing

| What | Measured |
|---|---|
| 500 machines, 3000 agents, on an 8-core Apple M2 laptop with 16 GB | 34.5 s and 243 MB peak memory, including writing the 15 MB test world |
| Bundle from one example home with two files | about 1 KB |
| Snapshot of the example office, one machine and one repository | 7 KB |
| HTML, Markdown and JSON reports of the same | 17 KB, 10 KB, 55 KB |

Real machines have larger configuration files than the examples. A snapshot and
a report set are added by every run and are never removed by Muster.

## Collect on a Linux server on a schedule

Run as root, `muster collect` reads every home under `/home` and the system
files. This unit writes one bundle a week for you to fetch. The `ExecStart`
command has been run; **the unit and timer have not been run under systemd**, so
try them with `systemctl start muster-collect` before relying on them.

Put the collection key in `/etc/muster/collect.key`, owned by root, mode 0600.

`/etc/systemd/system/muster-collect.service`:

```
[Unit]
Description=Collect agent configuration for the census

[Service]
Type=oneshot
ExecStart=/usr/local/bin/muster collect --key /etc/muster/collect.key --tenant acme --out /var/lib/muster/outbox
UMask=0077
StateDirectory=muster
StateDirectoryMode=0700
NoNewPrivileges=yes
PrivateNetwork=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
```

`/etc/systemd/system/muster-collect.timer`:

```
[Unit]
Description=Weekly collection for the census

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
```

```
sudo systemctl daemon-reload
sudo systemctl enable --now muster-collect.timer
```

Bundles collect in `/var/lib/muster/outbox`; delete them once they are imported.
