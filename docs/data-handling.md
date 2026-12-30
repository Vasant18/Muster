# Data handling

This page is for a privacy or security review before Muster is used on your
machines. It says what Muster reads, what it never reads, what it keeps, where
it keeps it, for how long, who can read it and how to delete it.

Every claim has a reference to the code or the test that makes it true.

- `internal/tenant/tenant.go#StoreBundle` is a Go file and a name declared in
  it.
- `TestNoNet` is a test.
- A link to another page in `docs/` is a page of this repository.

A test (`TestDataHandlingReferencesExist` in `cmd/muster`) fails when a file, a
name, a test or a link on this page does not exist. It does not prove that the
claim is true. The tests it names do that. Read their code if a claim matters
to you.

Muster is software that you run. It has no server, no account and no vendor
service. The organisation that runs it controls all the data it makes.

## Short answers

| Question | Answer |
|---|---|
| Does Muster send data anywhere? | No. The `muster` program has no network code, opens no port and starts no process. |
| What does it read? | Agent configuration files on a list that is built into the program, repository files, and exports you give it, among them a process list that you make. |
| Does it read prompts or chat history? | No. It reads instruction files such as `CLAUDE.md`, which people write for an assistant. See [what it never reads](#what-muster-never-reads-or-keeps). |
| Does it keep secret values? | It replaces the secret values it recognises before it writes anything. A secret it cannot recognise stays. See [known limits](#known-limits). |
| Where is the data? | In one folder, `MUSTER_HOME`. On macOS and Linux Muster refuses to run when others can read it. See [known limits](#known-limits) for Windows. |
| How long is it kept? | Until you delete it. Muster deletes nothing it stored. |
| How do I delete it? | Delete the folder of the tenant. There is no delete command yet. See [how to delete data](#how-to-delete-data). |
| Who else sees it? | Nobody. Muster has no sub-processor. |

## What Muster reads

### On a machine

`muster collect` (and `muster scan`, which collects this machine and imports
the result) opens a file only when an entry of the allowlist names it.

- The allowlist is `internal/catalog/data/allowlist.json`. It is built into the
  program and loaded by `internal/catalog/allowlist.go#AllowlistRules`. Each
  entry gives the tool, the operating system, the path and what kind of file it
  is.
- `muster collect --list` prints every path it would read and reads nothing
  (`TestCollectListReadsNothing`).
- `muster collect` prints each path to the error output before it reads it
  (`TestCollectFixtureHomeVerifies`).
- A file that is not on the list is never collected
  (`TestCollectFixtureHomeVerifies` plants one and looks for it in the bundle).
- As an ordinary user, Muster reads your home. As root or Administrator it
  reads every user's home (`cmd/muster/collect.go#defaultHomes`). It refuses a
  file that belongs to another account (`TestWalkForeignOwnerRefused`).
- Muster does not search the disk for projects. It takes project folders from
  the tools' own project lists and from `--projects`. It takes at most 200 per
  user (`cmd/muster/collect.go#maxProjectsPerUser`).
- It reads at most 5,000 files, each at most 8 MiB
  (`cmd/muster/collect.go#maxBundleFiles`, `cmd/muster/collect.go#maxCollectFile`;
  `TestCollectReportsEveryCountLimit`). It says when a limit cut the reading
  short.
- It does not follow links. It records the link and its target
  (`internal/walk/walk.go`; `TestWalkNeverFollowsLinks`,
  `TestWalkRaceSwapToLink`).

Besides file content, Muster records these facts:

| Fact | Why | Code |
|---|---|---|
| Host name, operating system, architecture | to name the machine in the census | `cmd/muster/collect.go#gather` |
| Names of the user home folders it read, and the account that ran it | to say whose file it is | `cmd/muster/collect.go#gather`, `cmd/muster/collect.go#ranAs` |
| Mode, owner ID, size and change time of each file | to find files that other users can read | `cmd/muster/collect.go#file` |
| On Linux, the machine ID from `/etc/machine-id` | to tell two machines with the same name apart | `cmd/muster/collect.go#machineID` |
| On Windows, the profile list entry of each home folder | to know which account owns the folder | `cmd/muster/uid_windows.go` |
| The names (not the content) of the files beside a `SKILL.md` | to tell whether a skill carries scripts | `cmd/muster/collect.go#skillFolder`; `TestSkillFolderNamesAreBounded` |

Credential files (for example `~/.codex/auth.json`) are not copied. Muster
records only their path, mode, size, owner ID, change time and the names of the
top-level keys (`cmd/muster/collect.go#credential`;
`TestCollectFixtureHomeVerifies`).

Muster reads only these environment variables: `MUSTER_HOME`, `MUSTER_TENANT`,
`MUSTER_COLLECT_KEY` (a path to a key file, never the key), `LOCALAPPDATA` on
Windows and `SOURCE_DATE_EPOCH` for made-up test worlds
(`cmd/muster/main.go#homeDir`, `cmd/muster/collect.go#collectionKey`). On
Windows it also expands the variables that a profile path names, such as
`SystemDrive` (`cmd/muster/uid_windows.go`).

The two collection scripts (`scripts/collect-unix.sh` and
`scripts/collect-windows.ps1`) read the same list (`TestScriptsMatchAllowlist`).
The shell script starts ordinary system tools, which its header lists, and no
network tool. The PowerShell script starts no program
(`TestPowerShellStartsNoProgram`).

`muster collect --processes FILE` also reads one file that you name: a list of
processes that you made with `ps` or PowerShell. Muster never reads the process
table itself and starts no program to do it (`TestNoProcessTableRead`,
`TestNoExec`). The file must be a regular file, not a link
(`cmd/muster/processlist.go#readProcessList`;
`TestProcessListFileIsRefusedUnlessRegular`). Muster keeps at most its first 4 MiB
and 20,000 lines, redacts it like every other file and stores it in the bundle
with its hash (`internal/procs/procs.go#Prepare`;
`TestCollectStoresTheProcessListRedactedAndHashed`,
`TestHostileProcessListIsBoundedAndNoted`). It uses the list for one thing: to
mark an agent as seen running, when a line shows the agent's program or its MCP
server. It never marks an agent as not running
(`internal/procs/match.go#Match`; `TestAListThatShowsNothingLeavesTheAgentUnknown`,
`TestNothingIsRunningWithoutAProcessList`). Nothing from a line goes into a
record, a note or a report except a line number
(`TestNothingOfTheListReachesTheRecords`). The format and the limits are in
[collectors.md](architecture/collectors.md#process-list).

### In a repository

`muster repo DIR` reads files of one checkout: workflow files, action files,
dependency manifests, lock files, Dockerfiles, agent configuration, instruction
files and source files with the endings `.py`, `.ts`, `.js`, `.mjs` and `.go`
(`internal/repo/repo.go#Classify`). It reads at most 5,000 source files and the
first 256 KiB of each (`internal/repo/repo.go#MaxCodeFiles`,
`internal/repo/repo.go#CodeBytes`).

- It never opens `.git` (`internal/repo/repo.go#skipDirs`) and never runs `git`
  (`TestNoExec`).
- Commit authors come only from a file that you give with `--authors`
  (`cmd/muster/repocmd.go#readAuthors`).
- It redacts what it reads before it writes a bundle
  (`cmd/muster/repocmd.go#readRepoFile`; `TestRepoRedactsAndSkips`).

### In an export from a service

`muster import-saas`, `import-lowcode` and `import-cloud` read the files that
you name on the command line. They do not fetch anything. Each importer reads
the fields it needs and drops the rest while it parses.

| Importer | What is stored | Stored fields and tests |
|---|---|---|
| `import-saas` (Entra, Copilot Studio, Google Workspace, Slack, GitHub, Okta) | apps, grants, users, owners, audit entries | [what is stored](architecture/saas.md#what-is-stored); `TestSaasImportKeepsOnlyReadFields`, `TestOktaClientSecretNeverStored` |
| `import-lowcode` (n8n, Zapier, Agentforce) | agents, nodes, triggers, credential references, users, connections | [what is stored](architecture/lowcode.md#what-is-stored); `TestLowcodeImportKeepsOnlyReadFields`, `TestLowcodeNeverStoresValues` |
| `import-cloud` (AWS, Azure, Google Cloud, Kubernetes) | agents, tools, grants, secret names, endpoints, creators | [what is stored](architecture/cloud.md#what-is-stored); `TestCloudImportKeepsOnlyReadFields`, `TestCloudEnvValuesNeverStored` |

The original files are not kept. `TestLowcodeNothingUnderMusterHomeHoldsAnOriginal`
checks it for low-code exports. A workflow, a Zap or an agent is read as data
and never run (`TestLowcodeNothingEvaluatedOrFetched`).

### In network logs

`muster import-network` reads Zeek `dns.log` and `conn.log`, a proxy CSV and a
VEIL audit log. It reads each log once and stores counts: which client used
which AI service on which day. It does not keep the log
(`TestNetworkImportStoresOnlyAggregates`).

It stores the client's address or name and, for each client, at most two user
names and the product part of the user agent. It never stores a URL path or
query, a header other than the user agent product, or the name of a site that is
not on the AI domain list (`TestNetworkURLPathNeverStored`; the field list is in
[what is stored](architecture/network.md#what-is-stored)).

### In files that you write

Some files are written by people and read by Muster: `tenant.toml`,
`owners.csv`, `accepted.toml`, `weights.toml`, `code-links.csv`,
`network-clients.csv` and the registry export. Muster reads them through the
tenant folder only (`internal/tenant/fs.go#readConfined`). A file that others
can read is refused (`TestLooseModesRefused`).

## What Muster never reads or keeps

| Never | How it is enforced |
|---|---|
| The content of a credential file | `cmd/muster/collect.go#credential` records metadata only. `TestNoPlantedSecretAnywhere` plants a key in `auth.json` and looks for it in every byte Muster writes. |
| Prompts, chat history, transcripts, session state | No allowlist entry names them (`TestAllowlistNeverNamesConversationFiles`). The repository scan does not read `.git`. The service importers drop prompts and instructions (`TestZapierAgentInstructionsNeverRead`, `TestAzureInstructionsNeverRead`). |
| A file that is not on the allowlist | `TestCollectFixtureHomeVerifies` |
| A file that a configuration file points to | A path inside a configuration file is read as text. Muster opens a file only when the allowlist names it. A plugin file that points outside its folder is named in a note and not opened (`TestPluginReferencesNeverLeaveThePluginsDirectory`). The one exception is a tool's project list, which names folders to search for allowlisted files, with checks (`TestProjectBehindALinkAndASlashIsRefused`). |
| The contents of a link target | Links are recorded and not followed (`TestWalkNeverFollowsLinks`). |
| Environment variables, the process table, memory | Muster reads only the variables listed above, reads no process table and starts no process (`TestNoProcessTableRead`, `TestNoExec`). A process list that you make and name with `--processes` is read as a file ([what Muster reads](#on-a-machine)). The `processes` field of the bundle manifest is not written (`internal/bundle/manifest.go#Manifest`). |
| Network payloads | Muster does not capture traffic. From a log it keeps counts (`TestNetworkImportStoresOnlyAggregates`, `TestNetworkURLPathNeverStored`). |
| Secret values of a service export | `TestOktaClientSecretNeverStored`, `TestCloudEnvValuesNeverStored`, `TestLowcodeNeverStoresValues` |
| The collection key, in a bundle, a store or a report | `TestCollectionKeyStaysOutOfBundlesAndReports` |
| The collection key on a command line | `TestCLINoKeyOnArgv` |
| Another tenant's data in one tenant's output | `TestReportHasOneTenant`, `TestClientReportHasOneTenant`, `TestSaasTenantIsolation`, `TestNetworkTenantIsolation` |
| A command found in a file | Muster starts no process (`TestNoExec`). A hook, a server command or a workflow step is text. |

What Muster does keep, and that you may not expect:

- **Whole files.** A bundle holds the full redacted text of each file it reads,
  not only the fields that the rules use. An instruction file (`CLAUDE.md`,
  Cursor rules, `AGENTS.md`) is cut at 64 KiB (`internal/catalog/allowlist.go#InstructionBytes`).
  People write these files, so they can hold business text.
- **A process list.** When you give one, the bundle holds its redacted text, at
  most the first 4 MiB and 20,000 lines. A command line can hold business text,
  such as a file name or a project name. See [what Muster reads](#on-a-machine).
- **Tool state files.** `~/.claude.json` is on the allowlist because it lists
  projects and servers. Muster keeps all of it, redacted. The other keys in it
  are kept too. See [known limits](#known-limits).
- **Source files.** A repository bundle holds the redacted source files that it
  read. See [known limits](#known-limits).

## What leaves the machine

Nothing. Muster does not send data.

- The binary has no network package. No `net`, `net/http`, `crypto/tls` or
  `syscall/js` is in its import graph, and no package of the module imports one.
  This also means it opens no port (`TestNoNet`).
- The binary starts no process and loads no plugin (`TestNoExec`).
- Nothing waits, starts or replaces a process, or handles a signal in code that
  Muster ships: `muster watch` is started by the operator's scheduler and
  never loops, sleeps or forks (`TestPlantedViolationsAreCaught`,
  `TestArchitecture`).
- Both rules are checked on macOS, Linux and Windows builds, and the check is
  itself tested against a module that breaks each rule
  (`TestArchitecture`, `TestPlantedViolationsAreCaught`).
- Muster has no update check and no telemetry. There is no code that could send
  one ([support.md](support.md) says the same).
- Data moves only when a person moves a file: a bundle, a kit, a report.
- `muster export agentshield-plan` and `muster export veil-policy` write files
  for an administrator to read and run. Muster does not run them
  (`cmd/muster/reportcmd.go#exportCmd`; `TestPlanNoUnsafeWord`).

The test sets cover the binary. The shell script is not in that graph. Read
its header: it lists the tools it starts.

## What a bundle holds and how it is protected

A bundle is one `.muster.tgz` file for one machine or one repository. Its
members are `bundle.json`, `notes.txt` and one numbered file for each file read
(`internal/bundle/bundle.go`). `bundle.json` is described by
`internal/bundle/manifest.go#Manifest` and by
[bundle-manifest.schema.json](architecture/formats/bundle-manifest.schema.json).
It holds:

- the tenant slug, the version of the collector, the catalogue and the
  redaction rules, the time of collection and the collection key ID;
- the host: name, operating system, architecture, user names, the account that
  ran Muster and, on Linux, the machine ID (`internal/bundle/manifest.go#Host`);
- for a repository: its folder name and the commit authors
  (`internal/bundle/manifest.go#Repo`, `internal/bundle/manifest.go#Author`);
- for each file: path, kind, scope, user, project, SHA-256, size, mode, owner ID,
  change time, redaction counts and, for a skill, the names of files beside it
  (`internal/bundle/manifest.go#File`);
- links that were not followed, files that were skipped and why, and the
  metadata of credential files.

How it is protected:

| Protection | What it does | Code and tests |
|---|---|---|
| Redaction on the machine | Secret values are replaced before a byte is written. A placeholder keeps the length class and a keyed fingerprint, never the value. | `internal/redact/scrub/scrub.go#File`, [redaction](architecture/redaction.md); `TestNoPlantedSecretAnywhere`, `TestNoWorldSecretAnywhere` |
| Redaction again at import | The structural pass runs again on every file. A secret that it finds is replaced in the stored copy and reported. | `cmd/muster/importcmd.go#importOne` |
| Keyed fingerprints | The fingerprint is an HMAC under the tenant's collection key. The same secret gives a different fingerprint for another tenant. | `internal/redact/key.go#Key`; `TestFingerprintsDifferAcrossTenants` |
| Digest | A digest of each member is in the manifest and a `.sha256` file sits beside the bundle. A changed bundle is refused. | `TestTamperedBundleRefused` |
| Tenant check | A bundle for another tenant, or made with a key that the tenant never had, is refused. | `internal/tenant/tenant.go#AcceptBundle`; `TestWrongTenantBundleRefused` |
| Bounded reading | Size, member count, compression ratio and links are limited. | `TestZipBombRefused`, `TestLinkEntryRefused`, `TestMemberSizesRefused` |
| File mode | A bundle is written with mode 0600 where it is collected and 0400 in the tenant folder. | `internal/bundle/file.go#Save`, `internal/tenant/tenant.go#StoreBundle`; `TestCollectFixtureHomeVerifies` |

A plain bundle is **not encrypted** and **not signed**. Anyone who can read
the file can read the redacted text in it. Treat a bundle as sensitive. Move it
by a channel you trust and delete it after import.

A bundle can instead be **sealed**: `muster collect` with a kit made by
`muster tenant kit --signed` encrypts it to the tenant's recipient key and signs
it, and writes `<tenant>-<host>-<time>.muster.sealed` in place of the
`.muster.tgz`. Only `muster collect` does this; the two scripts write plain
bundles. A tenant that sets `require_signed_bundles = true` refuses a plain
bundle and any sealed bundle that was changed, signed by an unknown or retired
key, made for another tenant, or older than one already imported for the host.
A sealed bundle is checked before it is decrypted. The reasons, the formats and
the limits are in [security](architecture/security.md#signed-and-encrypted-bundles)
(`internal/seal/seal.go#Open`, `cmd/muster/importcmd.go#importOne`;
`TestRequireSignedRefusesEveryBadBundle`, `TestEveryRegionTamperRefused`). The
tenant's recipient key `keys/bundle-recipient.key` and each kit's
`bundle-signing.key` are private keys in plain files with mode 0600, not sealed
with a passphrase, and the kit holds the signing key
(`TestKitNeverCarriesThePrivateKey`). The stored copy of a sealed bundle is the
plain bundle, so it is not encrypted at rest. Each host has a `signed-latest`
file with the collection time of the newest signed bundle imported for it.

The collection key is 32 random bytes in `tenants/<slug>/keys/collection.key`.
Muster uses it to make fingerprints and to tie a bundle to a tenant. It does not
encrypt with it. `muster tenant kit` copies the key into the kit in plain text,
so hand the kit over privately and delete it after use
(`cmd/muster/tenantcmd.go#tenantKit`; `TestKitContainsOnlyListed`).
`muster tenant rotate-key` stops bundles made with the old key from being
accepted (`internal/tenant/tenant.go#RotateKey`; `TestRotateKey`).

## Where data is stored

Everything is under `MUSTER_HOME`, which is `~/.muster` or, on Windows,
`%LOCALAPPDATA%\muster` (`cmd/muster/main.go#homeDir`). Muster writes nowhere
else except where you tell it to (`--out`) and to temporary files.
`muster collect` writes to the current folder when you give no `--out`.

```
MUSTER_HOME/                     0700
  tenants/<slug>/                0700   one folder for each customer
    tenant.toml                  0600   name, settings, MSP name and logo path
    keys/collection.key          0600   and old keys, 0400, after a rotation
    bundles/hst_<id>/*.muster.tgz        0400   one folder for each machine
    repos/*.muster.tgz           0600   repository bundles
    saas/  lowcode/  cloud/  network/    0400   stored imports
    snapshots/*.json.gz          0400   one for each census
    reports/<time>/              0700   report and export files, 0600
    watch/lock                   0600   empty; held while `muster watch` runs
    accepted.toml, registry.json, registry.loaded   0600   written by `muster accept` and `muster registry`
    owners.csv, weights.toml, code-links.csv, network-clients.csv   0600   written by you
```

The full layout is in [tenant-and-msp.md](architecture/tenant-and-msp.md#layout).

Code and tests:

- Muster creates each file with its mode in the call that creates it
  (`internal/tenant/fs.go#createOnce`, `internal/tenant/fs.go#replace`,
  `internal/store/store.go#Write`). `TestTenantInitLayoutAndModes` checks the
  layout and the modes.
- A home, a tenant folder or a file that group or others can use is refused
  (`internal/tenant/fs.go#private`; `TestLooseModesRefused`). On Windows Muster
  does not check this. See [known limits](#known-limits).
- Every read and write under a tenant goes through an `os.Root`, so `..`,
  absolute paths and links that leave the folder fail
  (`internal/tenant/tenant.go#OpenHome`; `TestTenantPathEscapeRefused`,
  `TestHomeLinkRefused`).
- A file with more than one hard link is refused, because the second name could
  be another tenant's file (`TestTenantHardLinkRefused`).
- Muster never replaces a stored bundle, snapshot or import. It opens the file
  with "create, fail if it exists" (`internal/tenant/fs.go#createOnce`,
  `internal/store/store.go#Write`). A snapshot is written to a temporary file
  and linked into place.
  Tests: `TestWrongTenantBundleRefused` (a second bundle of the same name),
  `TestSnapshotWrittenOnce`, `TestStoreLowCodeNeverReplaces`,
  `TestStoreNetwork`, `TestStoreCloudNames`.
- A snapshot is checked against the digest in its name each time it is read
  (`internal/store/store.go#ReadLimit`; `TestSnapshotTamperRefused`).
- Files that Muster does replace: the key and `keys/rotations.log` when you
  rotate the key, `accepted.toml`, `registry.json`, `registry.loaded`,
  repository bundles, and report files of the same census time
  (`internal/tenant/fs.go#replace`). It writes each through a temporary name and
  a rename, so a reader never sees half a file.

- `muster watch` also writes the files of each run into a folder that you name
  with `--out`: a diff or a baseline, once, mode 0600, never replacing a file and
  never through a link. The folder is made with mode 0700 or must already be
  private; a folder in another tenant's data, or in this tenant's data other
  than `reports/`, is refused
  (`internal/watch/outbox.go#OpenOutbox`, `internal/watch/outbox.go#WriteOnce`).
  Tests: `TestOutboxRefusesBadFolders`, `TestOutboxRefusesTenantData`,
  `TestOutboxWriteOnceNeverFollowsOrReplaces`, `TestWatchHostileFolders`,
  `TestWatchRefusesAFileThatIsNotOurs`, `TestWatchOneTenantOnly`. The lock file
  `watch/lock` holds nothing and is held with a lock of the file system, so a
  run that is killed does not leave the tenant locked
  (`internal/watch/lock_flock.go#Acquire`; `TestLockRefusesAnOverlappingRun`,
  `TestWatchOverlappingRunsRefuseEachOther`).

Muster writes no log file. It writes messages to the error output
(`cmd/muster/main.go#say`). If you keep that output, it holds file paths and
tenant names.

Every place in the code that creates, renames or removes a file is in this table.
`TestDataHandlingReferencesExist` fails when a new one is added and this table
does not name its file.

| Purpose | Code |
|---|---|
| Collection bundle in `--out` | `cmd/muster/collect.go#collect`, `internal/bundle/file.go#Save`, `internal/bundle/file.go#SaveSealed` |
| Tenant, kit, key rotation | `cmd/muster/tenantcmd.go#tenantInit`, `cmd/muster/tenantcmd.go#tenantKit`, `internal/tenant/tenant.go#Create`, `internal/tenant/tenant.go#RotateKey` |
| Keys of sealed bundles, and the mark of the newest signed bundle per host | `internal/tenant/sealkeys.go#EnsureRecipientKey`, `internal/tenant/sealkeys.go#NewKitSigner`, `internal/tenant/sealkeys.go#rotateSealKeys`, `internal/tenant/sealkeys.go#NoteSigned` |
| `MUSTER_HOME` | `internal/tenant/tenant.go#OpenHome` |
| Stored bundles and imports | `internal/tenant/fs.go#createOnce`, `internal/tenant/fs.go#mkdirPrivate` |
| Snapshots | `internal/store/store.go#Write` |
| Reports and exports | `cmd/muster/reportcmd.go#writeReports` |
| `--out FILE` of `diff` and `eval` | `cmd/muster/reportcmd.go#replaceFile` |
| Repository bundle | `cmd/muster/repocmd.go#writeRepoBundle` |
| Accepted risks, registry export | `cmd/muster/acceptcmd.go#acceptCmd`, `cmd/muster/registrycmd.go#registryCmd` |
| Temporary folder of `muster scan` | `cmd/muster/scancmd.go#collectInto` |
| Made-up worlds (no real data) | `cmd/muster/simcmd.go#emptyDir`, `cmd/muster/evalcmd.go#evalCmd`, `internal/sim/sim.go#Write` |
| Files replaced through a temporary name | `internal/tenant/fs.go#replace` |
| Files of `muster watch`: its folder, its files and its lock | `internal/watch/outbox.go#OpenOutbox`, `internal/watch/outbox.go#WriteOnce`, `internal/watch/lock_flock.go#Acquire`, `cmd/muster/watchcmd.go#watchCmd` |

## How long data is kept

**Until you delete it. Muster deletes none of the data it stored.** There is no
retention setting and no clean-up command. This is a gap and an owner decision.
See [known limits](#known-limits).

What the code does:

- Muster removes only files it made for its own use: the temporary files
  of a write, the temporary folder of `muster scan`, and the folders of
  `muster eval`, which holds made-up data
  (`internal/tenant/fs.go#replace`, `internal/store/store.go#Write`,
  `cmd/muster/reportcmd.go#replaceFile`, `cmd/muster/scancmd.go#collectInto`,
  `cmd/muster/evalcmd.go#evalCmd`) and the temporary file of a `muster watch`
  file (`internal/watch/outbox.go#WriteOnce`). `TestDataHandlingReferencesExist`
  fails if another file starts to remove files.
- **Bundles.** Every imported bundle stays. A census reads only the newest
  bundle of each machine (`cmd/muster/censuscmd.go#hostBundles`), and the older
  ones stay unread on disk.
- **Snapshots.** Every census writes a new snapshot. None is removed.
- **Watch files.** Every `muster watch` run writes one file for each format into
  the folder you named, and `--collect` stores one more bundle in the tenant.
  None is removed, and a bundle in the `--inbox` folder is left where it is. A
  run killed between making its temporary file and linking it can leave a file
  named `.watch-<hex>.tmp`; delete it.
- **Reports.** Every `muster report` writes a new folder named by the census
  time. None is removed. [operate.md](operate.md#disk) says you may remove old
  ones.
- **Stored imports.** Every import stays. A census reads the newest one of each
  account, and the last complete one when the newest is partial.
- **A machine that is not collected.** After `host_stale_days` (30 by default)
  its records leave new snapshots. Its bundle stays on disk and its earlier
  snapshots keep the records (`internal/census/take.go#carryForward`;
  `TestCarryForwardAndStale`).
- **Accepted risks.** An acceptance ends on its date and the finding opens
  again. The entry stays in `accepted.toml` (`TestAcceptanceExpiresReopens`).
- **Old collection keys** stay for ever, because the old bundles need them
  (`internal/tenant/tenant.go#RotateKey`).
- **Network settings** `network_window_days` and `network_address_days` decide
  which stored usage counts in a census. They do not remove it
  (`internal/tenant/tenant.go#Settings`).
- **The kit and the bundles on the collected machine** stay there. Muster does
  not delete them. The kit's `README.txt` tells the person to delete the kit
  (`cmd/muster/tenantcmd.go#tenantKit`). Muster also does not delete a bundle
  that you give to `muster import`.

A bundle made before a redaction fix keeps what it had when it was made
([support.md](support.md#how-file-formats-change)).

## How to delete data

No command deletes data yet. Use the file system. First make sure no Muster
command is running. Folders under `tenants/` are plain files and folders.

**Everything for one customer (a tenant).** Delete its folder:

```
rm -r "${MUSTER_HOME:-$HOME/.muster}/tenants/acme"
```

On Windows use `Remove-Item -Recurse -Force`. A file that Muster made with mode
0400 is read-only there, so `-Force` may be needed.

Then also delete what Muster does not control: the kit, the bundles in your
inbox or on the collected machines (`--out`), copies of reports, the backup of
`MUSTER_HOME`, and exports that you sent to a SIEM or a ticket system.

**Everything Muster made.** Delete the binary and `MUSTER_HOME`
([operate.md](operate.md#remove-muster)).

**One stored import** (a SaaS, low-code, cloud or network import). Delete its
file in `saas/`, `lowcode/`, `cloud/` or `network/`. The snapshots and reports
that were made from it still hold what it gave. Delete those too. If you delete
the newest import of an account and keep an older one, the next census leaves
the older one out and exits with a non-zero code, because the last census read a newer
one (`TestSaasCensusLeavesOutAnImportOlderThanWhatItRead`).

**One machine.** This is not possible without a loss. The bundles of the machine
are in `bundles/hst_<id>/`. `muster import` prints the ID, the bundle file name
holds the host name, and `census.json` maps an ID to a name. But the snapshots
hold the machine's records, and a snapshot cannot be edited, because its name
carries its digest (`TestSnapshotTamperRefused`). To remove the machine you
must delete its bundle folder, every snapshot and every report, and run
`muster census` again. The history of the other machines is lost with them:
first-seen dates, trends and diffs start again. `accepted.toml` and `owners.csv`
may also name the machine's agents or its users: edit them by hand.

**A person.** The same applies. A person's e-mail address is in the places listed
under [personal data](#personal-data). Delete or edit those files, then delete
the snapshots and reports and run the census again.

Open issues: a command that deletes a tenant, a command that forgets one machine
and a retention setting. See [known limits](#known-limits).

## What the report files hold

`muster report` and `muster export` write into `tenants/<slug>/reports/<census
time>/` with mode 0600 (`cmd/muster/reportcmd.go#writeReports`). The file list
is in [outputs.md](architecture/outputs.md#files).

| File | Holds | Who may get it |
|---|---|---|
| `client-report.html`, `client-report.md` | A plain-words summary: the rating, the trend, up to five things to fix, the names of the assistants, their users and the files concerned. No machine names and no record IDs (`TestOnlyCensusJSONNamesAMachine`, `TestClientReportShowsNoRecordID`). | The customer's own staff. The MSP may hand it over. |
| `report.html`, `report.md` | Every agent, finding, owner and project path, with the evidence (file path and position). Machines by ID, not by name. | The customer's security team. |
| `audit.csv` | One row for each agent: name, tool, owner, machine ID, findings, score. | The customer's auditors. |
| `diff.md` | What changed since the census before. | The customer's security team. |
| `<slug>-diff-<time>-<digest>.md`, `.json` and `<slug>-baseline-…` (from `muster watch`, in the folder you name) | The same changes as `diff.md`, with the times of both censuses and whether a run was missed; for a first run, only counts. With `--format json`, record IDs and the old and new value of each changed field (`TestWatchWritesTheDiffOnce`, `TestWatchOutputNeverHoldsRawControlCharacters`). | The customer's security team. |
| `census.json` | Every record of the snapshot: **machine names**, user names, project paths, credential key names and fingerprints. It is for other tools. | The customer only. |
| `siem-findings.jsonl`, `siem-findings.cef`, `tickets.csv` | The open findings with the machine ID, the owner's e-mail address and the explanation. | The customer's SIEM and ticket system. |
| `agentshield-plan.sh`, `veil-seed-*.draft.toml` | Agent names, owners, server names and commands, for an administrator to review. | The customer's administrator. |

Not for sharing outside the customer and the MSP that works for it: a bundle,
a stored import, a snapshot, `census.json`, a kit, the collection key and the
whole tenant folder.

Report text that came from a file is escaped for the format it goes into, so a
file cannot put markup, a script or a spreadsheet formula into a report
(`TestOutputsAreInert`, `TestHostileEvidenceNeutralised`, `TestCSVFormulaGuard`).
The HTML has no script and no remote load
(`TestClientHTMLHasNoScriptAndKeepsItsCSP`).

Machines appear by ID in every report file except `census.json`
(`TestOnlyCensusJSONNamesAMachine`).

## MSP view and the client report

### `muster msp`

`muster msp` prints one summary for each tenant. It opens each tenant the same
way every command does, reads that tenant's snapshots and writes nothing
(`internal/msp/msp.go`; `TestMSPWritesNothing`).

- A summary holds counts, scores, the tenant's slug and display name, and the
  age of the census. It holds no evidence, no path, no explanation and no
  machine ID (`TestTotalsHoldOnlyNumbers`).
- Names are off by default (`TestMSPNoNamesByDefault`). Two settings in the
  tenant's own `tenant.toml` turn them on, for that tenant only:
  - `msp_share_names` allows the names of the five highest-scoring agents, of
    stale repositories and of stale accounts.
  - `show_hostnames_in_msp_view` allows the names of stale machines.
  The settings are read in `internal/msp/msp.go#names` and defined in
  `internal/tenant/tenant.go#Settings`. They are separate
  (`TestMSPSettingsAreSeparate`).
- One tenant's names never reach another tenant's entry or the totals
  (`TestMSPOneTenantsNamesNeverReachAnother`).
- A tenant that cannot be read is listed by slug and a fixed reason, never by
  content (`TestMSPUnreadTenantNeverStopsOthersOrLeaks`).

### The client report

`muster report --format client` writes a summary that an MSP gives to its
client. [outputs.md](architecture/outputs.md#client-report) describes it.

- It is built from one tenant's snapshot. Records of another tenant are left
  out and counted (`TestClientReportHasOneTenant`).
- It names assistants, tool connections, add-ons, the people who use them and
  files that could not be read (`internal/report/client.go#plainAgent`,
  `internal/report/client.go#plainSubject`). The `msp_share_names` setting does
  not apply to it, because the client is the owner of the data.
- It shows no machine name and no record ID (`TestOnlyCensusJSONNamesAMachine`,
  `TestClientReportShowsNoRecordID`).
- Its text is escaped and it carries no script
  (`TestClientHostileEvidenceNeutralised`,
  `TestClientHTMLHasNoScriptAndKeepsItsCSP`).
- The MSP name and logo come from the tenant's own `tenant.toml`. The logo is
  read inside the tenant folder only, must be a PNG or JPEG, and is decoded and
  written again, so nothing else in the file reaches the report
  (`TestClientReportRefusesBadLogos`, `TestPolyglotRefused`,
  `TestNothingOfTheFileIsKept`).

## Personal data

Muster is not a database of people, but its inputs hold personal data. This
table lists where each kind goes.

| Data | Where it comes from | Where Muster writes it |
|---|---|---|
| Machine name | The operating system | Bundle manifest and bundle file name; the snapshot; `census.json`. Not the other reports. In the MSP view only with `show_hostnames_in_msp_view`, and then only stale machines. |
| Machine ID (Linux) | `/etc/machine-id` | Bundle manifest only. The census uses a keyed hash of it as the host ID (`internal/model/id.go#HostLocator`, `cmd/muster/importcmd.go#hostLocator`). |
| Operating system user names | Names of the home folders | Bundle manifest; paths such as `~alice/.claude/settings.json` in the snapshot and in `report.html`, `report.md`, `census.json`. |
| Owner e-mail addresses | `owners.csv`, a commit authors file, user lists in service exports, `muster accept --by` | Repository bundle manifest (authors); stored imports; the snapshot; `report.*`, `audit.csv`, `census.json`, the client report, the SIEM and ticket exports, the AgentShield plan. Not the MSP view. |
| Names of users in network logs | Proxy and VEIL logs | Stored network import (at most two for each client) and the snapshot. |
| Client addresses and names in network logs | Zeek, proxy and VEIL logs | Stored network import; the snapshot; the network section of reports. |
| Project, repository, resource and account names | Configuration files, repositories, service exports | Bundles, stored imports, snapshots and every report. In the MSP view only with `msp_share_names`. |
| Creators of cloud resources | Cloud inventory | Stored cloud import. |
| Fingerprints of secrets | Redaction | Bundles, snapshots, reports. A fingerprint can be tested against a guess only by someone who holds the collection key. |

`internal/model/records.go` defines the records that hold these fields
(`internal/model/records.go#Host`, `internal/model/records.go#Agent`,
`internal/model/records.go#Owner`).

## Sub-processors

None. Muster has no service, no cloud component and no network code
(`TestNoNet`). No other party receives data from it. Your own tools (mail,
chat, ticket system, backup) receive data only when you copy a file into them.

## Known limits

These are gaps in what this page can promise. Each is an open decision.

1. **Whole files are kept.** A bundle holds the full redacted text of every
   file it reads, including keys that no rule uses. On a current Claude Code
   install, `~/.claude.json` holds a user ID, the tool's own machine ID,
   repository paths and a list of 20-character strings under
   `customApiKeyResponses`, which appear to be fragments of API keys. Muster
   does not recognise them as secrets, so a bundle keeps them. There is no
   option to leave one file or one key out of a collection other than moving the
   file or limiting `--home` and `--projects`.
2. **A repository bundle holds source code.** The scan needs only the import
   lines of a source file. The bundle keeps the first 256 KiB of each source
   file, redacted, in `repos/`.
3. **No delete or retention command.** Nothing is removed. Removing one machine
   means removing every snapshot.
4. **Plain bundles are not encrypted or signed**, and a sealed bundle is
   decrypted when it is imported: the stored copy is a plain bundle. The private
   keys of sealed bundles are not protected by a passphrase. Use disk encryption
   on the analyst machine.
5. **On Windows Muster does not check who can read a file.** Put `MUSTER_HOME`
   in a folder that only the operator can read.
6. **The Linux machine ID is in the bundle manifest** in plain text.
7. **`registry.json` is a copy of the export you gave, as given.** It is not
   redacted.
8. **Redaction is not perfect.** A secret in a shape Muster does not know, under
   a key it does not know, passes. See [redaction](architecture/redaction.md#the-key-value-rule).
   Treat bundles as sensitive.
9. **The shell script is not covered by the process and network tests.** Those
   tests cover the binary.
