# Support and upgrade policy

This page says which versions of Muster get fixes, how the files Muster writes
change from one release to the next, how a security fix reaches you, and how to
report a vulnerability.

Everything under "What Muster does today" describes what the code, the build
scripts and the release notes do now. Where Muster does not do something yet,
the page says so. A number that the maintainer has not chosen is shown as
**Proposed, owner to confirm**: it is a suggestion, and nothing in Muster or in
a release depends on it. [What is decided](#what-is-decided-and-what-is-not)
lists them all in one place.

Muster is an early release (see the status in the [README](../README.md)).
Nothing here is a contract yet.

## Which versions are supported

### What Muster does today

- Releases are tags of the form `vMAJOR.MINOR.PATCH`. `v0.1.0` and `v0.1.1`
  exist. `muster version` prints the version, the commit and the date of the
  build.
- [SECURITY.md](../SECURITY.md) lists `0.1.x` as the line that gets security
  fixes.
- There are no maintenance branches. A fix is made on `main` and ships in the
  next release. `v0.1.0` was not patched in place: `v0.1.1` carries its fixes
  together with everything else that was on `main`.
- The program version and the file format versions are separate. A release
  can change a format version, and most do not. The formats and their versions
  are in [the table below](#every-schema-and-what-reads-it).
- Muster has no update check, no update command and opens no network
  connection. A machine runs the version you put on it until you replace it.
- Which versions of each AI tool the collectors are tested against is in
  [collect.md](collect.md). A file from a newer version of a tool, with a key
  the collector does not know, raises `MS-901`, which lists the keys.
- Builds exist for macOS, Linux and Windows on amd64 and arm64. Only macOS
  arm64 and Linux arm64 have been run; see [deploy.md](deploy.md).

### Proposed, owner to confirm

| Question | Proposal |
|---|---|
| Which releases get security fixes before 1.0 | Only the latest release. Upgrade to get a fix. |
| Which releases get security fixes from 1.0 | The latest minor release and the one before it, each for at least 6 months after the next minor release ships. |
| How versions are numbered from 1.0 | Semantic versioning: a patch release fixes bugs only, a minor release adds things and may add optional file fields, a major release may change a file format. |
| How an end of support is announced | In `CHANGELOG.md` one minor release before the last fix is made. |

## How file formats change

Every file Muster writes carries `"schema": "muster.<kind>/<major>.<minor>"`.
The rule is in [decisions.md](architecture/decisions.md#schema-versions), the
formats are in [formats.md](architecture/formats.md).

### What Muster does today

- A reader accepts files of its own major version (today every kind is major
  1) and any minor version of it. A minor version only adds optional fields.
  What a reader does with a field it does not know depends on the file: see
  the table and the notes under it.
- A file with a newer major version is refused, not guessed at. The command
  stops with exit code 3 and says which file it refused. A bundle, a snapshot
  and a stored import give the reason `newer-schema` or say the file was
  written by a newer Muster.
- A schema string that is malformed, names another kind, or has major version 0
  is refused.
- There is **no migration code**. Every kind is still on major version 1, so no
  older major version exists to migrate from. The one place where Muster
  treats an older minor version differently is a snapshot written as
  `muster.snapshot/1.0`: it has no list of instruction files, so the census
  derives it from the snapshot's records before it compares.
- Muster does not change the schema line of a file it reads. `tenant.toml` and
  `accepted.toml` keep the line they were written with; `muster accept` adds
  entries to `accepted.toml` and leaves its schema line alone. A new snapshot
  is always written in the newest snapshot version.
- Going back to an older program version is not supported. An older program may
  refuse files that a newer one wrote, for example a snapshot with a record
  field it does not know. To go back, restore the backup of `MUSTER_HOME` that
  you made before the upgrade, as [operate.md](operate.md#upgrade) says.
- Muster does not refuse a bundle because an older program or an older
  collection script made it. The collector's version is recorded in the bundle
  and shown by `muster info`. A bundle made before a redaction fix keeps what it
  had when it was made.

### Every schema and what reads it

"Written now" is the version this build writes. A row that says "not built"
would mean the format is described in [formats.md](architecture/formats.md) and
has no code yet; no row says that now. A test (`TestSupportPage...` in
`cmd/muster`) fails when a schema is missing from this table, or when a version
here differs from the code.

| Schema | Written now | Read by Muster | Older minor | Newer minor | Newer major |
|---|---|---|---|---|---|
| `muster.bundle` | 1.1 | yes | read (1.0) | read; unknown fields counted (note 1) | refused |
| `muster.snapshot` | 1.5 | yes | read (1.0 to 1.4) | read, unless a record has an unknown field (note 2) | refused |
| `muster.census` | 1.0 | no, written for other tools | none | none | none |
| `muster.tenant` | 1.3 | yes | read (1.0 to 1.2) | read; unknown keys ignored with no note (note 3) | refused |
| `muster.sealed` | 1.0 | yes, sealed bundles (note 8) | none older exists | read; extension bytes counted, not read | refused |
| `muster.accepted` | 1.0 | yes | read | unknown key at the top: file refused; in an entry: entry not applied and reported (note 4) | refused |
| `muster.weights` | 1.0 | yes | read | unknown key, point or modifier: file refused | refused |
| `muster.registry-map` | 1.0 | yes | read | unknown key at the top: file refused | refused |
| `muster.saas-import` | 1.0 | yes, stored imports (note 5) | none older exists | unknown field: refused | refused |
| `muster.lowcode-import` | 1.0 | yes, stored imports (note 5) | none older exists | unknown field: refused | refused |
| `muster.network-import` | 1.0 | yes, stored imports (note 5) | none older exists | unknown field: refused | refused |
| `muster.msp` | 1.0 | no, written for other tools | none | none | none |
| `muster.watch` | 1.0 | no, written for other tools | none | none | none |
| `muster.siem-finding` | 1.0 | no, written for a SIEM | none | none | none |
| `muster.truth` | 1.0 | no, written by `muster sim` | none | none | none |
| `muster.catalog` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.fixes` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.plain` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.roles` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.standards` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.scopes` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.ai-domains` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.lowcode-catalog` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |
| `muster.redaction` | 1.0 | built in only (note 7) | none | refused | refused |
| `muster.allowlist` | 1.0 | built in only (note 7) | none | refused | refused |
| `muster.cloud-import` | 1.0 | yes, stored imports (note 5) | none older exists | unknown field: refused | refused |
| `muster.cloud-catalog` | 1.0 | built in only (note 6) | read | unknown field: refused | refused |

1. **Bundle.** A newer minor version may carry fields this build does not
   know, anywhere in the manifest. They are not used. `muster info` prints how
   many top-level fields it did not read. A bundle with an unknown field and the
   current minor version is refused as an invalid manifest. The collection
   scripts write `muster.bundle/1.1`.
2. **Snapshot.** Unknown fields at the top level of a snapshot are ignored. A
   record with a field this build does not know makes the whole snapshot
   unreadable: `muster census` stops with exit code 3, and `muster msp` lists
   the tenant as not read with the reason `invalid`. This is stricter than the
   rule in decisions.md, which says unknown fields of a newer minor are
   ignored. It is the reason a downgrade is not supported.
3. **Tenant.** `tenant.toml` is decoded without checking for unknown keys. A
   key that a newer minor version added is ignored and nothing says so. A build
   from before `muster.tenant/1.3` ignores `require_signed_bundles` the same
   way, so it imports a plain bundle into a tenant that requires signing. Do
   not run an older build against such a tenant.
4. **Accepted risks.** A file with an unknown top-level key is refused as a
   whole. An entry with an unknown key is not applied, and the census reports
   it as an invalid acceptance, so the finding stays open.
5. **Stored imports.** `muster census` reads the imports that `import-saas`,
   `import-lowcode`, `import-network` and `import-cloud` stored. One that
   cannot be read is named on stderr and left out, the other imports and
   bundles are still used, and the command ends with exit code 3.
6. **Built-in data.** These files are inside the program. A customer cannot
   supply one: `catalog.local.toml` is not read by this release. The schema
   check protects the build, not a customer's files.
7. **Redaction and allow list.** The built-in files accept exactly `1.0`.
8. **Sealed bundle.** A newer minor version may add bytes to the signed header.
   They are signed with the rest and not read; `muster verify` and `muster
   import` say how many. A newer major version is refused as `newer-schema`.

## How a security fix reaches you

### What Muster does today

1. The fix is made on `main` with a test that fails without it. A reviewer
   checks it in a fresh clone before it is merged.
2. `make release` runs what a release needs: a clean tree, `make check` (vet,
   all tests, the safety tests, fuzzing, `go mod verify`, the format check and
   the repository audit), the mutation check, and a reproducible build. It does
   not tag and does not publish. The audit is skipped unless
   `MUSTER_AUDIT` names the audit script.
3. `make dist` builds six archives (macOS, Linux and Windows, amd64 and arm64)
   with the binary, the documents, `docs/` and `examples/`, and writes
   `SHA256SUMS` for the archives and `SCRIPT-DIGESTS` for the two collection
   scripts. The same commit and the same `SOURCE_DATE_EPOCH` give the same
   bytes, and `make reproducible` builds twice from a fresh clone and compares.
   From a clean checkout it also writes a CycloneDX SBOM for each archive and
   `muster-<version>.intoto.json`, a SLSA v1 provenance statement that names the
   archives, the SBOMs, the commit and the tag (see [release.md](release.md)).
4. The maintainer tags the release. `v0.1.0` and `v0.1.1` are annotated tags
   with an SSH signature, and `CHANGELOG.md` has a section for each version.
5. The release page carries the archives and `SHA256SUMS`. `CHANGELOG.md`
   lists the SHA-256 of the two collection scripts under "Collection script
   digests" for every release.
6. The fix is listed in `CHANGELOG.md`, under "Fixed" or "Changed". There is no
   separate security heading and no mailing list. The release page and
   `CHANGELOG.md` are the only notice the repository provides.
7. You download the new archive, check it, and replace the binary. A machine
   that was collected with the old binary keeps the old binary until you hand
   out a new kit with `muster tenant kit`. How to do it is in
   [operate.md](operate.md#upgrade).

To check an archive: `shasum -a 256 -c SHA256SUMS --ignore-missing`, then the
`tar` and install commands in [deploy.md](deploy.md#install). You can make the
same archives from a checkout of the tag with `make dist`. `make reproducible`
checks that two builds of one commit are equal. `make verify-release REF=<tag>
RELEASE=<folder>` rebuilds a release from its tag in a clean checkout and
compares the archives, the SBOMs and the provenance with the files in the
folder, byte for byte.

What this does not give you yet:

- `SHA256SUMS` is not signed, and it comes from the same page as the archives.
  It shows that a download is whole. It does not show who made it.
- No archive is code-signed or notarised. macOS Gatekeeper and Windows
  SmartScreen may warn about or block a downloaded binary.
- The SBOMs and the provenance are not signed. The workflow that would sign
  them as GitHub artifact attestations (`.github/workflows/release.yml`) has not
  run. Unsigned, they show what a rebuild must give, not who built the release.
- No hosted CI runs the tests on Linux, macOS and Windows. The release checks
  are run by the maintainer on a local machine.
- The repository does not publish the public key for the tag signatures.

Signed releases and the all-platform run are separate parts of the [build plan](architecture/build-plan.md#v10-ready-to-sell).
Signing needs the owner's certificates.

A release can change what a census reports, because a fix can change a rule or
the catalogue. The notes under "Changed" say when the first census after an
upgrade will differ.

### Proposed, owner to confirm

| Question | Proposal |
|---|---|
| How fast a report is answered | An acknowledgement within 3 working days. [SECURITY.md](../SECURITY.md) says "within a few days". |
| How fast a fix ships | Critical and high: within 30 days of a confirmed report. Others: within 90 days. |
| How a fix is announced | A "Security" heading in `CHANGELOG.md` for the release, and a published GitHub security advisory. |
| When the report is made public | After the fix ships, or after 90 days, whichever is first, and with credit unless the reporter asks not to be named. |

## How to report a vulnerability

Do not open a public issue. The full text is in [SECURITY.md](../SECURITY.md):

- Use the repository's **Security** tab, then **Report a vulnerability**. That
  opens a private advisory that only the maintainer can see.
- If that is not available, write to the address in SECURITY.md with "Muster
  security" in the subject.
- Give the version (`muster version`), the operating system, the smallest input
  that shows the problem, what you expected and what happened, and whether a
  secret, a file outside the allow list or another customer's data was reached.
  Do not send a real secret or a real bundle.

SECURITY.md also lists what is in scope. It promises an answer within a few
days and credit for the reporter unless the reporter asks not to be named.

## What is decided and what is not

Decided, and true of the code today:

- The schema rule, and that a newer major version is refused.
- No network connection, no update check, no automatic update.
- Reproducible builds, `SHA256SUMS` for the archives, script digests in the
  changelog, annotated and signed tags.
- Security fixes go to `0.1.x` ([SECURITY.md](../SECURITY.md)), the reporting
  channel, and the list of what is in scope.
- An upgrade is: back up `MUSTER_HOME`, replace the binary, make a new kit. A
  downgrade restores the backup.

Not decided, and shown above as proposals:

- How many releases get security fixes, and for how long, from 1.0.
- How versions are numbered from 1.0.
- How an end of support is announced.
- Response and fix times, how a fix is announced, and when a report is made
  public.

Not decided, with nothing proposed:

- Whether and how long an older major version of a file format is read through a
  migration once one exists.
- Signing certificates, and signing `SHA256SUMS`.
- Who may sign the SBOMs and the provenance, and CI on every platform.
- Publishing the public key for the tag signatures.
- Whether private vulnerability reporting is switched on for the repository, so
  that the Security tab works as SECURITY.md describes.
- The outside security review and the design partners.
