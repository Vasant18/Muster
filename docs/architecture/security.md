# Security of Muster itself

Muster reads files an attacker may control, on machines that hold secrets,
and writes reports that people (and their assistants) read. This page maps
each threat to the control in the architecture and the test that proves it.
The threat list is the one in `DESIGN.md`; this page adds where each control
lives.

## Threats, controls, tests

| Threat | Control | Where | Test |
|---|---|---|---|
| A config makes Muster read a secret file through a link | `lstat` first; open with `O_NOFOLLOW`; `os.SameFile` between the `lstat` and the open handle; links recorded, never followed | `walk` | `TestWalkNeverFollowsLinks`, `TestWalkRaceSwapToLink` (swaps a file for a link between lstat and open) |
| `../` or absolute paths inside configs | paths from configs are data (`model.Text`); only `walk` builds paths, from the allowlist and the homes | `walk`, `collect` | `TestPluginReferencesNeverLeaveThePluginsDirectory` (a plugin file that points at another user's file, an absolute path or a sibling is named in a note and not resolved), `TestProjectBehindALinkAndASlashIsRefused` (a project folder behind a link into another home is refused) |
| Huge, deep or slow files | size limits before read; `parse.Limits` (depth, nodes, aliases, string length, time); bounded tar reader | `parse`, `bundle` | `FuzzParse*`, `TestBillionLaughsBounded`, `TestYAMLCycleBounded`, `TestZipBombRefused` |
| A secret is copied into a bundle, the store, a report, a log or an error | textual pass before write; structural pass after; fingerprints keyed; errors never carry content | `redact`, `collect`, `bundle` | `TestNoPlantedSecretAnywhere` (scans every byte Muster writes, including stderr, for every planted secret and its base64, hex and URL-encoded forms) and `TestNoWorldSecretAnywhere` (the same over every simulated world): **build gate** |
| A hostile process list (huge, NUL or bidi text, U+2800, carriage returns, very long lines, thousands of records, repeated pids, secrets in arguments) exhausts memory, forges a running agent, leaks a secret or reaches a report | the list is a file the operator names, a regular file, cut at 4 MiB and 20,000 lines; each line is read alone and refused with a count when over its limit or holding text a reader cannot see; secrets are redacted like any file, map keys included; a record marks an agent only by an absolute program path and the agent's own account, or by an MCP server's whole command line; nothing from the list reaches a record, a note or a report; no match is unknown, never "not running" | `procs`, `scrub`, `ingest` | `TestHostileTextIsRefused`, `TestLimits`, `FuzzParse`, `TestProcessListSecretsAreRedacted`, `TestHostileProcessListIsBoundedAndNoted`, `TestWhatDoesNotMarkAnAgent`, `TestNothingOfTheListReachesTheRecords`, `TestAListThatShowsNothingLeavesTheAgentUnknown` |
| Muster reads the process table | no string names `/proc`, a process API or a process-listing tool; no process is started | all | `archtest.TestNoProcessTableRead`, `archtest.TestNoExec` |
| Muster runs a command named in a config | no process package in the binary | all | `archtest.TestNoExec` (import graph of `./cmd/muster`, built packages only) |
| A bundle is read or changed on its way to the MSP, or forged by someone who knows the tenant's public key | the bundle is sealed: signed by a key from the tenant's kit and encrypted to the tenant's recipient key, with KRYPT's formats; the importer verifies before it decrypts; a tenant can require it | `seal`, `tenant`, `cmd` | `TestRoundTrip`, `TestEveryByteOfTheHeaderAndSignatureIsSigned`, `TestEveryRegionTamperRefused`, `TestRequireSignedRefusesEveryBadBundle` ([below](#signed-and-encrypted-bundles)) |
| A sealed bundle is replayed, sent to another tenant, or made with a weaker suite | the signed header names the tenant, the key IDs and the suites; the importer checks the tenant, the suites against KRYPT's default policy, the signer against the tenant's trusted keys and, for a tenant that requires signing, the order of a host's bundles | `seal`, `tenant`, `cmd` | `TestWrongTenantRefused`, `TestDowngradeRefused`, `TestReplayedOlderBundleRefused`, `TestImportOrderDoesNotDecide` |
| KRYPT's library brings network or server code into the binary | only the packages `suite`, `kem`, `sign` and `stream` of KRYPT are imported; the import-graph test lists the KRYPT packages the binary may reach and refuses any other | `archtest` | `archtest.TestKryptPackagesAreTheLibraryOnly`, `archtest.TestNoNet` |
| Muster talks to the network | no `net`, `net/http`, `crypto/tls` in the binary's graph | all | `archtest.TestNoNet` |
| Terminal escapes in names | `safeout.Term` on all terminal output | `cmd`, `safeout` | `TestTermNeutralisesControls` |
| HTML or Markdown injection | `safeout` per format; strict CSP; evidence only in quoted blocks | `report` | `TestHostileEvidenceNeutralised`, `TestCSPHashMatchesStyle` |
| A logo in the client report carries script or a second document | read only through the tenant's confined reader; PNG or JPEG only (SVG refused); chunk checksums, no data after the image, size and declared-pixel limits; the image is decoded and written again, so the report embeds Muster's own bytes | `brand`, `cmd` | `TestPolyglotRefused`, `TestSVGRefused`, `TestHugeDeclaredDimensionRefused`, `TestNothingOfTheFileIsKept`, `TestClientReportRefusesBadLogos` |
| CSV formula injection | leading `'` on formula starts | `safeout` | `TestCSVFormulaGuard` |
| Shell injection through the AgentShield plan | safe word alphabet; comments sanitised; review guard variable | `export` | `TestPlanNoUnsafeWord`, `TestPlanParsesWithShN` |
| Prompt injection aimed at whoever reads the report with an assistant | evidence never in headings; a "quoted data" label; JSON keeps evidence in separate fields | `report` | `TestOutputsAreInert` (every simulated world, the hostile one among them) |
| A planted file hides an agent | parse failures and skips are findings (MS-900, MS-902); coverage line in every report | `collect`, `census` | `TestCollectSaysWhyAFileWasNotRead`, `TestUnreadReportsWhatAScanDidNotRead` |
| A planted file forges a clean result after collection | bundle digests; `verify`; snapshots keep input digests; mode 0400 | `bundle`, `store` | `TestTamperedBundleRefused` |
| Cross-tenant leakage | `os.Root`; per-tenant keys; renderers get one snapshot value | `tenant`, `report` | isolation tests in [tenant-and-msp.md](tenant-and-msp.md) |
| Collection script altered before use | script digests in `SHA256SUMS` and the release notes; scripts are short and readable | `scripts`, release | `TestScriptsMatchAllowlist`, release checklist |
| A key on a command line | key only from a file; scripts pipe it through builtins | `cmd`, `scripts` | `TestCLINoKeyOnArgv`, `TestScriptKeyNotInArgv` (scans the script for the key file being passed as an argument to an external tool) |
| Supply chain | standard library, two parsers and four library packages of KRYPT v0.1.1, pinned in `go.sum`; no downloads at run time; reproducible builds (`-trimpath`, fixed `-buildid`, `SOURCE_DATE_EPOCH`) | build | `go mod verify` in `make check`; `make reproducible` compares two builds byte for byte; `make verify-release` rebuilds a release from its tag and compares its archives, SBOMs and provenance ([release.md](../release.md)) |

## Signed and encrypted bundles

A plain bundle is protected by its digests, which anyone who can change the
file can recompute, and it is readable by anyone who holds it. A **sealed
bundle** is signed on the collected machine and encrypted to the tenant, so
the file can cross an e-mail server, a file share or a USB stick without the
sender or the channel being able to read or change it, and so the MSP can
tell a bundle of this tenant's kit from one that anyone made. The byte layout
is in [formats.md](formats.md#sealed-bundle).

### What exists today

- The collection key is **not** a signing or encryption key. It keys the
  fingerprints and the host IDs, and its ID in the manifest ties a bundle to
  a tenant. Nothing authenticates a plain bundle: `TestTamperedBundleRefused`
  checks the digest, not the sender.
- KRYPT is a sibling product. Its library packages give the building blocks
  this design composes and nothing is made up here: `suite` (which algorithms
  a verifier accepts), `kem` (HPKE with MLKEM768-X25519, the hybrid KEM),
  `sign` (ML-DSA-65 and Ed25519 together, both must verify, with a purpose in
  every signature) and `stream` (AES-256-GCM in 64 KiB segments that notices a
  reordered, dropped or cut segment). Muster requires the module at the tag
  `v0.1.1` and imports only those four packages.

### Keys

| Key | Made by | Held by | Used for |
|---|---|---|---|
| Recipient key (KRYPT `kem`, MLKEM768-X25519) | `muster tenant kit --signed`, the first time | the private key in the tenant's `keys/`; the public key in each signed kit | the collecting machine encrypts to the public key; `import` opens with the private key |
| Kit signing key (KRYPT `sign`, ML-DSA-65 and Ed25519) | `muster tenant kit --signed`, one new key for each kit | the private key in that kit; the public key in the tenant's `keys/signers/` | the collecting machine signs; `import` verifies |

The tenant's private key never leaves the tenant's directory: not in a kit,
not in a bundle, not in any output (`TestKitNeverCarriesThePrivateKey`). The
kit signing key is on the customer's machine, like the collection key. What a
verified signature shows is that the bundle was sealed with a kit this tenant
made and has not retired. It does not show which machine of the customer made
it (every machine of one kit shares the key: make one kit for each machine or
group of machines where that matters) or that the content is true.

### What the collector does

`muster collect` redacts, builds the bundle as today, then seals it: a random
data key, `kem.Wrap` of the data key to the recipient key, `stream` over the
bundle, a signature over the header that names the ciphertext's digest. It
writes the sealed file and no plain bundle. It needs both `bundle-recipient.pub`
and `bundle-signing.key`, from `--seal-to` and `--sign-key`, the variables
`MUSTER_SEAL_TO` and `MUSTER_SIGN_KEY`, or the files next to the binary, as it
finds `collect.key`. With only one of the two it stops with exit code 2; with
a file it cannot use it stops with exit code 3. It never falls back to a plain
bundle, and the private key is never taken from a command line.

The collection scripts cannot do KRYPT's cryptography. `collect-unix.sh` and
`collect-windows.ps1` write plain bundles whatever is in the kit, and a tenant
that requires signing refuses them (`unsigned`). Where a signed bundle is
needed, use the binary.

### What import does, in order

For each file `import` does these steps. A step that fails ends the file with
exit code 3 and the reason; nothing is stored, and no later step runs. The
order is fixed so that the cheap and unauthenticated checks come first, the
signature is verified before anything is decrypted, and nothing inside the
bundle is read before the signature and the digest have passed.

1. Read the file, refusing a link or anything but a regular file, and refuse it
   over the size limit (`sealed-too-large`, with the size and the limit). Read
   the tenant's setting `require_signed_bundles` (`settings-unreadable` when
   `tenant.toml` cannot be read; a value that is not true or false, the key in
   other capitals, or the key under a table is read as true, with a note).
2. A file that does not start with the sealed magic is a plain bundle. When the
   tenant requires signing, it is refused (`unsigned`) before any of it is
   parsed. When it does not, it imports as before.
3. A file that starts with the sealed magic **claims** to be signed. From here
   a failure is always a refusal, whatever the tenant's setting.
4. Parse the header within the limits: the length of every field checked
   against its limit and against the bytes left, before anything is allocated
   (`sealed-malformed` or `sealed-too-large`, with counts); a newer major
   (`newer-schema`).
5. Suites: each must be in KRYPT's default policy (`suite.Default`: the hybrid
   signature, the hybrid KEM, AES-256-GCM). A suite KRYPT knows and does not
   accept by default (Ed25519 alone, X25519 alone) is `downgrade`; an unknown
   one is `unsupported-suite`.
6. The tenant in the header is this tenant (`wrong-tenant`).
7. The signer is one of the tenant's trusted keys (`unknown-signer`), of the
   scheme the header names. A key retired before the time the header says it
   was sealed is `rotated-key`.
8. **Verify the signature** over the header (`bad-signature`). The header
   holds the length and the SHA-256 of the ciphertext, so one check covers
   every byte that follows.
9. The ciphertext has exactly the length the header says and its SHA-256, in
   constant time, is the one the header says (`tampered`). The length also
   equals `stream.EncryptedSize` of the plain size, so no buffer is sized from
   a field that was not checked.
10. Find the recipient private key by its ID, current or rotated
    (`unknown-recipient`; `rotated-key` when it was retired before the sealing
    time). Unwrap the data key with the binding (`cannot-open`), and decrypt the
    stream into at most `plain size` bytes (`tampered` when a segment does not
    open or the length is wrong).
11. Read the plain bundle under the bundle limits. A decompression bomb, too
    many members or a manifest over its size is refused with the reason and the
    counts (`compression-ratio`, `total-size`, ...).
12. The manifest's tenant is this tenant (`wrong-tenant`); the name of the file
    carries the manifest's time (`name-mismatch`); the bundle was not sealed
    before it was collected (`bad-time`); it was not collected more than
    a day ahead of the clock (`from-the-future`); the collection key ID is
    checked as for any bundle.
13. For a tenant that requires signing: the bundle is not older than the newest
    signed bundle already imported for the same host (`replayed`). An older
    bundle that the tenant already holds under the same name is reported
    `already imported` and nothing is written. Bundles in
    one command are taken in the order of their collection times, not the
    order on the command line, so the order of the arguments never decides the
    outcome.
14. Run the structural pass, store the plain bundle as for any bundle, and
    record the time of the newest signed bundle of the host. The output line
    names the signer.

The stored copy is the plain bundle. The tenant's directory holds redacted
text in the clear, as it does today; sealing protects the bundle on its way,
not at rest.

### Refusals

Every refusal exits with code 3, the code for input refused
([cli.md](cli.md#exit-codes)). The codes of Muster name the class of outcome,
not the cause; the cause is the reason word after `refused:` on stderr, which
is stable and listed here. A count follows it where a limit is the cause.

| Reason | Cause | Test |
|---|---|---|
| `unsigned` | the tenant requires signing and the file is a plain bundle, including every bundle a collection script wrote | `TestRequireSignedRefusesEveryBadBundle` |
| `unknown-signer` | the signer's ID is not in the tenant's `keys/signers/` | same |
| `bad-signature` | the signature does not verify: the header or the signature was changed, or another key signed | `TestEveryByteOfTheHeaderAndSignatureIsSigned` |
| `tampered` | the ciphertext is not the signed length or digest, a segment does not open, or bytes follow it | `TestEveryRegionTamperRefused` |
| `wrong-tenant` | the header or the manifest names another tenant | `TestWrongTenantRefused` |
| `downgrade` | a suite the header names is one KRYPT knows and does not accept | `TestDowngradeRefused` |
| `unsupported-suite` | a suite ID KRYPT does not know | `TestUnknownSuiteRefused` |
| `rotated-key` | the signing or recipient key was retired by `tenant rotate-key` before the time the bundle says it was sealed | `TestSealedKeysRotate` |
| `unknown-recipient` | the tenant has no recipient key with that ID: the bundle was sealed to another key | `TestWrongRecipientRefused` |
| `cannot-open` | the data key does not open with the recipient key | `TestWrongRecipientRefused` |
| `replayed` | a tenant that requires signing, a bundle older than the host's newest signed bundle | `TestReplayedOlderBundleRefused` |
| `ledger-unreadable` | a tenant that requires signing, and the host's `signed-latest` file is damaged: no older bundle is let through | `TestReplayedOlderBundleRefused` |
| `from-the-future` | collected more than a day ahead of the clock | `TestSealedBundleFromTheFutureRefused` |
| `bad-time` | the bundle says it was sealed before it was collected | `TestSealedBundleFromTheFutureRefused` |
| `name-mismatch` | the file name is not the one the manifest gives (tenant, host and collection time) | `TestSealedNameMustMatchTheManifest` |
| `bad-name` | the file name is not a sealed bundle's name | `TestSealedNameMustMatchTheManifest` |
| `sealed-malformed` | a short file, a length that does not fit, a bad field, trailing bytes in the header | `TestTruncatedRefused`, `FuzzOpenSealed` |
| `sealed-too-large` | the file or a field is over its limit; the counts are printed | `TestOversizeRefused`, `TestLengthFieldsAreBoundedBeforeAllocation` |
| `newer-schema` | major version above 1 | `TestNewerMajorRefused` |
| `settings-unreadable` | `tenant.toml` cannot be read or decoded, so the setting is not known | `TestUnreadableSettingsFailClosed` |
| `compression-ratio`, `total-size`, `member-size`, ... | what is inside breaks the bundle limits; the counts are printed | `TestSealedBombRefused` |

A bundle that claims to be signed and fails any of these is refused whether
or not the tenant requires signing (`TestClaimsSignedAndFailsIsAlwaysRefused`).
A tenant that does not require signing imports plain bundles exactly as before
(`TestPlainBundlesStillImportWhenSigningIsNotRequired`, on the committed
bundle fixtures).

### Rotation

`muster tenant rotate-key` keeps what it kept and does the same for these
keys when the tenant has them: the recipient key is renamed to
`bundle-recipient.key.<id>` with mode 0400 and a new one is made; every kit
signing key is retired. Each is a line in `keys/rotations.log` with the time.
A sealed bundle for a retired key is read when it was sealed before the
rotation and refused (`rotated-key`) when it was sealed after. The time is the
one in the signed header, so it is the collecting machine's clock: someone who
holds a retired signing key can backdate it. To end a kit's key for good,
delete its file from `keys/signers/`; its bundles are then `unknown-signer`.

### What this does not give

- The private keys of the tenant are files with mode 0600 and the protection
  of the tenant's directory, like the collection key. They are not sealed with
  a passphrase, because Muster has no prompt and takes no secret from a
  command line.
- A key in a kit is on the customer's machine. Whoever holds the kit can sign.
  Keep kits short-lived and one for each group of machines.
- The bundle's size is visible. The host hint is in the file name.
- A plain bundle at rest in the tenant, a repository bundle (`muster repo`
  writes it into the tenant itself) and a bundle `muster scan` makes on the
  same machine are not sealed. A scan never refuses its own bundle for a
  missing signature.
- KRYPT has not had an independent audit, and neither has this use of it.
- The replay check is the order of a host's signed bundles. It does not stop
  someone who holds a kit from sealing a new bundle with a false content.
- A signature does not name a host. With `require_signed_bundles`, any kit of
  the tenant can sign for any host, so the holder of one kit can import a
  bundle for another host dated up to a day ahead. That host's real bundles
  are then refused as `replayed` until its clock passes that time
  (`TestForgedDateFromAnotherKitCanBeUndone`).
  - How you see it: the line that imported the bundle ends with
    `signed by <signer ID>`, an ID that the host's other import lines do not
    have. Keep the output of `import` and `watch`; Muster records the signer
    nowhere else.
  - How to undo it, in the tenant's directory: delete
    `keys/signers/<signer ID>.pub`; in `bundles/<host>/`, delete the forged
    bundle, its `.sha256` file and `signed-latest`; then import the host's
    newest real bundle again, which writes the mark again, and run
    `muster census` again. Every other bundle signed with the removed key is now
    `unknown-signer`, so make a new kit for the machines that used it.

## Build gates

`make check` must pass before any release tag. It runs:

1. `go vet ./...` and `staticcheck` when installed (not a dependency).
2. `go test ./...` including the `archtest` package.
3. `go test -run 'Secret|Hostile|NoExec|NoNet|Twins|Planted|Raw|Neutralise|Formula|OneTenant|CSP|Plan' ./...`
   again, verbose, so the safety tests are visible in the log.
4. Each fuzz target for 30 seconds (`-fuzztime 30s`), with the committed
   corpus in `testdata/fuzz/`.
5. `go mod verify`.
6. `gofmt -l` is empty.
7. The repo audit script for the personal identity and wording rules (path in
   `MUSTER_AUDIT`; the step says so when it is not set).

## Fuzz targets

| Target | Input | Must hold |
|---|---|---|
| `FuzzParseJSON`, `FuzzParseJSON5`, `FuzzParseYAML`, `FuzzParseTOML` | bytes | returns a tree or a limit note within the limits; never panics; memory under 256 MiB |
| `FuzzRedactLine` | a line | output contains no match of any token shape (other than placeholders); idempotent |
| `FuzzRedactTwins` (short corpus, needs `sh`) | a line | Go and `sh` outputs equal (in `scripts/`) |
| `FuzzBundleRead` | tar.gz bytes | accept or exit-3 refusal; never reads past the limits |
| `FuzzOpenSealed` | sealed bundle bytes, with a valid signer and recipient key | a refusal with a reason, or the plain bundle that was sealed; never a panic; allocation bounded by the limits, not by a length field |
| `FuzzKeyFile` | PEM text | a key, or a refusal; a key that parses writes back to the same bytes |
| `FuzzSafeoutHTML`, `FuzzSafeoutMD`, `FuzzSafeoutTerm`, `FuzzSafeoutCSV`, `FuzzSafeoutShell` | a string | output has no `<`, no invisible or control characters, no unescaped Markdown punctuation or block start, no formula start, no unsafe shell word; terminal and TOML escaping undo exactly |
| `FuzzCollect<Tool>` | a fixture with mutated values | records and notes; never a panic; no input bytes outside escaped `Text` |

## What the import-graph test checks

`internal/archtest` walks the import graph from `./cmd/muster` for darwin,
linux and windows (cgo off). It reads packages with `go/build.ImportDir` and
finds their directories itself (the module, `GOROOT/src` and its vendor tree,
the module cache for a `go.mod` requirement), so it never starts the go
command or any other process. All of it lives in `_test.go` files. It asserts:

- the graph of `./cmd/muster` contains none of `os/exec`, `net`, `net/http`,
  `net/rpc`, `net/smtp`, `crypto/tls`, `plugin`, `syscall/js`, no package
  outside the standard library that imports `unsafe`, and no test-only
  package; no package of the module imports any of these directly either.
  The one exception is `internal/walk/owner_windows.go`, which asks Windows
  who owns an open file: the standard library has no call for that;
- the only packages of KRYPT in the graph are `suite`, `kem`, `sign` and
  `stream`, and the one internal package they import (`internal/wire`):
  nothing of KRYPT's `server`, `store`, `vault`, `chain`, `cert`, `keyfile` or
  `cmd`, which reach the network or the disk. The list is the allowlist, so a
  new KRYPT package in the graph is a failure until someone reads it and adds
  it;
- only `cmd/muster`, `internal/walk`, `internal/bundle`, `internal/tenant`,
  `internal/store` (and the `scripts/` tooling) import `os`, `os/...`,
  `path/filepath` or `syscall` (`io/fs` interfaces are allowed anywhere:
  `internal/sim` writes through an FS it is handed);
- `report` and `export` do not call a method named `Raw` (checked with
  `go/ast`, without types, so any `Raw()` there is refused);
- nothing outside `internal/clock` uses `time.Now`, `time.Since` or
  `time.Until`;
- a method `Collect` in `internal/collect/...` returns `collect.Result` and
  nothing else;
- the layer order in [overview.md](overview.md#packages-and-import-rules),
  and every package is in the layer table (a new package must be placed);
- `internal/testkit/...` is imported only by tests;
- `_test.go` files that import `os/exec` exist only in `internal/redact` and
  `scripts/`.

`TestPlantedViolationsAreCaught` runs the same rules on a small module in
`internal/archtest/testdata/planted` that breaks each rule once.

## Secrets in this repository

Test vectors are built at test time from a prefix and filler
(`"ghp_" + strings.Repeat("X", 36)`), never stored whole, so secret scanners
do not flag the repository and no real-looking token is committed. The docs
write them the same way.
