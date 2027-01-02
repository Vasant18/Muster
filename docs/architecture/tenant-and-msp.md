# Tenants and MSP use

A tenant is one customer. It is a directory, and nothing is shared between
tenant directories. Muster has no accounts and no server; separation is by
directory, file mode and the checks below.

## Layout

```
$MUSTER_HOME/                          0700
  tenants/
    acme/                              0700
      tenant.toml                      0600  name, slug, stale days, expected hosts, MSP name and logo path, whether signed bundles are required
      keys/                            0700
        collection.key                 0600  32 bytes; never printed, never in a bundle
        collection.key.<keyid>         0400  old keys after rotation, for old bundles
        bundle-recipient.key           0600  optional; the tenant's KRYPT recipient private key, for sealed bundles
        bundle-recipient.key.<keyid>   0400  recipient keys after rotation, for old sealed bundles
        signers/                       0700  optional; the public key of each signed kit's signing key
          <keyid>.pub                  0600  retired by rotation, ended by deleting the file
        rotations.log                  0600  one line per rotation: time, old id, new id (and the key kind, for the sealed-bundle keys)
      bundles/                         0700
        hst_5a1b9e0c7d21/
          acme-alice-mbp-20270108T091244Z.muster.tgz        0400
          acme-alice-mbp-20270108T091244Z.muster.tgz.sha256 0400
          signed-latest                                    0600  optional; time and digest of the newest signed bundle of the host
      repos/                           0700  repo bundles, same naming, 0600 and replaced when written again
      saas/                            0700  SaaS imports, 0400 each (later release)
      lowcode/                         0700  low-code imports, 0400 each
      cloud/                           0700  cloud imports, 0400 each (later release)
      network/                         0700  network imports, 0400 each (later release)
      snapshots/                       0700
        20270108T100000Z-3f9a0c1d2e4b.json.gz               0400
      watch/                           0700  created by `muster watch`
        lock                           0600  empty; held while a run is in progress, never removed
      branding/                        0700  optional; the MSP's logo for the client report (PNG or JPEG, 0600)
      accepted.toml                    0600
      owners.csv                       0600
      code-links.csv                   0600  optional; cloud agent to repository (later release)
      network-clients.csv              0600  optional; network client to host, written by people (later release)
      weights.toml                     0600  optional
      catalog.local.toml               0600  optional; not read by this release
      registry.json                    0600  optional; AgentShield export as loaded
      registry.loaded                  0600  when registry.json was loaded
      registry-map.toml                0600  optional
      reports/                         0700
        20270108T100000Z/              report.html, report.md, census.json, audit.csv, diff.md, agentshield-plan.sh, client-report.html, client-report.md
```

Muster sets the umask to `077` in the commands that write a tenant, a scan or an
eval folder. Every file it writes is created with the explicit
mode above and checked after creation (a group-writable `MUSTER_HOME` is
refused with exit 3, the same way `ssh` refuses a loose key file).

## Confinement

- `internal/tenant` opens the tenant directory as an `os.Root`. Every read
  and write below it goes through that root, so `..`, absolute paths and
  symlinks that leave the root fail in the standard library, not in Muster's
  own checks.
- A slug is `[a-z0-9-]{1,40}`; the tenant path is built only from it.
- A bundle whose manifest names another tenant, or whose key id does not
  match one of this tenant's keys (current or old), is refused with exit 3.
  A bundle made without a kit (`b` fingerprints) is accepted with a note.
- A sealed bundle is checked against the tenant before anything of it is
  decrypted, and its signer and recipient keys are found by ID under this
  tenant's `keys/` only (an ID is 32 hexadecimal characters, so it cannot name
  a path). A sealed bundle of another tenant is refused as `wrong-tenant`
  without naming that tenant. See
  [security.md](security.md#signed-and-encrypted-bundles).
- `require_signed_bundles = true` in `tenant.toml` makes `import` take sealed
  bundles only, signed by a key of this tenant's kits. It is read from this
  tenant's file only. A value that is not `true` or `false` is read as `true`;
  a `tenant.toml` that cannot be read makes `import` stop (`settings-unreadable`).
- `report` and `export` receive one snapshot value; they hold no paths and no
  file handles, so they cannot read another tenant.

## The collection kit

`muster tenant kit` writes a directory the MSP hands to the customer:

```
kit-acme-20270102T090000Z/
  README.txt                 what is read, what is written, how to send the bundle back
  collect.key                0600, this tenant's key
  muster-darwin-arm64, muster-darwin-amd64, muster-linux-amd64, muster-linux-arm64, muster-windows-amd64.exe
  collect-unix.sh, collect-windows.ps1
  SHA256SUMS
  bundle-recipient.pub       only with --signed: the tenant's recipient public key
  bundle-signing.key         only with --signed, 0600: this kit's signing key
```

`muster tenant kit --signed` makes the tenant's recipient key when the tenant
has none, makes a new signing key for this kit, keeps its public half in
`keys/signers/`, and prints its ID. With the two extra files `collect` writes a
sealed bundle ([security.md](security.md#signed-and-encrypted-bundles)). The kit never holds the
tenant's recipient private key. The collection scripts ignore the two files
and write plain bundles. At most 1,000 signing keys are kept; the 1,001st kit
is refused with the count.

The README tells the customer to delete the kit after collection. The kit
contains no other tenant's data and no snapshot. `TestKitContainsOnlyListed`
checks the member list.

## Key rotation

`tenant rotate-key` writes a new key, renames the old one to
`collection.key.<keyid>` (mode 0400), and appends the rotation time with the
old and new key ids to `keys/rotations.log` (mode 0600; `tenant.toml` has no
field for it). A bundle collected after the rotation time with the old key id
is refused; old bundles stay readable. The next diff shows each credential's fingerprint changing once with
the note "collection key rotated".

When the tenant has keys for sealed bundles, the same command renames the
recipient key to `bundle-recipient.key.<keyid>` (0400), makes a new one, and
retires every signing key in `keys/signers/`, one more line each in
`rotations.log` (`<time> <old id> <new id or -> <kind>`; a build that does
not know the sealed bundles ignores the lines of four fields). A sealed bundle
for a retired key is read when its header says it was sealed before the
rotation and refused (`rotated-key`) when after. Old kits stop working for
new bundles and a new kit is needed, as for the collection key. The file of a
signing key can be deleted to end that key for good (`unknown-signer`).

## MSP routine: `muster msp`

`muster msp [--format table|json|md | --json]` prints one summary per tenant.
It opens each tenant the way every other command does, reads that tenant's
latest snapshot (and the one before it, for the trend), and writes nothing.
Each summary is computed from that tenant's own snapshots; nothing is merged
and no tenant's value is compared with another's.

A summary holds:

| Field | Meaning |
|---|---|
| tenant, name | the slug and the display name from `tenant.toml` |
| taken at, age | when the latest census was taken, and its age in whole days |
| agents, unknown agents | agents in the census, and those the AgentShield registry does not know |
| open findings | counts of open findings by severity (accepted and fixed ones are not counted) |
| new this week | open findings first seen within 7 days before the census |
| top score, score bands | the highest agent score, and agents per band 0-24, 25-49, 50-74, 75-100 |
| coverage | hosts collected and expected, stale hosts, stale repositories, stale SaaS accounts, as counts |
| trend | change since the census before: agents, critical, high, open findings, opened, closed, and the findings not checked because their place was not fully read, which count as still open, as agents not seen for that reason count as still there; or a note |

It holds no evidence string, no path, no finding explanation and no host ID.
The table shows tenant, name, agents, unknown agents, critical, high, new this
week, top score, hosts (collected over expected), stale inputs, age and the
change in agents, critical and high. The bottom row adds the columns; it adds
numbers and nothing else.

Names are off by default. Two settings in the tenant's own `tenant.toml`
(see [configure.md](../configure.md)) decide:

- `msp_share_names = true` lets the five highest-scoring agent names, the stale
  repository names and the stale account names of that tenant appear.
- `show_hostnames_in_msp_view = true` lets the hostnames of that tenant's stale
  hosts appear.

Each setting is read from the tenant it belongs to and applies to that tenant's
summary only. A name longer than 200 bytes, or past the limit of 5 agents or 10
of any other list, is not shown and is counted in `omitted`.

Limits, each reported with its count:

- at most 500 tenants are opened, in slug order; `tenants_skipped` counts the rest;
- a snapshot over 64 MiB unpacked (a quarter of that stored) is not read: the
  tenant is listed as unread with the reason `too-large`.

A tenant that cannot be summarised is listed by its slug and a fixed reason code
(`loose-mode`, `link`, `wrong-tenant`, `digest-mismatch`, `no-snapshot`,
`settings-invalid`, `newer-schema`, `too-large`, `invalid`, `unreadable`). The
others are still summarised. The reason never carries a path or file content.
A census before the latest that cannot be read costs only the trend, with a
note (`previous-` and the reason code). The command exits 3 when any tenant was
unread or skipped, and 0 otherwise.

The JSON output is `muster.msp/1.0`, described by
[formats/msp.schema.json](formats/msp.schema.json). Every text goes through
`safeout`: terminal escapes, Markdown, HTML and CSV-formula characters in a
name cannot reach the reader as markup.

## Isolation tests

| Test | Checks |
|---|---|
| `TestTenantPathEscapeRefused` | `..`, absolute paths, symlinks inside the tenant pointing out: all fail |
| `TestWrongTenantBundleRefused` | manifest tenant or key id mismatch: exit 3 |
| `TestFingerprintsDifferAcrossTenants` | the same planted secret in two tenants gives different fingerprints |
| `TestReportHasOneTenant` | a report built for tenant A contains no ID, name or digest from tenant B in a two-tenant world |
| `TestClientReportHasOneTenant` | the client report built for tenant A holds nothing of tenant B, with B's records mixed in |
| `TestClientReportRefusesBadLogos` | a logo path into another tenant's directory, `../`, an absolute path or a link is refused and the report says so |
| `TestLooseModesRefused` | `MUSTER_HOME` or a key file readable by group or other: refused |
| `TestKitContainsOnlyListed` | kit members are exactly the listed ones |
| `TestKitNeverCarriesThePrivateKey` | a signed kit holds the tenant's public key and its own signing key, and not a byte of the tenant's recipient private key |
| `TestSealedForAnotherTenantRefused` | a bundle sealed for tenant B, put into tenant A, is refused as `wrong-tenant` and no byte of it reaches A's folder or output |
| `TestMSPNoNamesByDefault` | with no setting, no name, hostname, path or explanation of any tenant is in the table, JSON or Markdown |
| `TestMSPOneTenantsNamesNeverReachAnother` | a marker name and hostname planted in tenant A, which allows names, are in A's entry only: not in tenant B's, not in the totals, in every format |
| `TestMSPSettingsAreSeparate` | `msp_share_names` does not show hostnames, and `show_hostnames_in_msp_view` does not show agent names |
| `TestMSPUnreadTenantNeverStopsOthersOrLeaks` | loose mode, a link, a corrupt snapshot, a snapshot of another tenant, bad settings and no snapshot each give a slug and a reason; the others are still summarised; no content or path is printed |
| `TestMSPBounds` | the tenant limit and the snapshot size limit are applied and reported |
| `TestForeignRecordsAreLeftOutAndCounted` | a record, finding or score of another tenant in a snapshot is left out and counted |
| `TestTotalsHoldOnlyNumbers` | every field of the totals is a number |
| `TestMSPWritesNothing` | the home is the same after the command |
