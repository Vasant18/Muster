# Tenants and MSP use

A tenant is one customer. It is a directory, and nothing is shared between
tenant directories. Muster has no accounts and no server; separation is by
directory, file mode and the checks below.

## Layout

```
$MUSTER_HOME/                          0700
  tenants/
    acme/                              0700
      tenant.toml                      0600  name, slug, stale days, expected hosts
      keys/                            0700
        collection.key                 0600  32 bytes; never printed, never in a bundle
        collection.key.<keyid>         0400  old keys after rotation, for old bundles
        rotations.log                  0600  one line per rotation: time, old id, new id
      bundles/                         0700
        hst_5a1b9e0c7d21/
          acme-alice-mbp-20270108T091244Z.muster.tgz        0400
          acme-alice-mbp-20270108T091244Z.muster.tgz.sha256 0400
      repos/                           0700  repo bundles, same naming
      saas/                            0700  SaaS imports, 0400 each (later release)
      cloud/                           0700  cloud imports, 0400 each (later release)
      network/                         0700  network imports, 0400 each (later release)
      snapshots/                       0700
        20270108T100000Z-3f9a0c1d2e4b.json.gz               0400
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
        20270108T100000Z/              report.html, report.md, census.json, audit.csv, diff.md, agentshield-plan.sh
```

Muster sets the umask to `077` at start. Files it writes are created with the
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
```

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

## MSP routine (later release: `muster msp`)

`muster msp` reads only a **summary** from each tenant's latest snapshot:
counts, scores, finding IDs and rules, coverage. No evidence text, no paths,
and no hostnames unless `show_hostnames_in_msp_view = true` in that tenant.
The table: tenant, agents, unknown agents, critical findings, new this week,
coverage, snapshot age.

Until then the MSP runs the per-tenant commands in a loop; nothing in v0.1
crosses tenants.

## Isolation tests

| Test | Checks |
|---|---|
| `TestTenantPathEscapeRefused` | `..`, absolute paths, symlinks inside the tenant pointing out: all fail |
| `TestWrongTenantBundleRefused` | manifest tenant or key id mismatch: exit 3 |
| `TestFingerprintsDifferAcrossTenants` | the same planted secret in two tenants gives different fingerprints |
| `TestReportHasOneTenant` | a report built for tenant A contains no ID, name or digest from tenant B in a two-tenant world |
| `TestLooseModesRefused` | `MUSTER_HOME` or a key file readable by group or other: refused |
| `TestKitContainsOnlyListed` | kit members are exactly the listed ones |
