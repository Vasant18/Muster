# The census over time

`internal/census` turns one run into a snapshot and compares snapshots. It
imports `model`, `analysis` and `clock`; the store does the file I/O.

## Snapshot

```
census.Take(tenant, bundles, previous *Snapshot, now) -> Snapshot:
  records  = merge(ingest(b) for b in bundles)      # one record per ID; see "merge"
  records += carry_forward(previous, hosts not in bundles, now)
  result   = analysis.Run(records, catalog, weights, accepted)
  coverage = coverage(tenant, bundles, previous, now)
  return Snapshot{schema, tenant, taken_at=now, versions, inputs, coverage,
                  records sorted by id, findings sorted by (severity desc, rule, id),
                  scores sorted by (score desc, subject)}
```

- **Merge.** The same ID from two bundles (a user's settings copied to two
  machines produce different host IDs, so this is rare: it happens for repo
  records scanned twice) keeps the record from the newest bundle and adds the
  other's evidence. Evidence lists are sorted and de-duplicated.
- **Carry forward.** A host collected before but not in this run keeps its
  records from the previous snapshot with `last_seen` unchanged. When
  `now - last_seen > host_stale_days` the host is listed in
  `coverage.stale_hosts` and its records are dropped from the analysis (the
  report lists them under "not seen recently"). Without carry-forward, a week
  in which one laptop was off would read as "agents removed".
- **Record hash.** SHA-256 of the record's canonical JSON (keys sorted,
  no insignificant whitespace, UTF-8, numbers as integers) without the
  volatile fields `first_seen`, `last_seen`, `collected_at`, `seen_running`
  and `evidence[].source`. A source ID is content-addressed, so one edit to a
  shared config file would otherwise change every record learned from it; a
  real change shows in the record's own fields, and an instruction file's
  content change is MS-061, not a record change.
  `TestRecordHashIgnoresVolatile`, `TestRecordHashSeesEveryOtherField`
  (mutates each non-volatile field by reflection and expects a new hash).

## Diff

```
census.Diff(old, new) -> Diff:
  added    = ids(new) - ids(old)
  removed  = ids(old) - ids(new)               # a stale host's records count as removed
  changed  = { id : field_changes(old[id], new[id]) for id in both if hash differs }
  findings_new    = finding ids in new.open - old.open
  findings_closed = finding ids in old.open - new.open (with reason: fixed | accepted | subject removed)
  return sorted Diff
```

`field_changes` walks both records' canonical JSON and lists
`{path, old, new}` for every leaf that differs, with list items matched by
their ID (or by value for lists of strings). Paths are JSON Pointer.

Weekly diff order: new agents, removed agents, changed servers (command, pin,
URL), mode and permission changes, new findings, closed findings, skill and
instruction digests changed, coverage change.

Tests: identical input gives an empty diff (`TestDiffIdentity`); the simulator's
planted weekly changes are all reported and nothing else
(`TestDiffPlantedChanges`); swapping old and new swaps added and removed
(`TestDiffSymmetry`).

## Drift

Drift is the subset of a diff that raises a finding in the newer snapshot:

| Change | Rule |
|---|---|
| mode, sandbox, approval policy or rule decision moved up the looseness order ([analysis.md](analysis.md#rules)) | MS-110 |
| new allow rule that matches every command or tool | MS-110 (and MS-031) |
| same server name in the same context, different package, command or URL | MS-111 |
| pin `exact` or `digest` became `range`, `latest` or `none` | MS-112 |
| skill or instruction file digest changed, version unchanged | MS-061 |
| remote server added in a project-scope file | MS-033 (as today) plus the diff line |

Drift findings carry both snapshots' evidence. They close when the next
snapshot shows the stricter value again or the change is accepted.

## Accepted risks

```
apply_accepted(findings, accepted, now):
  for entry in accepted.toml:
      validate: rule exists, expires present, expires - created <= accept_max_days,
                exactly one of subject or match
      if invalid: note in report, entry ignored (never silently applied)
  for f in findings:
      e = first valid entry where e.rule == f.rule and (e.subject == f.subject
          or match(e.match, f))
      if e and now <= e.expires:  f.state = accepted, f.accepted_by = e
      elif e:                     f.state = open, f.note = "acceptance expired <date>"
  stale = valid entries that matched no finding
```

Accepted findings stay in the report in their own section and keep their
points out of the score. An acceptance never hides a finding from
`census.json`; it sets `state`.

Tests: `TestAcceptanceExpiresReopens` (clock moved past `expires`),
`TestAcceptanceTooLongRefused`, `TestStaleAcceptanceListed`,
`TestAcceptanceMatchExactOnly`.

## Registry comparison

`muster registry FILE` stores the AgentShield export (the JSON from
`GET /v1/agents`: `name`, `owner`, `roles`, `attrs`, `status`) in the tenant as
`registry.json` with its digest and load time. Muster never calls AgentShield.

```
registry_status(agent, registry, map):
  1. registry entry whose attrs.muster_id == agent.id            -> known
  2. registry-map.toml maps agent.id to a registry name present  -> known
  3. otherwise                                                  -> unknown   (MS-041)
for entry in registry with status != disabled:
  if no census agent matched it in this snapshot:
     last_matched = latest earlier snapshot in which it matched (or registry load time)
     if taken_at - last_matched > registry_stale_days            -> stale     (MS-042)
```

Names are never matched on their own: two people's "helper" agents would merge.
A map entry that points at a missing registry name is listed in the report.
Without a loaded registry, MS-041 and MS-042 do not run and the report says
"registry not compared".

## Coverage

```
coverage = {
  hosts_expected:  tenant.expected_hosts (absent when not set),
  hosts_collected: hosts with a bundle in this run or carried forward and not stale,
  stale_hosts:     carried-forward hosts over host_stale_days,
  files_read, files_skipped, files_unparsed: sums from the manifests,
}
```

Every report opens with this line. A census with no `expected_hosts` says "N
hosts collected; the expected number is not set".
