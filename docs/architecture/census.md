# The census over time

`internal/census` turns one run into a snapshot and compares snapshots. It
imports `model`, `analysis`, `catalog`, `parse` and `clock`; the store does the
file I/O. The entry points are `Take(Options, []Bundle, previous *Snapshot)`,
`Compare(old, new *Snapshot) (Diff, error)`, `ParseAccepted`, `LoadRegistry`, and
`Snapshot.Encode` and `Decode`.

## Snapshot

```
census.Take(options, bundles, previous *Snapshot) -> Snapshot:
  check bundles                                     # see "What a bundle may say"
                                                    # and "Repository bundles"
  records  = merge(ingest(b) for b in bundles)      # one record per ID; see "merge"
  records += carry_forward(previous, hosts not in bundles, now)
  result   = analysis.Run(records, catalog, weights, accepted)
  coverage = coverage(tenant, bundles, previous, now)
  return Snapshot{schema, tenant, taken_at=now, versions, inputs, coverage,
                  records sorted by id, findings sorted by (severity desc, rule, id),
                  scores sorted by (score desc, subject)}
```

- **What a bundle may say.** A bundle is one host's claim about itself, and a
  host that lies must not be able to change what belongs to another host.
  Take refuses a bundle that is given twice, has no host ID or collection
  time, holds a record of another tenant, or holds a finding (findings come
  only from the analysis). It refuses a bundle collected more than a day
  ahead of the clock (it would stay fresh for ever) and one older than the
  snapshot's data for the same host (replaying an old bundle would roll the
  host back and hide what changed). Then every record is bound to the
  bundle's host, and one that cannot be is not merged but counted, by reason,
  in the snapshot's `notices` and in the input's `refused`:
  - a host record whose ID is not the bundle's host, and an agent or location
    whose `host` names another host;
  - an agent, location, skill or stdio server whose ID does not follow from
    its own fields (and, for an agent, the bundle's host);
  - a record whose parent (an agent's contexts, a context's agent, the agent
    or context of a skill, credential, permission, hook or capability, the
    users of a server) is not a record of the same host, in this run or in the
    previous snapshot; a refused parent takes its children with it;
  - a record whose ID belongs to another host. An ID is a host's when it can
    prove it: the ID follows from the record's fields and parent (a
    permission's from its context, rule and decision, a hook's, a credential's,
    a capability's, a context's likewise). Failing that it is the host that
    held it in the previous snapshot. A proven claim beats an unproven or
    earlier one, so a host that grabs an ID before its owner first reports
    loses it when the owner does;
  - a note that names a file that is not the host's, or is for MS-904, which
    only the census raises.

  The analysis fields a collector cannot know (an agent's score, verdict and
  registry status, a context's legs) are cleared on every incoming record and
  recomputed. A note raises a finding only for the rules that notes may raise.
  `TestBundleCannotCarryAnotherHostsRecords`, `TestForgedIDsAreRefused`,
  `TestDanglingReferencesAreRefused`, `TestChildIDsAreProvenByTheirParentAndFields`,
  `TestEveryChildKindIsProvenByItsParentAndFields`,
  `TestAnIDTakenBeforeItsOwnerReportedIsGivenBack`,
  `TestBundleNotesAreBoundToTheirHost`, `TestTakeRefusesForeignInput`,
  `TestOlderBundleRefused`, `TestFutureBundleRefused`,
  `TestHostileBundleCannotSetDerivedFields`.
- **Files of one bundle.** Several files can describe one agent, context or
  server, and each gives part of the story. Their readings are combined before
  hosts are compared: lists are united and the riskier value stands (the looser
  mode, sandbox and pin; a server is restricted to tools only if every reading
  restricts it). Files with the same content share a source record, and its
  least read state stands. `TestReadingsFromOneBundleCombine`,
  `TestSharedContentKeepsTheUnreadState`.
- **Merge.** Every reading of one ID is gathered, and bundle order never
  decides which one the snapshot keeps. One host's several bundles: its newest
  reading gives the fields, and the evidence of all is kept. Several hosts
  (also a host not collected this run, by its last reading): if the fields
  other than evidence and users are equal, the fields are shared and the
  evidence and users of all are kept. A source file is always one record. If
  they differ, the riskier reading's fields are kept (a server: the weaker pin,
  trust, no auth, fewer denied and more allowed tools; a permission: allow over
  ask over deny; a hook that runs a shell; a credential in a shared folder), a
  tie goes to the smaller content hash, the evidence and users of every
  reading are kept, and `MS-904` is raised on the record, with a notice that
  counts the conflicts. A time a host wrote is compared only between that
  host's own bundles. `TestSharedRecordsMergeEvidenceAndConflictsAreNotDecidedByOrder`,
  `TestUnprovableChildCollisionIsAConflictNotASuppression`,
  `TestCarriedHostsReadingsStillCountAgainstARunHost`,
  `TestDisagreementTiesAreSettledByTheContentHashAlone`,
  `TestOnlyTrustDiffersIsStillRiskier`, `TestMergeSharedRecords`.
- **Evidence of a project.** A finding or capability of one project does not
  cite the files or state file entries of another: they say nothing about it,
  and a census that cited them everywhere would grow with the square of the
  projects. A file a user context cites, and one in no listed project's folder,
  is cited as before. `TestAProjectCitesNoOtherProjectsFiles`.
- **Carry forward.** A host collected before but not in this run keeps its
  records from the previous snapshot with `last_seen` unchanged. When
  `now - last_seen > host_stale_days` the host is listed in
  `coverage.stale_hosts` and its records and notes are dropped from the
  analysis and from the snapshot (the report lists the host under "not seen
  recently"). A host that is not stale keeps its notes, so its MS-9xx findings
  do not vanish while it is off. A host is stale after more than
  `host_stale_days` (30), not at exactly that many days. The same limit applies
  to a bundle in this run: the store keeps a silent host's last bundle and the
  census reads it again, so a bundle that old makes its host stale
  (`TestAnOldBundleInTheRunIsStale`). Without carry-forward, a week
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

## Repository bundles

`muster repo` stores what it read as a bundle of kind `repo`, and `census`
takes the newest one of each repository name. A repository stands where a host
does: its own ID follows from its name, it is carried forward and goes stale
like a host, and it is counted apart from the hosts.

A repository bundle may add only the files it holds and the CI and framework
agents whose IDs follow from the repository's name, with what belongs to those
agents. Anything else it claims is refused and counted, and a host bundle
cannot add a repository's agent. The findings are the same ones `muster repo`
prints (MS-070 to MS-073 for workflows). The authors given with `--authors`
are an owner signal for that repository's agents only. Two checkouts with the
same directory name are one repository to the census.

## Diff

```
census.Compare(old, new) -> Diff, error:     # an error when the tenants differ

  added    = ids(new) - ids(old)
  removed  = ids(old) - ids(new) - unread      # a stale host's records count as removed
  changed  = { id : field_changes(old[id], new[id]) for id in both if hash differs }
  findings_new    = finding ids in new.open - old.open
  findings_closed = finding ids in old.open - new.open - findings_unread (with reason: fixed | accepted | subject removed)
  unread          = ids(old) - ids(new) whose place the new census did not fully read
  findings_unread = finding ids in old.open - new.open whose place the new census did not fully read
  return sorted Diff
```

`field_changes` walks both records' canonical JSON and lists
`{path, old, new}` for every leaf that differs, with list items matched by
their ID (or by value for lists of strings). Paths are JSON Pointer.

**Not checked is not closed.** A file a limit cut, or one that could not be
read, says nothing about what was in it. A record or an open finding of the old
census that the new one does not have is therefore looked up by its evidence in
what the new census says it did not read: the files and folders listed as
skipped, the notes of each limit (rule and instruction files of a tool under a
place, matches of a pattern, projects of a user, files of a bundle, servers or
keys of a file) and the files that could not be parsed. When its place is among
them it goes to `unread` or `findings_unread`, never to `removed` or
`findings_closed`. A limit note Muster does not know counts for everything that
bundle did not show as read. A file that was read and no longer holds the
finding closes it, and so does a file that is gone from a place that was fully
read. Listed projects left unread by their limit are ones that grant nothing,
so a server or an approval that a project entry held, and no census shows, is
closed; only what is known by the whole file is not checked. The import of an account or a network refuses a file past a limit, so only
records it was refused hold a finding of it.

**A limit of this.** A "not checked" finding is listed in the first diff only
and is not carried to later ones, because the new census does not hold it. When a
later census reads the place, a setting or file that still gives a finding is
listed as new, with the same ID; one that was fixed in between is not listed as
closed. A change that was reported once (`MS-061`, `MS-110` to `MS-112`) is not
reported again.

Weekly diff order: new agents, removed agents, changed servers (command, pin,
URL), mode and permission changes, new findings, closed findings, findings and
records not checked, skill and instruction digests changed, coverage change.

A leaf the diff never reports: `hash`, the time fields, `evidence` (where a
fact was read, not the fact), and the fields the analysis derives from the
others (an agent's score and verdict, a context's legs and verdict): those
show as findings.

Tests: identical input gives an empty diff (`TestDiffIdentity`); the same
files collected a week later, with every time field and evidence source
different, give an empty diff (`TestDiffIgnoresVolatileFields`); the planted
weekly changes are all reported and nothing else (`TestDiffPlantedChanges`);
swapping old and new swaps added and removed (`TestDiffSymmetry`); a finding in
a file that a limit cut is not reported closed by `diff`, `watch`,
`siem-jsonl` or `tickets-csv` (`TestAFindingOfACutFileIsNotReportedClosed`).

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

Drift findings carry both snapshots' evidence. A later snapshot keeps them
while what they report is unchanged or has moved further the same way, and
closes them when it changes back or the record is gone. A skill, instruction
file, permission or server that changes at all gets a new ID, so the old
finding closes, and a new one is raised only if the new value is looser than
the last. An accepted drift finding stays listed as accepted
(`TestDriftStaysOpenUntilTheValueChanges`, `TestDriftFindingsAreHeld`,
`TestDriftAfterASecondMove`).

A skill's declared version is `version` or `metadata.version` in `SKILL.md`,
or `version` in a plugin's manifest. MS-061 stays quiet only when both readings
name a version and the two differ: a version that was added or removed,
written with two different values or not one plain word
(letters, digits, `.`, `+`, `_`, `-`, at most 64) is no version. The author of
a change can also change its version, so this rule finds silent edits, not
hostile releases. Instruction files declare no version
(`TestSkillDriftAndDeclaredVersion`).

For instruction files MS-061 compares paths, not records: files of the same
content are one record, which names one of their paths. Each input of a
snapshot lists, by collector and path, the digests its bundle held
(`instruction_files`, snapshot 1.1), taken before records are merged. A path of
a host or repository has changed when it holds a digest that the same host did
not have at that path before. A 1.0 snapshot has no listing: its files are
read from every evidence path of its sources.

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
      if e and f is not what e accepted: f stays open, note "outgrown" (see below)
      elif e and now <= e.expires:  f.state = accepted, f.accepted_by = e
      elif e:                     f.state = open, f.note = "acceptance expired <date>"
  stale = valid entries that matched no finding
```

An acceptance is tied to what was reported. `muster accept` writes, from the
latest census, the `findings` it accepts (their IDs, which cover the content a
finding was made from) and their highest `severity`. An entry then reaches only
those findings, at that severity and below. Anything else with the same rule
and subject (another list of classifier rules replaced, another setting
loosened, another hole in the sandbox) stays open with an
`acceptance-outgrown` notice.

An entry without `findings` is still read: one written by hand, by an earlier
version, or for a `muster repo` finding, which no census holds. It reaches any
finding of its rule and subject up to its `severity`, except the ones whose
content can change under one rule and subject, which only a recorded finding
can name: an MS-110 about a setting (it carries a `dimension`) and a critical
MS-030. Accept those again with `muster accept`.

Accepted findings stay in the report in their own section and keep their
points out of the score. An acceptance never hides a finding from
`census.json`; it sets `state`.

An entry that cannot be applied is listed in the snapshot's `notices` and
never applied: a key the file format does not define (checked before the
key's type), a repeated key, a rule this version does not check, both or
neither of `subject` and `match`, a `reason` or `by` that is missing, a
missing `expires`, a `created` or `expires` that is not a date, a `created`
in the future, an `expires` before `created`, a window longer than
`accept_max_days`, and a `match` key that is unknown, repeated, not a string,
empty or longer than 512 bytes. `match` compares for exact, case-sensitive
equality; nothing in it is a pattern. The first valid entry that covers a
finding decides it: when that entry has expired, the finding stays open and
the notice says so. An acceptance is valid through its `expires` date.

Tests: `TestAcceptanceExpiresReopens` (clock moved past `expires`),
`TestAcceptanceLastDayCountsDayAfterDoesNot`, `TestAcceptanceTooLongRefused`,
`TestStaleAcceptanceListed`, `TestAcceptanceMatchExactOnly`,
`TestAcceptedFileRefused`.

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
     last_matched = latest earlier snapshot in which it matched,
                    else the first snapshot whose registry listed it
     if taken_at - last_matched > registry_stale_days            -> stale     (MS-042)
```

Names are never matched on their own: two people's "helper" agents would merge,
and an agent renamed to look like a registered one would pass
(`TestRegistryNamesNeverMatch`). A `muster_id` counts only when it is an agent
ID and the key is not repeated. The snapshot keeps, per registry name, the last
time a census agent matched it, or when it was first listed, so exporting the
registry again every week does not start the clock again; a disabled entry is
never matched, never stale, and forgotten, so enabling it again starts a new
clock (`TestRegistryKnownUnknownStale`, `TestDisabledEntryRestartsItsClock`). A
registry entry or map line that is ignored (no valid name, a map line whose key
is not an agent ID, a map that names a missing or disabled entry) is listed in
the snapshot's `notices`. Without a loaded registry, MS-041 and MS-042 do not
run and the report says "registry not compared".

## Coverage

```
coverage = {
  hosts_expected:  tenant.expected_hosts (absent when not set),
  hosts_collected: hosts with a bundle in this run or carried forward and not stale,
  stale_hosts:     hosts whose newest data is over host_stale_days old,
  repos_scanned:   repositories with a bundle in this run or carried forward and not stale,
  stale_repos:     repositories whose newest scan is over host_stale_days old,
  files_read, files_skipped, files_unparsed: sums from the manifests,
}
```

Every report opens with this line. A census with no `expected_hosts` says "N
hosts collected; the expected number is not set".
