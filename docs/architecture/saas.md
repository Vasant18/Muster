# SaaS exports

An administrator exports what a SaaS platform knows about its apps and agents,
and `muster import-saas` reads those files. Muster never calls a vendor's API:
the export steps below are run by the customer's administrator, with the
administrator's own tools and sign-in.

Every file is hostile input. It may be edited, cut short, from another account,
or built to break a parser or a report. The importers for Microsoft Entra and
Google Workspace, Copilot Studio, Slack, GitHub and Okta are all built (see
[As built](#as-built)). Vendor pages
were read on 2026-12-28; they change, so a name marked **unconfirmed** has to be
checked on a real export before its parser ships.

## The command

```
muster import-saas VENDOR --tenant SLUG --account ID KIND=FILE [KIND=FILE...]
       [--exported-at TIME] [--partial] [--column FIELD=HEADER]...
```

| Vendor | Kinds |
|---|---|
| `microsoft` | `entra-grants`, `entra-service-principals`, `entra-app-roles`, `entra-owners`, `entra-agent-identities`, `entra-sponsors`, `entra-users`, `copilot-studio-inventory` |
| `google` | `google-apps-configured`, `google-apps-accessed`, `google-tokens`, `google-users` |
| `slack` | `slack-apps`, `slack-approved-apps` |
| `github` | `github-installations`, `github-audit` |
| `okta` | `okta-apps`, `okta-grants`, `okta-owners`, `okta-ai-agents`, `okta-users` |

- The kind is given by the operator. Muster never guesses it from content.
- All files of one command are one **import set** for one vendor account. Rows
  are joined only inside a set. The set is imported as a whole or not at all.
- The same kind may be given more than once (pages).
- `--column` maps a field to a CSV header when the vendor's header is not in the
  alias table. It names a header; it cannot change how a value is read.
- `--exported-at` is when the export was made; the default is the oldest file
  modification time. A time in the future is refused.

## As built

What the first release of `muster import-saas` does, where it differs from the
sections below or is narrower:

- It reads all five vendors and every kind in the table above. The scope
  catalogue holds Microsoft Graph, Exchange Online, Copilot Studio connector
  operations, Slack, GitHub, Okta and Google entries, each citing a vendor page.
  A name that could not be confirmed on a vendor page stays marked unconfirmed
  where it is described below.
- The account must be listed in `saas_accounts` of `tenant.toml` (exit 3
  otherwise). A census leaves out an account that is no longer listed.
- A set that is partial is refused without `--partial`. A partial import never
  proves absence: the census joins it with the last complete import of the same
  account, keeps each agent, permission and owner that one had and this one
  lacks, marks the agent `saas_carried`, and says how many were carried.
- An export older than the newest stored import of the account is refused. A
  census that already read a newer import of an account leaves an older one out.
- The owner state `none` means no owner was declared; the other states are as
  listed under Owners. An owner is never called departed because a partial or
  absent users export lacks them.
- Each account is filed in the census as a scope, like a repository: it has an
  ID and a coverage line, it is not a host and is not counted in host coverage,
  and a scope that was not imported recently is stale. A SaaS import can give
  records for its own account only; a record that names a host, or whose ID does
  not follow from its fields, is refused (snapshot format 1.2).
- Stored form: a Google token's user is stored as `user` (not `user_key`) and a
  GitHub permission as `{"name", "level"}`. The structural redaction pass
  replaces the value under a member called `key` or `user_key`, so those names
  cannot hold data. The permission pairs are objects, not two-element arrays.
- Owners are read in tiers (sponsor, owner, maker). A tier whose people are all
  unaccountable (disabled, departed, a shared account, a bot, a group) does not
  answer, and the next tier is read; those people stay in the count. Names
  ending in `[bot]` are shared accounts. GitHub actors are sign-in names, so
  `owners.csv` and the users check match them by login.
- Copilot Studio: the operation is `ReplyToV3` (and `ReplyToV2`), not
  `ReplyToEmailV3`, which does not exist. A connector with no operation list is
  kept as one permission with an empty operation name. When the inventory
  counts more operations than it lists, an unknown permission is added and the
  import says how many agents fall short. Rows of another type are counted per
  type (at most 20 types are named). `owners.csv` keys are
  `saas:microsoft:<environment>/<agent name>`.
- Slack: an app that is in the approved list and in no installed list is
  capped at presumed and carries no owner; the approver is never read. The CSV
  column names are unconfirmed.
- GitHub: an app is keyed by its app ID, or its slug when there is no ID.
  `owners.csv` keys are `saas:github:<app id>`. `events` of an installation is
  not read. In the audit log only `integration_installation.create` is kept; how
  an event names its app (`name` or `integration`) is unconfirmed, so both are
  matched, without case.
- Okta: a response body does carry `_links.next` for governance owners and AI
  agents; a next link there makes the file partial. For `okta-apps` the host
  check reads `_links.self` only, because the logo links point at a CDN. Several
  files of one Okta kind are joined with a notice and are not by themselves a
  partial set. An active grant whose `source` is neither `ADMIN` nor `END_USER`
  is read as an admin grant and flagged unreadable. Where
  `oauthClient.clientId` and `signOnProvider.appInstanceId` sit in an AI agent
  response is unconfirmed.
- Rules that cannot be evaluated are listed with the import: MS-082 for Google
  and Slack; MS-080 and MS-082 for Okta without `okta-grants`; MS-080 for Copilot
  Studio without connector operations; MS-082 for Copilot Studio without sharing
  data.
- The report has a section "SaaS imports" and `census.json` has `notices`: the
  rules each import could not evaluate, a partial import, and the lines that
  say what was left out of the reading (other apps are counted, not listed).
  The same lines are printed by `muster import-saas`.

## Account binding

One customer's export must never enter another customer's census.

`tenant.toml` gains a list of the accounts this tenant owns:

```toml
saas_accounts = [
  "microsoft:8d1f2c3a-0000-4000-8000-000000000000",   # directory (tenant) ID
  "google:acme.example",                              # primary domain
  "slack:T012AB3C4",                                  # workspace or organisation ID
  "github:acme",                                      # organisation login
  "okta:acme.okta.example",                           # org host name
]
```

`--account` must be in that list for this vendor, or the command exits 3. This is
an added optional field (`muster.tenant/1.1`); the tenant schema changes with the
code that reads it.

Where a file names its account, every such value must equal `--account`, or the
whole set is refused: `tenantId` in the Power Platform inventory,
`account.login` in GitHub installations, the host of `_links` in Okta responses.
Entra, Google and Slack exports carry no dependable account identifier. For them
the operator's choice of `--tenant` and `--account` is the only control, and the
import output says so. Google user addresses outside the account domain are
noted, not refused, because a Workspace can hold several domains.

## What is stored

The original files are **not** kept. SaaS exports can carry client secrets (the
Okta apps list can return `client_secret` in full), and a copy of the export
would be a copy of the secret.

Each import writes one file,
`tenants/<slug>/saas/<UTC time>-<vendor>-<digest>.json.gz`, mode 0400, in the
format `muster.saas-import/1.0`
([formats/saas-import.schema.json](formats/saas-import.schema.json)):

- a manifest: tenant, vendor, account, export and import times, whether it is
  partial, and for each input file its kind, SHA-256, size, row and page counts
  and the **names** of fields that were not read (at most 100 names, each cut at
  200 characters, token shapes redacted);
- the rules that could not be evaluated from these files;
- normalised rows holding only the fields the importer reads, each pointing at
  its input file (the files are listed sorted by kind and digest) and naming any
  field whose value could not be read.

Values of unread fields are dropped while reading and never stored. Kept values
go through the structural redaction pass of [redaction.md](redaction.md) before
they are written. Lists that a vendor keys by name (GitHub `permissions`) are
stored as a list of name and level pairs, so a secret hidden in a map key is
redacted like any other value.

The file is read back with the same bounds it was written with and is checked
against its schema; the major version must be 1.

## Reading the files

**Accepted.** CSV with a header row, or JSON. UTF-8, with or without a byte
order mark. A first line starting `#TYPE` (Windows PowerShell without
`-NoTypeInformation`) is skipped. JSON may be an array, an object with `value`,
`data`, `items` or `installations`, or a single object of the row type
(PowerShell writes one element as an object, not an array). Header and member
names are compared ignoring case, spaces, `_` and `-`.

**Refused** (exit 3, the whole set, with the file name and the reason):

| Condition | Message includes |
|---|---|
| file over 32 MiB; over 100,000 rows; over 2,000,000 JSON nodes; a string over 64 KiB; more than 32 files or 128 MiB in one command | the limit and the count |
| UTF-16 or invalid UTF-8 | how to export as UTF-8 |
| malformed JSON or CSV quoting; a row with more cells than the header | line number |
| a required column or member missing | the header names that were found |
| the same header twice, or two aliases of one field with different values | both names |
| HTML, a vendor error response, an archive | what was found |
| an account value different from `--account` | the two values, escaped |
| an export older than the newest import of the same account | both times |

**Not refused.** Dropping these would hide an agent:

- A value of the wrong kind (a number where a scope list belongs): the element
  is kept, a note is raised, and the unreadable permission counts as
  `unknown-tools`.
- A grant whose client or resource is not in the service principal export: the
  agent or permission is still recorded, as `unknown-tools`.
- Two rows with one ID: the union of their permissions; `disabled` only when
  both say so. File and row order decide nothing.
- A cell that starts with `=`, `+`, `-`, `@`, tab or carriage return: text,
  flagged. `safeout` neutralises it in every output.
- A URL anywhere in an export: text. It is never fetched.

**Partial exports.** A set is partial when a file says more results exist and no
file in the set completes it: `@odata.nextLink` (Microsoft Graph);
`skipToken` or `resultTruncated` (Power Platform API); a non-empty
`response_metadata.next_cursor` (Slack); `total_count` larger than the number of
installations (GitHub). Several pages of one kind are joined when exactly one of
them has no next marker; the output says "joined from N pages; a missing middle
page cannot be detected". A partial set is refused unless `--partial` is given.

A partial import **never proves absence**. Agents and permissions that the last
complete import had and this one lacks are carried into the census, marked as
carried. No owner is called departed because a partial users export lacks them.
CSV files and Okta response bodies carry no sign of being cut short; the import
says so for each.

## From grant to capability

A built-in file `internal/catalog/data/scopes.json`, format
`muster.scopes/1.0` ([formats/scopes.schema.json](formats/scopes.schema.json)),
maps a vendor's permission names to **abilities** and capability classes. Every
entry names the vendor page it comes from.

| Ability | Capability classes |
|---|---|
| read mail | `read-private-data`, `ingest-untrusted` |
| send mail | `communicate-out` |
| read files | `read-private-data` |
| write files | `write-data` |
| write repo | `write-data` |
| admin | `manage-identity`, `write-data` |
| read chat messages | `read-private-data`, `ingest-untrusted` |
| post messages | `communicate-out` |
| read issues and pull requests | `read-private-data`, `ingest-untrusted` |
| write issues and pull requests | `communicate-out`, `write-data` |

- An entry is keyed by vendor, resource and name. For Microsoft the resource is
  the resource application's ID, so a custom API that calls its own permission
  `Mail.Send` is not read as Microsoft Graph's.
- A name ending in `*` matches by prefix; an exact entry wins.
- `broad` marks the grants that `MS-080` reports. For Microsoft Graph only, any
  permission ending `.ReadWrite.All` or `.FullControl.All` is broad even when the
  catalogue lacks it.
- A permission with no entry is `unknown-tools` and is listed for review.

An entry's `kind` limits it to `application` or `delegated` permissions, or
`any`. `except_suffix` leaves out names that end with it (`.readonly`).
Permission records use the rule text `saas:<how>:<resource>:<name>`. No rule
written for coding-tool permission patterns matches that prefix.

## Which apps become agents

An export lists every app, most of which are not agents.

| Case | Confidence |
|---|---|
| the vendor says it is an agent (Entra agent identity, Copilot Studio agent, Okta AI agent) | `observed` |
| the app's name matches a whole word in the catalogue's agent names; the word is shown as the reason | `inferred` |
| the app holds a broad permission, whatever its name | `presumed` |

The third row means a broad grant is never hidden because a name looked
harmless. All other apps are counted in an informational note. The agent name
list holds product names; the bare word "agent" is not one of them.

## Records

| Record | From a SaaS export |
|---|---|
| Agent | `agent_kind` `saas-agent`; `tool` one of `entra`, `copilot-studio`, `google-workspace`, `slack`, `github-app`, `okta`; no host, no OS user; ID from `AgentID(tenant, "", tool, "", account + ":" + vendor's stable ID)` |
| Context | one per agent, project path empty |
| Permission | one per grant: scope `managed` when an administrator or the whole account granted it, `user` when one user did; decision `allow`, or `ask` when the user is asked before each use; rule `saas:<how>:<resource>:<name>`, where `how` is `application` (the app uses it on its own) or `delegated` (for a user) |
| Capability | derived by analysis from the permissions through the catalogue; `derived_from` the permission; reach `account` |
| Owner | see each vendor; `own_` of the lowercase e-mail or sign-in name, else `account:<vendor>:<ID>` |
| Source | one per input file, from the SHA-256 of that file's normalised, redacted rows |

No Credential, McpServer, Skill or Hook records come from SaaS exports.

Settings without a field of their own are agent modes: `user.saas_state`
(`enabled`, `disabled`, `unknown`), `user.saas_reach` (`tenant` or `users`),
`user.saas_broad` (the broad permissions), `user.saas_publisher`,
`user.saas_linked_agent`, `user.saas_quarantined`, `user.saas_owner_state`
(`active`, `disabled`, `departed`, `unchecked`).

**Autonomy** comes from the permission record. Decision `ask` gives `ask`; an
`application` permission (an app role, an installation, a bot token) gives
`autonomous`; a `delegated` one gives `unknown`. A disabled, suspended or inactive app has autonomy `deny`; it is still listed, and
`MS-080` to `MS-082` do not fire for it. An unknown state counts as enabled.

The other rules that work on capabilities apply to SaaS agents too. An app that
can read mail and send mail on its own has all three legs of the trifecta.

**In the census.** Each vendor account is a scope with the ID
`HostID(tenant, "saas:" + vendor + ":" + account)`, like a repository scope. The
census takes the newest import of each scope as an input
(`bundle` = file name, `sha256`, `host` = scope ID, `collected_at` = export
time). The input gains an optional `saas` field naming vendor and account
(`muster.snapshot/1.2`). A scope older than `host_stale_days` is marked stale. A
scope is not a host and does not count in the host coverage numbers.

## Owners

The first source that answers wins:

1. a sponsor (Entra agent identity);
2. a listed owner (Entra service principal, Okta resource owner);
3. the maker fields (Copilot Studio `ownerId`, then `createdBy`);
4. the user who consented or installed, only when exactly **one** active user
   did (recorded as `consent`); with several there is no owner, and the finding
   says how many users granted;
5. a row in `owners.csv` whose `account` is `saas:<vendor>:<app ID>`;
6. none.

Shared accounts (`admin`, `root`, `svc…`, `noreply`, rows marked `shared`) are
never owners. A group or another application listed as owner is shown but is not
an accountable person.

## Rules

| Rule | Condition (on the model) | Severity | Cites | Negative case (must not fire) |
|---|---|---|---|---|
| `MS-080` SaaS agent with broad permissions | enabled `saas-agent` has an `allow` or `ask` permission whose catalogue entry is `broad` | high | ASI03 | only `Mail.Read`, `Files.Read` or `drive.file`; a custom API's `Mail.Send` |
| `MS-081` SaaS agent with no accountable owner | enabled `saas-agent` and either no owner is declared, or every declared owner is disabled, suspended, deactivated, missing from a complete users export, shared or not a person | high | ASI03, ASI10 | one active owner or sponsor; an owner declared while the users export is absent or partial (state `unchecked`, reported in the agent's detail) |
| `MS-082` Account-wide grant to an agent | enabled `saas-agent` with `user.saas_reach` = `tenant` | high | ASI03 | consent by single users only; a GitHub installation on selected repositories |

`MS-081` replaces `MS-100` for SaaS agents and adds the same 10 points.

Every import records the rules it **could not evaluate** and why, and the report
prints them, so that no finding is not read as safe.

| Vendor | `MS-080` | `MS-081` | `MS-082` |
|---|---|---|---|
| Microsoft Entra | yes | yes | yes |
| Copilot Studio | only when the export lists connector operations | yes | only when the export has sharing |
| Google Workspace | yes | yes | not evaluated |
| Slack | yes | only through `owners.csv` | not evaluated |
| GitHub | yes | through the audit log or `owners.csv` | yes |
| Okta | yes | yes | yes |

## Microsoft Entra

Delegated grants, application permissions and agent identities.

### Export steps

The administrator uses the Microsoft Graph PowerShell SDK and saves every file as
UTF-8. In Windows PowerShell `>` writes UTF-16, so use
[`Export-Csv -NoTypeInformation -Encoding utf8`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-csv)
and `Set-Content -Encoding utf8`. The
[admin centre lists enterprise applications](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/view-applications-portal)
but documents no download of their grants.

Sign in with `Connect-MgGraph` and read-only scopes (`Directory.Read.All`,
`Application.Read.All`, `AgentIdentity.Read.All`), then:

```powershell
# entra-grants
Get-MgOauth2PermissionGrant -All |
  Select-Object Id,ClientId,ConsentType,PrincipalId,ResourceId,Scope |
  Export-Csv entra-grants.csv -NoTypeInformation -Encoding utf8

# entra-service-principals
$sps = Get-MgServicePrincipal -All -Property id,appId,displayName,appOwnerOrganizationId,servicePrincipalType,accountEnabled,appRoles
$sps | Select-Object Id,AppId,DisplayName,AppOwnerOrganizationId,ServicePrincipalType,AccountEnabled,AppRoles |
  ConvertTo-Json -Depth 5 | Set-Content entra-service-principals.json -Encoding utf8

# entra-app-roles (application permissions)
$sps | ForEach-Object { Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $_.Id -All } |
  Select-Object Id,PrincipalId,PrincipalType,ResourceId,AppRoleId,CreatedDateTime |
  Export-Csv entra-app-roles.csv -NoTypeInformation -Encoding utf8

# entra-owners
$sps | ForEach-Object {
  $sp = $_.Id
  Get-MgServicePrincipalOwner -ServicePrincipalId $sp -All |
    ForEach-Object { [pscustomobject]@{ servicePrincipalId = $sp; ownerId = $_.Id } }
} | Export-Csv entra-owners.csv -NoTypeInformation -Encoding utf8

# entra-users
Get-MgUser -All -Property id,userPrincipalName,mail,accountEnabled |
  Select-Object Id,UserPrincipalName,Mail,AccountEnabled |
  Export-Csv entra-users.csv -NoTypeInformation -Encoding utf8

# entra-agent-identities
Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity" -OutputFilePath agent-identities.json
```

Sources:
[grants](https://learn.microsoft.com/en-us/graph/api/oauth2permissiongrant-list),
[app role assignments](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignments),
[service principals](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list),
[owners](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-owners),
[users](https://learn.microsoft.com/en-us/graph/api/user-list) (`accountEnabled`
is not returned unless asked for),
[agent identities](https://learn.microsoft.com/en-us/graph/api/agentidentity-list),
[`Invoke-MgGraphRequest`](https://learn.microsoft.com/en-us/powershell/module/microsoft.graph.authentication/invoke-mggraphrequest).
Follow each `@odata.nextLink` into a further file of the same kind
([paging](https://learn.microsoft.com/en-us/graph/paging)).

`entra-sponsors` is a CSV of `agentIdentityId,sponsorId`, built by calling
[list sponsors](https://learn.microsoft.com/en-us/graph/api/agentidentity-list-sponsors)
for each agent identity. That call documents the application permission
`AgentIdentity.ReadWrite.All`, which is a write permission: the administrator may
skip the file, and owners then come from `entra-owners`.

### Files and headers

| Kind | Field | Accepted names | Required |
|---|---|---|---|
| `entra-grants` | client object ID | `clientId` | yes |
| | resource object ID | `resourceId` | yes |
| | scopes (space separated) | `scope` | yes |
| | consent type | `consentType` | yes |
| | user | `principalId` | no |
| | grant ID | `id` | no |
| `entra-service-principals` | object ID | `id`, `objectId` | yes |
| | application ID | `appId` | yes |
| | name | `displayName` | yes |
| | publisher directory | `appOwnerOrganizationId` | no |
| | type | `servicePrincipalType` | no |
| | enabled | `accountEnabled` | no |
| | roles it offers | `appRoles` (`id`, `value`) | no |
| `entra-app-roles` | receiver | `principalId` | yes |
| | receiver type | `principalType` | yes |
| | resource | `resourceId` | yes |
| | role | `appRoleId` | yes |
| | date | `createdDateTime` | no |
| `entra-owners` | app | `servicePrincipalId` | yes |
| | owner | `ownerId` | yes |
| `entra-sponsors` | agent | `agentIdentityId` | yes |
| | sponsor | `sponsorId` | yes |
| `entra-users` | ID | `id`, `objectId` | yes |
| | sign-in name | `userPrincipalName` | yes |
| | mail | `mail` | no |
| | enabled | `accountEnabled` | no |
| `entra-agent-identities` | ID | `id` | yes |
| | name | `displayName` | yes |
| | blueprint application ID | `agentIdentityBlueprintId` | no |
| | enabled | `accountEnabled` | no |

A grant's `clientId` is the client's service principal **object** ID, not its
`appId` ([resource](https://learn.microsoft.com/en-us/graph/api/resources/oauth2permissiongrant)),
so `appId` is never an alias of it.

### Records and capabilities

- A delegated grant gives permissions to the client. `AllPrincipals` consent is
  scope `managed` and `saas_reach` `tenant`; `Principal` consent is scope `user`.
- An [app role assignment](https://learn.microsoft.com/en-us/graph/api/resources/approleassignment)
  to a `ServicePrincipal` is an application permission: `managed`, `autonomous`,
  `saas_reach` `tenant`. Its name is the value of the
  [app role](https://learn.microsoft.com/en-us/graph/api/resources/approle) with
  that ID on the resource; an ID that resolves to nothing is `unknown-tools`.
  Assignments to users and groups are access to the app, not permissions of it.
- An [agent identity](https://learn.microsoft.com/en-us/graph/api/resources/agentidentity)
  is an agent with confidence `observed`. Permissions granted to its
  [blueprint](https://learn.microsoft.com/en-us/graph/api/resources/agentidentityblueprint)
  principal (`appId` = `agentIdentityBlueprintId`) are given to all its
  identities, the riskier reading. The blueprint's `requiredResourceAccess` is
  what was asked for, not what was granted, and is not read. The import notes
  that inherited access may be more than the export shows.
- A publisher directory that is one of
  [Microsoft's](https://learn.microsoft.com/en-us/troubleshoot/entra/entra-id/governance/verify-first-party-apps-sign-in)
  is recorded as `saas_publisher` `microsoft`. It does not exclude the app.

### Permissions

Resource `00000003-0000-0000-c000-000000000000` is
[Microsoft Graph](https://learn.microsoft.com/en-us/graph/permissions-grant-via-msgraph);
`00000002-0000-0ff1-ce00-000000000000` is
[Exchange Online](https://learn.microsoft.com/en-us/exchange/client-developer/exchange-web-services/how-to-authenticate-an-ews-application-by-using-oauth).
Names are from the
[permissions reference](https://learn.microsoft.com/en-us/graph/permissions-reference)
and the
[Exchange protocol page](https://learn.microsoft.com/en-us/exchange/client-developer/legacy-protocols/how-to-authenticate-an-imap-pop-smtp-application-by-using-oauth).

| Ability | Names | Broad |
|---|---|---|
| read mail | `Mail.Read`, `Mail.Read.Shared`, `Mail.ReadWrite`, `Mail.ReadWrite.Shared`; Exchange `IMAP.AccessAsUser.All`, `IMAP.AccessAsApp`, `POP.AccessAsUser.All`, `POP.AccessAsApp`, `EWS.AccessAsUser.All`, `full_access_as_app` | `full_access_as_app` |
| send mail | `Mail.Send`, `Mail.Send.Shared`; Exchange `SMTP.Send`, `SMTP.SendAsApp`, `EWS.AccessAsUser.All`, `full_access_as_app` | `Mail.Send`, `SMTP.Send`, `SMTP.SendAsApp`, `full_access_as_app` |
| read files | `Files.Read`, `Files.Read.All`, `Files.ReadWrite`, `Files.ReadWrite.All`, `Sites.Read.All`, `Sites.ReadWrite.All`, `Sites.FullControl.All` | `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Sites.FullControl.All` |
| write files | `Files.ReadWrite`, `Files.ReadWrite.All`, `Files.ReadWrite.AppFolder`, `Sites.ReadWrite.All`, `Sites.FullControl.All` | `Files.ReadWrite.All`, `Sites.ReadWrite.All`, `Sites.FullControl.All` |
| write repo | none | |
| admin | `Application.ReadWrite.All`, `AppRoleAssignment.ReadWrite.All`, `DelegatedPermissionGrant.ReadWrite.All`, `Directory.ReadWrite.All`, `Directory.AccessAsUser.All`, `RoleManagement.ReadWrite.Directory` | all of these |

`Mail.ReadBasic` reads no message body and maps to `read-private-data` only.

### Owner sources

`entra-sponsors`, then `entra-owners`, then the single consenting user of a
`Principal` grant (`principalId`). State from `entra-users.accountEnabled`.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | a broad name above, delegated or application, on the Graph or Exchange resource | `Files.Read`; `Sites.Selected`; a custom resource's `Mail.Send` |
| `MS-081` | no sponsor, owner or single consenting user; or all of them disabled or missing from a complete `entra-users` | one active sponsor |
| `MS-082` | `consentType` `AllPrincipals`, or any application permission | `Principal` grants only |

### Hostile and partial exports

`@odata.nextLink` without the following page: refused unless `--partial`. A role
assignment or grant that points at an app not in the service principal file:
kept as `unknown-tools`. A missing `entra-app-roles` file is noted as
"application permissions not examined"; it is never read as "none".

### Tests

| Test | Proves |
|---|---|
| `TestEntraClientIDIsNotAppID` | a grant is joined by object ID; a header `appId` does not fill `clientId` |
| `TestEntraCustomAPIScopeNotGraph` | a custom resource's `Mail.Send` gives `unknown-tools`, no `MS-080` |
| `TestEntraUnresolvedRoleKept` | an unknown role or resource ID keeps the agent |
| `TestEntraBlueprintGrantReachesIdentities` | a blueprint grant appears on every identity |
| `TestEntraMissingAppRolesNoted` | no file means "not examined" |

## Copilot Studio and Power Platform inventory

### Export steps

In the Power Platform admin centre: **Manage**, **Inventory**, **Download**, which
saves the whole inventory as CSV
([power platform inventory](https://learn.microsoft.com/en-us/power-platform/admin/power-platform-inventory);
roles listed there include Global Reader and AI Reader). The same data, with the
full properties, comes from the
[inventory API](https://learn.microsoft.com/en-us/power-platform/admin/inventory-api)
as JSON with `data`, `resultTruncated` and `skipToken`; both are accepted as
`copilot-studio-inventory`. Give `entra-users` in the same command, because
`ownerId` and `createdBy` are directory object IDs.

The inventory does not include agents made with the first version of Copilot
Studio (classic bots). The import says so every time.

### Files and headers

Field names are from the
[agent inventory schema](https://learn.microsoft.com/en-us/microsoft-copilot-studio/admin-agent-inventory)
(preview) and the
[shared schema](https://learn.microsoft.com/en-us/power-platform/admin/inventory-schema).
The CSV's column names are not documented: the second name in each row is the
on-screen name and is **unconfirmed**.

| Field | Accepted names | Required |
|---|---|---|
| resource type | `type`, `Item type` | yes |
| agent ID | `name`, `Item ID` | yes |
| environment | `environmentId`, `Environment ID` | yes |
| name | `displayName`, `Item name` | yes |
| directory | `tenantId`, `Tenant ID` | no; checked against `--account` |
| maker | `createdBy`, `Created by` | no |
| owner | `ownerId`, `Owner` | no |
| authoring tool | `createdIn`, `Created in` | no |
| identities | `entraAgentId`, `entraAppId`, `botId` | no |
| sharing | `sharedWithViewers.entireTenant` | no |
| connectors | `powerPlatformConnectors` (`connectorId`, `operations` with `operationId`, `usedAs`, `isEnabled`, `requiresEndUserConsent`, `connectionProvider`) | no |
| other | `authentication`, `isQuarantined`, `IsWebSearchEnabledForKnowledge`, `capabilitiesCounts` | no |

Rows are read when the type is `microsoft.copilotstudio/agents` (the on-screen
label "Agent" is **unconfirmed**). Other types are counted per type in the
output, so that a changed label shows as "0 agents, 40 rows of type X" and not
as an empty result.

### Records and capabilities

One agent per environment and agent ID, confidence `observed`. An agent with an
`entraAgentId` that is also in the Entra files stays two records linked by
`saas_linked_agent`. Each enabled operation is a permission named
`<connectorId>` and `<operationId>`. A `Maker` connection is `application`,
because it runs with the maker's access for every user; a `User` connection is
`delegated`, with decision `ask` when `requiresEndUserConsent` is true.
`sharedWithViewers.entireTenant` true sets `saas_reach` `tenant`, and
`isQuarantined` sets `saas_quarantined`; the rules still fire.
`IsWebSearchEnabledForKnowledge` adds `ingest-untrusted`. The inventory lists at
most 200 resources of each type; when `capabilitiesCounts` is higher than what is
listed, the agent gets `unknown-tools` and the two counts are reported. An agent
with no connector data gets `unknown-tools`: the export does not say what it can
do.

### Permissions

Connector IDs have the form `shared_<name>`. The operation IDs are from the
[Office 365 Outlook](https://learn.microsoft.com/en-us/connectors/office365/) and
[SharePoint](https://learn.microsoft.com/en-us/connectors/sharepointonline/)
connector references; the two connector IDs are **unconfirmed**.

| Ability | `connectorId` and `operationId` | Broad |
|---|---|---|
| read mail | `shared_office365`: `GetEmailsV3` | no |
| send mail | `shared_office365`: `SendEmailV2`, `ReplyToV3`, `ReplyToV2`, `ForwardEmail_V2` | yes |
| read files | `shared_sharepointonline`: `GetFileContent`, `GetFileItems` | no |
| write files | `shared_sharepointonline`: `CreateFile`, `UpdateFile`, `DeleteFile` | no |
| write repo | none listed yet | |
| admin | none listed yet | |

Any other operation is `unknown-tools`.

### Owner sources

`ownerId`, then `createdBy`, resolved through `entra-users`; then `owners.csv`.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | an enabled operation marked broad | read operations only |
| `MS-081` | owner and maker empty, disabled or missing from a complete `entra-users` | an active owner, or the linked Entra identity has an active sponsor |
| `MS-082` | `sharedWithViewers.entireTenant` true | shared with named users or groups |

A CSV without connector or sharing columns lists `MS-080` or `MS-082` as not
evaluated.

### Hostile and partial exports

`resultTruncated` or a `skipToken` without the next page: refused unless
`--partial`. A `tenantId` other than the account: refused. A
`powerPlatformConnectors` cell that is not JSON: the agent stays, with
`unknown-tools`.

### Tests

| Test | Proves |
|---|---|
| `TestCopilotOtherTenantRowRefused` | one foreign `tenantId` refuses the set |
| `TestCopilotUnknownTypeCounted` | unrecognised rows are counted, not dropped silently |
| `TestCopilotCapabilityCapReported` | 200 listed, more counted: `unknown-tools` and both counts |
| `TestCopilotBadConnectorCellKeepsAgent` | a broken cell does not hide the agent |

## Google Workspace

Configured apps, accessed apps and user tokens.

### Export steps

In the Admin console: **Security**, **Access and data control**, **API
controls**, **Manage App Access** for configured apps, or **View list** under
accessed apps, then **Download list**, which gives a CSV of the table
([control which apps access data](https://knowledge.workspace.google.com/admin/apps/control-which-apps-access-google-workspace-data)).
The page says changes can take 24 to 48 hours to show.

Tokens are per user. A script calls
[`tokens.list`](https://developers.google.com/workspace/admin/directory/reference/rest/v1/tokens/list)
for every user (scope `admin.directory.user.security`) and saves the responses
as one JSON array. Users come from the Directory API
[users resource](https://developers.google.com/workspace/admin/directory/reference/rest/v1/users).
No export of
[domain-wide delegation](https://knowledge.workspace.google.com/admin/apps/control-api-access-with-domain-wide-delegation)
is documented, so it is not examined, and every import says so.

### Files and headers

The CSV column names are not documented; the names below are the on-screen ones
and are **unconfirmed**. The separator inside the scopes cell is also
undocumented: the cell is split on spaces, commas, semicolons and line breaks.

| Kind | Field | Accepted names | Required |
|---|---|---|---|
| app lists | client ID | `ID`, `Client ID`, `OAuth client ID` | yes |
| | name | `App name`, `Name` | yes |
| | scopes | `API scopes`, `Scopes` | yes |
| | access | `Access`, `Access level` | no |
| | users | `Number of users`, `Users` | no |
| | type, verification, org unit | `Type`, `Verification status`, `Org unit` | no |
| `google-tokens` | client | `clientId` | yes |
| | scopes | `scopes` | yes |
| | user | `userKey` | yes |
| | name | `displayText` | no |
| | other | `anonymous`, `nativeApp` | no |
| `google-users` | ID | `id` | yes |
| | address | `primaryEmail` | yes |
| | state | `suspended`, `archived` | no |

### Records and capabilities

One agent per client ID across the three files; permissions are the union of
their scopes. Scopes from a token are scope `user`; scopes from the app lists
are scope `managed` when the access column says the app is trusted, else `user`.
A blocked app is `disabled`. A blank scope cell means unknown, as Google says,
and is `unknown-tools`. Every permission is `delegated`.

### Permissions

Each name is prefixed `https://www.googleapis.com/auth/` unless written in full.
Sources:
[Gmail](https://developers.google.com/workspace/gmail/api/auth/scopes),
[Drive](https://developers.google.com/workspace/drive/api/guides/api-specific-auth),
[all scopes](https://developers.google.com/identity/protocols/oauth2/scopes),
[Directory](https://developers.google.com/workspace/admin/directory/v1/guides/authorizing).

| Ability | Names | Broad |
|---|---|---|
| read mail | `https://mail.google.com/`, `gmail.readonly`, `gmail.modify` | `https://mail.google.com/` |
| send mail | `https://mail.google.com/`, `gmail.send`, `gmail.compose`, `gmail.modify` | all of these |
| read files | `drive`, `drive.readonly`, `drive.meet.readonly` | `drive` |
| write files | `drive`, `drive.file`, `drive.scripts` | `drive` |
| write repo | none | |
| admin | `admin.directory.*`, `cloud-platform` | yes, except names ending `.readonly` |

`gmail.metadata` and `drive.metadata*` map to `read-private-data` only.
`drive.file` covers only files the app made or was given.

### Owner sources

The single user with a token for the app (`userKey`, resolved through
`google-users`), then `owners.csv`. A Google export names no app owner.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | a broad name above | `drive.file`; `gmail.readonly` |
| `MS-081` | several users or none and no `owners.csv` row; or the one user is suspended, archived or missing from a complete users export | one active user |
| `MS-082` | not evaluated: no documented export says an app was granted for everyone | |

### Hostile and partial exports

A CSV without a recognisable ID, name or scopes column is refused with the
headers that were found, and `--column` names the right one. Token coverage
cannot be proven (a user with no tokens returns nothing), so the output states
how many users appear.

### Tests

| Test | Proves |
|---|---|
| `TestGoogleUnknownHeadersRefused` | no guessing; the found headers are listed, escaped |
| `TestGoogleBlankScopesUnknown` | blank is `unknown-tools`, never "no access" |
| `TestGoogleScopeSeparators` | each separator gives the same permissions |
| `TestGoogleManyUsersNoOwner` | two granting users give no owner and `MS-081` |

## Slack

Installed apps.

### Export steps

On Enterprise plans: the organisation name, **Tools & settings**,
**Organisation settings**, **Integrations**, **Installed apps**, **Export CSV**
([manage apps](https://slack.com/help/articles/360000281563-Manage-apps-on-Enterprise-Grid)).
Organisations can also call
[`admin.apps.approved.list`](https://docs.slack.dev/reference/methods/admin.apps.approved.list)
(scope `admin.apps:read`) and save each page as `slack-approved-apps`. For other
plans no export was found in Slack's documentation, so they are not supported.

### Files and headers

CSV column names are not documented: the names are the on-screen ones and are
**unconfirmed**.

| Kind | Field | Accepted names | Required |
|---|---|---|---|
| `slack-apps` | app ID | `App ID`, `app_id` | yes |
| | name | `App name`, `Name` | yes |
| | scopes | `Scopes`, `Permissions` | yes |
| | other | `Installed on`, `Source`, `Access level`, `App resolution` | no |
| `slack-approved-apps` | app | `approved_apps[].app` (`id`, `name`) | yes |
| | scopes | `scopes[]` (`name`, `token_type`) | yes |
| | date | `date_updated` | no |

### Records and capabilities

One agent per app ID. An approved app is not necessarily installed: one that is
only in the approved list has confidence `presumed` at most. A scope with
`token_type` `bot` is `application`, since a
[bot token is not tied to a user](https://docs.slack.dev/authentication/tokens);
any other scope is `delegated`. `last_resolved_by` is who approved the app, not
who owns it, and is not read.

### Permissions

[Slack scopes](https://docs.slack.dev/reference/scopes). Slack holds no mailbox
and no repository.

| Ability | Names | Broad |
|---|---|---|
| read mail | none | |
| send mail | none (posting messages: `chat:write`, `chat:write.public`, `chat:write.customize`, `incoming-webhook`) | no |
| read chat messages | `channels:history`, `groups:history`, `im:history`, `mpim:history`, `search:read*` | no |
| read files | `files:read`, `search:read.files`, `remote_files:read` | no |
| write files | `files:write`, `remote_files:write`, `remote_files:share` | no |
| write repo | none | |
| admin | `admin`, `admin.*` | yes |

### Owner sources

`owners.csv` only (`saas:slack:<app ID>`). No app list names who installed an
app.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | an `admin` scope | `chat:write`, history scopes |
| `MS-081` | no `owners.csv` row for the app, or its owner is marked shared | a row naming a person (state `unchecked`) |
| `MS-082` | not evaluated | |

### Hostile and partial exports

A non-empty `next_cursor` on the only unfinished page: refused unless
`--partial`. A response with `ok` false is a vendor error and is refused.

### Tests

| Test | Proves |
|---|---|
| `TestSlackApprovedIsNotInstalled` | approval alone does not give an `observed` agent |
| `TestSlackApproverNeverOwner` | the approver is not read |
| `TestSlackCursorRefused` | an unfinished page set is refused |
| `TestSlackErrorResponseRefused` | `ok` false is not an empty list |

## GitHub

GitHub App installations in one organisation.

### Export steps

An organisation owner runs, with the [GitHub CLI](https://cli.github.com/manual/gh_api):

```
gh api --paginate --slurp "/orgs/ORG/installations?per_page=100" > installations.json
```

The [endpoint](https://docs.github.com/en/rest/orgs/orgs?apiVersion=2022-11-28#list-app-installations-for-an-organization)
needs `admin:read` for a classic token. Without `--slurp` several pages are
written as objects end to end, which is not JSON; the refusal message shows this
command. Optionally, export the
[audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization)
as `github-audit` to learn who installed each app; it reaches back 180 days.

### Files and headers

| Kind | Field | Names | Required |
|---|---|---|---|
| `github-installations` | installation | `id` | yes |
| | app | `app_id`, `app_slug` | yes |
| | organisation | `account.login` | yes; checked against `--account` |
| | repositories | `repository_selection` (`all`, `selected`) | yes |
| | permissions | `permissions` (name to `read`, `write`, `admin`) | yes |
| | other | `target_type`, `events`, `suspended_at`, `created_at`, `updated_at` | no |
| `github-audit` | event | `action`, `actor`, `name` or `integration`, `repository_selection`, `created_at` | `action`, `actor` |

The audit CSV's column names are not documented and are **unconfirmed**; the JSON
export is preferred.

### Records and capabilities

One agent per `app_id`, `tool` `github-app`. Each permission is
`saas:application::<name>:<level>`. `repository_selection` `all` sets
`saas_reach` `tenant`. An installation acts
[as the app](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/authenticating-as-a-github-app-installation),
so permissions are `managed` and `application`. `suspended_at` set means
`disabled`. The app's publisher is not its owner in the organisation and is not
read.

### Permissions

Permission names are those of the
[REST description](https://raw.githubusercontent.com/github/rest-api-description/main/descriptions/api.github.com/api.github.com.json).
GitHub holds no mailbox.

| Ability | Names | Broad |
|---|---|---|
| read mail, send mail | none | |
| read files | `contents:read`, `contents:write` | no |
| write repo | `contents:write` | no |
| write repo and run | `workflows:write` (adds `execute-code`, `persist`) | yes |
| admin | `administration:write`, `organization_administration:write`, `members:write`, `secrets:write`, `organization_secrets:write` | yes |
| read issues and pull requests | `issues:read`, `pull_requests:read`, and `write` | no |
| write issues and pull requests | `issues:write`, `pull_requests:write` | no |

### Owner sources

The `actor` of the one `integration_installation.create`
[audit event](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization)
for the app, then `owners.csv`. The installation list names no installer.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | a broad name above | `contents:write` alone |
| `MS-081` | no audit actor and no `owners.csv` row, or the owner is shared | a named person (state `unchecked`: there is no GitHub users export) |
| `MS-082` | `repository_selection` `all` | `selected` |

### Hostile and partial exports

`total_count` above the number of installations: refused unless `--partial`. An
`account.login` other than the account: refused. An unknown permission name is
`unknown-tools`.

### Tests

| Test | Proves |
|---|---|
| `TestGitHubOtherOrgRefused` | another organisation's export does not import |
| `TestGitHubMissingPageRefused` | `total_count` is checked |
| `TestGitHubConcatenatedPagesRefused` | non-JSON concatenation is not half read |
| `TestGitHubPermissionKeySecretRedacted` | a token shape in a permission name is not stored |

## Okta

App integrations, API scope grants and AI agents.

### Export steps

An administrator calls the Okta APIs with their own token and saves each
response body as UTF-8 JSON, following every `Link` header with `rel="next"`
into a further file of the same kind. The API reference shows how to
authenticate. No token goes into an export file.

| Kind | Request | Scope |
|---|---|---|
| `okta-apps` | [`GET /api/v1/apps`](https://developer.okta.com/docs/api/_bundle/openapi/okta-management/management/tags/application.json?download) | `okta.apps.read` |
| `okta-grants` | [`GET /api/v1/apps/{appId}/grants?expand=scope`](https://developer.okta.com/docs/api/_bundle/openapi/okta-management/management/tags/applicationgrants.json?download), per OAuth app | `okta.appGrants.read` |
| `okta-users` | [`GET /api/v1/users`](https://developer.okta.com/docs/api/_bundle/openapi/okta-management/management/tags/user.json?download), and again with `?search=status eq "DEPROVISIONED"`, because the plain list leaves those out | `okta.users.read` |
| `okta-owners` | [`GET /governance/api/v1/resource-owners`](https://developer.okta.com/docs/api/_bundle/iga/openapi/governance-production-reference.json?download) with `filter=parentResourceOrn eq "<orn>"` (needs Okta Identity Governance) | `okta.governance.resourceOwner.read` |
| `okta-ai-agents` | [`GET /workload-principals/api/v2/ai-agents`](https://developer.okta.com/docs/api/_bundle/secures-ai/openapi/secures-ai-workload-principals/secures-ai-workload-principals.json?download) | `okta.aiAgents.read` |

The console's
[app usage report](https://help.okta.com/oie/en-us/content/topics/reports/app-usage-report.htm)
is a sign-in report, not an inventory, and is not read.

### Files and headers

| Kind | Members read | Required |
|---|---|---|
| `okta-apps` | `id`, `orn`, `name`, `label`, `status`, `signOnMode`, `created`, `lastUpdated`, `credentials.oauthClient.client_id`, `settings.oauthClient.application_type`, `settings.oauthClient.grant_types`, the host of `_links` | `id`, `label`, `status` |
| `okta-grants` | `id`, `clientId`, `scopeId`, `status`, `source`, `userId`, `createdBy.id`, `created` | `clientId`, `scopeId`, `status` |
| `okta-users` | `id`, `status`, `profile.login`, `profile.email` | `id`, `status` |
| `okta-owners` | `data[].parentResourceOrn`, `data[].principals[]` (`id`, `type`, `profile.email`, `profile.name`) | the first two |
| `okta-ai-agents` | `data[]`: `id`, `status`, `source`, `profile.name`, `profile.platform`, `oauthClient.clientId`, `signOnProvider.appInstanceId` | `id`, `profile.name` |

Nothing else is read. In particular `client_secret`, `credentials.password`,
`credentials.userName`, `settings.app`, `jwks`, `profile` of an app and `notes`
are dropped while the file is parsed.

### Records and capabilities

One agent per app; an AI agent is linked to its app by `appInstanceId` or
`clientId`, and is one record with it. `INACTIVE` and `DELETED` are `disabled`.
Only grants with `status` `ACTIVE` give permissions: `source` `ADMIN` is scope
`managed`, `saas_reach` `tenant`; `END_USER` is scope `user`. An app whose
`grant_types` include `client_credentials` acts on its own: its permissions are
`application`. Others are `delegated`.

### Permissions

[Okta OAuth scopes](https://developer.okta.com/docs/api/oauth2/). These scopes
control Okta itself: they give no mail, file or repository access.

| Ability | Names | Broad |
|---|---|---|
| read mail, send mail, read files, write repo | none | |
| admin | `okta.users.manage`, `okta.apps.manage`, `okta.groups.manage`, `okta.roles.manage`, `okta.policies.manage`, `okta.authorizationServers.manage` | yes |
| read directory | the matching `.read` names (`read-private-data`) | no |

An app that reaches mail or files through its own sign-in to Google or Microsoft
shows that in the Google or Entra export, not here.

### Owner sources

`okta-owners` ([assigning resource owners](https://help.okta.com/oie/en-us/content/topics/identity-governance/resource-owners/assign-resource-owners.htm)),
then the single `END_USER` grant's `userId`, then `owners.csv`. State from
`okta-users`: `SUSPENDED` and `DEPROVISIONED` are not active; so is a user
missing from a complete users export.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-080` | an active grant of a broad name | `.read` scopes; a `REVOKED` grant |
| `MS-081` | no owner, or all owners inactive, or owned only by a group | one active user as owner |
| `MS-082` | an `ACTIVE` grant with `source` `ADMIN` | `END_USER` grants only |

### Hostile and partial exports

A response body has no next-page marker, so a missing page cannot be detected.
Every Okta import says this, and warns when a file holds exactly a multiple of
200 rows, the users default limit. A `_links` host other than the account:
refused. An error body (`errorCode`) is refused.

### Tests

| Test | Proves |
|---|---|
| `TestOktaClientSecretNeverStored` | a secret built at run time and placed in every dropped member is found nowhere under `MUSTER_HOME` |
| `TestOktaRevokedGrantIgnored` | only `ACTIVE` grants count |
| `TestOktaOtherHostRefused` | a foreign `_links` host refuses the set |
| `TestOktaErrorBodyRefused` | an error is not an empty list |

## Security properties and their tests

These run for every supported vendor.

| Property | Test |
|---|---|
| only read fields are stored; a secret in an unread column, member or map key is nowhere under `MUSTER_HOME` or in output | `TestSaasImportKeepsOnlyReadFields` |
| an account not listed for the tenant is refused | `TestSaasWrongAccountRefused` |
| one tenant's import never appears in another's census or report | `TestSaasTenantIsolation` |
| a partial set is refused without `--partial` | `TestSaasPartialRefused` |
| a partial import removes no agent, permission or owner | `TestSaasPartialNeverProvesAbsence` |
| every limit refuses and reports its count | `TestSaasLimitsRefused` |
| malformed, UTF-16, HTML, archive and duplicate-header files are refused whole | `TestSaasMalformedRefused` |
| a value of the wrong kind never hides an element | `TestSaasWrongKindKeepsElement` |
| a grant that cannot be resolved is kept | `TestSaasUnresolvedGrantKept` |
| no SaaS permission matches a rule written for coding-tool patterns | `TestSaasRulesNeverMatchToolRules` |
| an older export cannot replace a newer one | `TestSaasOlderImportRefused` |
| file, page and row order change nothing | `TestSaasOrderIndependent` |
| a shared account or a group is never an accountable owner | `TestSaasSharedAccountNeverOwner` |
| hostile names and formula cells are escaped in every output format | `TestSaasHostileStringsEscaped` |
| IDs are stable across imports and differ per tenant | `TestSaasIDsStable` |
| the importers open no network connection and start no process | `internal/archtest` |

Each rule has a positive and a negative fixture per vendor that evaluates it,
and a planted mistake in each condition must make a test fail. Fixtures are
written by hand from the vendor's documented shapes, hold no real data, and
build any secret-shaped value at run time. New parser packages get fuzz targets
and a row in the layer table of the architecture test.
