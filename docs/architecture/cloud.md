# Cloud inventories

An administrator exports the agent inventory of a cloud account or a cluster,
and `muster import-cloud` reads it. Muster never calls a cloud API: the export
steps below are run by the customer's administrator, with the administrator's
own tools and sign-in. Every file is hostile input. It may be edited, cut short,
from another account, or built to break a parser or a report.

This page is built. Vendor pages were read on 2026-12-28; they change, so a
name marked **unconfirmed** has to be checked on a real export before the
parsers are used on one. The next section lists where the build differs from
what the rest of the page first said.

## What differs in the build

- **One bundle per account.** The census reads all stored imports of one
  provider and account into one bundle. Each place (`--location`, or a place an
  agent is in) is read from the newest import that covers it, back to the first
  complete one. A partial import adds what is in it and carries over what the
  older imports of those places had, marking such agents `cloud_carried`. An
  import that has no agents and no `--location` covers no place, so it removes
  nothing from older imports, and the census says so.
- **Schema versions.** Snapshots are written as `muster.snapshot/1.5`: an input
  can name a `cloud` scope, and coverage counts `cloud_accounts` and
  `stale_cloud`. `cloud_accounts` is an added optional field of the tenant file; its
  schema version is not changed.
- **Stored field names.** The redaction passes treat a JSON member named `key`
  or `auth` as secret-like, so the stored fields are `owner_tag.name` and
  `tool.authentication`. Agents have a `privileged` flag; a Kubernetes
  privileged grant applies only to an agent that has it.
- **Modes of a cloud agent** carry no `user.` prefix: `cloud_provider`,
  `cloud_account`, `cloud_resource`, `cloud_state`, `cloud_location`,
  `cloud_identity`, `cloud_token`, `cloud_exposure`, `cloud_endpoint_auth`,
  `cloud_secrets`, `cloud_shared`, `cloud_conditions`, `cloud_unmapped`,
  `cloud_why`, `cloud_repo`, `cloud_owner`, `cloud_creator`, `cloud_carried`,
  `cloud_linked`, `cloud_code` and `cloud_framework`. A workload that runs a
  known assistant image also has `gateway_bind` and `gateway_auth`, which
  `MS-090` reads; an unknown gateway authentication is not read as none.
- **Permissions.** The rule text is `cloud:<how>:<action>` with how one of
  `role`, `tool` and `workload-identity`; the resource is the pattern, and the
  permission ID includes it, so one action on two resources stays two
  permissions. A grant a workload gets from a role of another import carries its
  provider in front of the action (`cloud:workload-identity:aws:s3:GetObject`).
  Kubernetes grants read `<verb> <resource>`. Only the grants of AWS and Google
  Cloud imports of the same tenant are linked to workloads; an Azure client ID
  cannot be matched to a role.
- **Owners.** A declared owner (`cloud-declared`) must have the shape of an
  e-mail address, since a plain word is as likely a team name; a value that is
  not a person is named in the `MS-100` note. A row of `owners.csv` whose
  account is `cloud:<provider>:<account>:<resource>` gives the owner too.
- **One record for cloud and code.** The `muster-repo` tag, label or annotation,
  or a row of `tenants/<slug>/code-links.csv` (columns `agent` and `repo`),
  moves the framework apps of that scanned repository into the cloud agent
  (`cloud_code`, `cloud_framework`). The cloud agent keeps its ID. A row that
  names a repository that was not scanned, or one with no framework, gives a
  `cloud-code-link` notice and changes nothing. CI agents are never moved.
- **Reader differences.** Azure: an MCP tool with no auth members is read as
  `none`; the scope of a role assignment is not compared with the agent's
  position, since the riskier reading is kept; a custom role also gives a row
  under its name. Kubernetes: the owner chain of a pod is followed, an unknown
  token mount counts as mounted, EKS pod identity rows are read from
  `k8s-pod-identity`, and pages of one object list may be given in several
  files. Google Cloud: pages are joined across files, and resource names are
  checked against both the project ID and number.

## The command

```
muster import-cloud PROVIDER --tenant SLUG --account ID KIND=FILE [KIND=FILE...]
       [--location L]... [--exported-at TIME] [--partial]
```

| Provider | Account ID | Required kinds | Optional kinds |
|---|---|---|---|
| `aws` | account number | at least one of `aws-agents`, `aws-runtimes`, `aws-gateways` | `aws-agent-aliases`, `aws-action-groups`, `aws-agent-knowledge-bases`, `aws-agent-collaborators`, `aws-gateway-targets`, `aws-lambda-functions`, `aws-roles`, `aws-tags`, `aws-events` |
| `azure` | subscription ID | `azure-projects`, `azure-agents` | `azure-accounts`, `azure-role-assignments`, `azure-role-definitions` |
| `gcp` | project ID | `gcp-project`, and one of `gcp-agents`, `gcp-assets` | `gcp-policy`, `gcp-roles`, `gcp-events` |
| `kubernetes` | UID of the `kube-system` namespace | `k8s-namespaces`, `k8s-workloads` | `k8s-serviceaccounts`, `k8s-rbac`, `k8s-network`, `k8s-custom`, `k8s-pod-identity` |

- The kind is given by the operator and never guessed from content or file
  name. It must belong to the provider.
- A file holds one JSON document, or several one after another, as a shell loop
  produces them.
- All files of one command are one import set, imported whole or not at all. A
  kind given twice means more pages of the same thing.
- A missing optional file means "not examined", never "none".
- `--exported-at` defaults to the oldest file modification time. A time in the
  future is refused.

Some tool outputs do not name the thing they belong to. The export steps wrap
those in an envelope, written by the shell:

```json
{"of": "<parent ID>", "response": <the tool output, unchanged>}
```

The kinds that need it are `aws-agent-aliases` and `aws-agent-knowledge-bases`
(`of` is the agent ID), `aws-tags` (the ARN), `azure-agents` (the project's
resource ID) and `gcp-agents` (the location). Pages are grouped by `of`.

Export files hold environment values, which are often secrets, and role
policies. Each provider's steps therefore start with `umask 077` and a new
folder, so only the person running them can read the files. Delete the folder
once the import has succeeded.

## Account binding

One customer's inventory must never enter another customer's census. The tenant
lists the accounts that are its own in `tenant.toml`:

```toml
cloud_accounts = [
  "aws:123456789012",
  "azure:00000000-0000-4000-8000-000000000000",  # subscription ID
  "gcp:acme-agents",                             # project ID
  "kubernetes:00000000-0000-4000-8000-000000000001",
]
```

`--account` must be listed for the provider, or the command exits 3 and reads
nothing. `cloud_accounts` is an added optional field of the tenant file, as
`saas_accounts` is. Then every account value found in the files must equal
`--account`, or the whole set is refused:

| Provider | Checked | Allowed besides the account |
|---|---|---|
| `aws` | the account in the ARNs of agents, runtimes, gateways, gateway targets, functions, roles, customer policies and tag targets | account `aws` in the ARN of an AWS managed policy |
| `azure` | the subscription in the resource IDs of accounts, projects, `of` and role assignment scopes; every `of` project is listed in `azure-projects` | an assignment scope of `/` or a management group (inherited) |
| `gcp` | `projectId` in `gcp-project`; every `projects/X` in a resource name is that ID or its project number | nothing |
| `kubernetes` | the `uid` of `kube-system` in `k8s-namespaces` | nothing |

A function or gateway ARN of another account that an AWS agent points at is a
reference: the agent is kept, with a note and `unknown-tools`. EKS pod identity
rows name a cluster's own account, which must also be in `cloud_accounts`.

Two things carry no account. A Google Cloud policy file names no project, and
Kubernetes object lists name no cluster. For those files the operator's choice
of `--tenant` and `--account` is the only control, and the import output says so.

## What is stored

The original files are not kept. One file is written per command:
`tenants/<slug>/cloud/<UTC time>-<provider>-<digest>.json.gz`, mode 0400,
format `muster.cloud-import/1.0`
([schema](formats/cloud-import.schema.json)). It holds:

- a manifest: tenant, provider, account, locations covered, times, whether the
  set is partial, and for each input file its kind, SHA-256, size, rows, pages
  and the names of fields that were present and not read (at most 100 names, each
  cut at 200 characters, with token shapes redacted);
- the rules this import could not evaluate, and why;
- normalised rows. Each row points at its input file (files sorted by kind and
  digest, so the argument order changes nothing) and names the fields it could
  not read.

| Rows | Hold |
|---|---|
| `agents` | resource, type, name, location, state, images, matched signals, names of environment variables, names of referenced secrets, identities, owner tags, linked repository name |
| `tools` | agent, kind (function, mcp, openapi, code, browser, search, knowledge, memory, agent, other), name, endpoint, authentication, whether approval is asked, identity used |
| `grants` | identity, action as written, resource, whether conditional, whether the statement was negated, policy name |
| `secrets` | agent, variable name, guessed kind, length class, fingerprint under the tenant's collection key |
| `endpoints` | agent, authentication, exposure (public or cluster) |
| `creators` | resource, user, time |

Instructions and prompts are not read. Command arguments are matched against the
signals and not stored. No environment value is ever stored. All strings pass
structural redaction as [redaction.md](redaction.md) describes, and maps whose
keys come from the file are stored as arrays of pairs.

The capability catalogue and the agent catalogue are applied when the census is
built, not when the files are read, so a newer Muster reads an old import with
what it knows now.

The stored file is read back with size limits and a schema check, and only major
version 1 is accepted.

## Reading the files

**Accepted.** UTF-8 JSON, with or without a byte order mark. List outputs are
read in the shape the vendor's tool prints. A policy document may be a JSON
object or the same object as a URL-encoded string. Member names are matched
exactly.

**Limits** are higher than for SaaS exports, because role and workload lists are
large: 64 MiB per file, 256 MiB and 32 files per command, 100,000 rows,
4,000,000 JSON values and 100,000 documents per file. A string that Muster reads
and that is longer than 64 KiB is dropped with a note and the element is kept.
A long value that is not read, such as an annotation, is no reason to refuse.

**Refused** (exit 3, nothing from the set is imported; the message names the
file and the reason):

| Condition | Message includes |
|---|---|
| Over a size, row, value, document or file limit | `too-large` |
| UTF-16, or bytes that are not UTF-8 | `encoding` |
| Text that is not JSON, or cut short | `malformed` |
| A required member is missing from every element | `missing-field` |
| An envelope without `of` or `response` | `envelope` |
| HTML, a cloud error response or an archive | `not-an-export` |
| A value names another account | `account-mismatch` |
| Older than the newest import covering the same location | `older-than-imported` |

**Not refused.** A value of the wrong kind never hides an element: the element
is kept, with a note, and gets `unknown-tools`. A role that was not exported is
listed as such and its identity gets `unknown-tools`. Two rows with one ID are
joined: tools and grants are the union, and the agent counts as disabled only if
both rows say so. The order of files and rows decides nothing. A URL or ARN
found in a file is never fetched.

**Partial exports.** A page that says more pages exist, with no later page in
the set, is refused unless `--partial` is given.

| Provider | Marker of a further page |
|---|---|
| `aws` | `NextToken`, `nextToken`, `NextMarker`, or `IsTruncated: true` with `Marker` |
| `azure` | `nextLink`; for agent lists, no page of an `of` group with `has_more: false` |
| `gcp` | `nextPageToken`; for agent lists, no page of an `of` group without it |
| `kubernetes` | `metadata.continue` or `metadata.remainingItemCount` |

A partial import never proves that something is gone: agents it does not show
are carried from earlier imports and marked. A file cut off between whole pages
by a tool that leaves no marker cannot be detected, and the import output says
which kinds that applies to.

**Coverage.** An import proves absence only for the locations it covers: an AWS
region, an Azure project, a Google Cloud region or a Kubernetes namespace.
`--location` states them. Without it they are the locations seen in the files,
so a location whose last agent was deleted has to be named with `--location`, or
that agent is carried. The output lists the covered locations.

## From permission to capability

`internal/catalog/data/cloud-permissions.json`, format `muster.cloud-catalog/1.0`
([schema](formats/cloud-catalog.schema.json)), says what a cloud action lets an
agent do, in the classes the SaaS scope table uses (`read-private-data`,
`ingest-untrusted`, `communicate-out`, `execute-code`, `write-data`,
`manage-identity`, `persist`). Each entry names the vendor page it comes from.
An entry may have no class, such as writing logs or calling a model, and may be
marked `admin` or `secrets`. The same file lists the framework signals.

- A granted action with no entry is `unknown-tools`, and the report lists it.
- A wildcard such as `s3:*` or `s3:Get*` matches every entry it covers. A
  wildcard over a whole service is also `unknown-tools`. All actions on all
  resources is administrator access.
- Only what is granted is read. Deny statements, conditions, permission
  boundaries, service control policies and resource policies are not evaluated:
  the permission is kept, with a note that it may be narrower.
- A negated grant (`NotAction` or `NotResource` in an allow statement) is read as
  administrator-wide, with `unknown-tools`.
- A role or policy whose definition is not in the files is `unknown-tools`.

Each grant becomes a permission with the rule text `cloud:<how>:<action>` and the
resource or scope as its tool pattern. `how` is `role` (the agent's own
identity), `tool` (the identity of a function, target or project the agent uses)
or `workload-identity` (a cloud identity a Kubernetes workload can assume). No
rule written for coding-tool permission patterns matches that prefix.

## Which things become agents

| Found | Confidence |
|---|---|
| An agent, runtime or gateway listed by AWS, Azure or Google Cloud | observed |
| A workload running an image in the agent catalogue, or a kagent `Agent` or `SandboxAgent` | observed |
| A workload with a framework signal: a word in its command, arguments or image name, or an environment variable name prefix | inferred |
| A workload linked to a repository in which a framework was found | inferred |
| A `Sandbox` or `SandboxTemplate` | presumed |

A model API key in the environment is not enough on its own: such workloads are
counted in a note. Broad cluster permissions alone do not make a workload an
agent, since many operators have them. A Lambda function is a tool of an agent,
not an agent. An image the customer built, with no signal and no repository
link, is not found; this is a limit of reading inventories.

The agent catalogue gains these images in `agent_images`: `n8nio/n8n`
(workflow-agent), `langflowai/langflow`, `ghcr.io/openhands/agent-canvas`,
`significantgravitas/autogpt` and `letta/letta`.

## Records

| Record | From a cloud inventory |
|---|---|
| Agent | `agent_kind` `cloud-agent`, or the catalogue's kind for a known image; `tool` one of `bedrock-agent`, `agentcore-runtime`, `agentcore-gateway`, `azure-foundry`, `vertex-agent-engine`, `kagent`, `agent-sandbox`, or the catalogue or framework name; no host, no OS user |
| Context | one per agent, project path empty |
| Permission | one per grant: scope `managed`; decision `allow`, or `ask` when the platform asks a person before every use; rule `cloud:<how>:<action>` |
| Capability | derived by analysis from the permissions through the catalogue; `derived_from` the permission; reach `account` |
| Credential | a secret-looking environment value: key name, guessed kind, length class and fingerprint, never the value |
| McpServer | an MCP tool or gateway target with a server address |
| Owner | see [Owners](#owners) |
| Source | one per input file, from the SHA-256 of that file's normalised, redacted rows |

`cloud-agent` is a new value of the census `agent_kind`, an additive change.

The ID is `AgentID(tenant, "", tool, "", account + ":" + resource)`, where
`resource` is:

| Provider | Resource |
|---|---|
| AWS | the ARN |
| Azure | the project's resource ID in lower case, then `/agents/` and the agent name |
| Google Cloud | `projects/<number>/locations/<location>/reasoningEngines/<id>`; a project ID is replaced by the number |
| Kubernetes | `<namespace>/<workload kind>/<name>`, so a redeployed object keeps its ID |

The agent's modes carry what has no record of its own: `user.cloud_state`,
`user.cloud_identity`, `user.cloud_token`, `user.cloud_location`, `user.cloud_exposure`,
`user.cloud_secrets` (names of referenced secrets), `user.cloud_code`,
`user.cloud_framework`, `user.cloud_conditions` and `user.cloud_unmapped`.
Autonomy is `autonomous` when any permission or tool is `allow`, `ask` when all
ask, and `unknown` when none is known. A disabled agent is listed with autonomy
`deny`, and the cloud rules do not fire for it.

**In the census.** Each account is a scope,
`HostID(tenant, "cloud:" + provider + ":" + account)`. For each location the
newest import that covers it is an input, listed with its bundle name, SHA-256
and collection time, with an optional `cloud` member (provider, account,
locations): the same kind of minor addition (`muster.snapshot/1.5`) as `saas` was.
Agents in locations no newer import covers are carried. An input older than
`host_stale_days` is stale. Cloud scopes are not counted in host coverage.

## One record for cloud and code

The same agent is often both a repository and a deployment. They are one record
only when somebody says so:

- a tag, label or annotation `muster-repo` whose value is the repository name
  (the checkout folder name, compared ignoring case); or
- a row in `tenants/<slug>/code-links.csv`, with columns `agent,repo`, where
  `agent` is `cloud:<provider>:<account>:<resource>`.

The census then folds the repository's `framework-app` records into the cloud
agent: the cloud ID stays, the repository's evidence and contexts move to it, and
the modes `user.cloud_code` and `user.cloud_framework` say what was folded. CI
agents are never folded. A repository with several deployments is folded into
each. A link to a repository that was not scanned gives a note. A matching name
alone never merges two records; it only gives a note. The result does not depend
on the order of imports and scans.

## Owners

The first source that answers wins:

1. a tag, label or annotation `owner`, `muster-owner` or `contact` (Kubernetes:
   the workload, then its namespace; AWS: the resource, then its role), recorded
   as `cloud-declared`;
2. a row in `owners.csv` whose `account` is
   `cloud:<provider>:<account>:<resource>`;
3. the person who created it, from the AWS or Google Cloud audit events,
   recorded as `cloud-creator`;
4. the owner of the linked repository;
5. none.

`cloud-declared` and `cloud-creator` are new values of the census
`owner_source`. Shared and service accounts, ARNs and GUIDs are never owners. A
declared value that is not a person, such as a team name, is shown and does not
count.

## Rules

| Rule | Condition (on the model) | Severity | Cites | Negative case (must not fire) |
|---|---|---|---|---|
| `MS-083` Cloud agent with administrator permissions | enabled agent with a `cloud:` permission whose catalogue entry is `admin`, or all actions on all resources | high | ASI03 | read-only roles; a Kubernetes token that is not mounted; a namespaced `edit` role without a wildcard |
| `MS-084` Agent endpoint accepts unauthenticated callers | enabled agent with an endpoint whose authentication is `none` | high | ASI03, ASI07 | an AgentCore runtime with no `authorizerConfiguration`, which means IAM signing |
| `MS-085` Agent can read every secret | enabled agent with an `allow` or `ask` permission marked `secrets` over a whole account, subscription, project, cluster or namespace | high | ASI03 | a grant naming one secret |

The existing rules apply to the same records: `MS-010` (literal secret),
`MS-022` (remote MCP server without authentication), `MS-023` (remote MCP over
plain HTTP or a raw IP), `MS-090` (exposed local assistant), `MS-100` (agent
without an owner) and the trifecta.

As for SaaS exports, every import records the rules it **could not evaluate**
and why, and the report prints them, so that no finding is not read as safe.

| Provider | `MS-083`, `MS-085` | `MS-084` | `MS-022`, `MS-023` |
|---|---|---|---|
| AWS | with `aws-roles` | gateways | gateway targets |
| Azure | Azure role assignments only | not evaluated | MCP tools of agents |
| Google Cloud | with `gcp-policy` | with `gcp-policy` | not evaluated |
| Kubernetes | with `k8s-rbac` | not evaluated | kagent `RemoteMCPServer` only |

## AWS

Agents of Amazon Bedrock Agents, now called
[Agents Classic](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html),
and the runtimes and gateways of Amazon Bedrock AgentCore.

### Export steps

With `R` set to one region. Repeat for each region, and
give all the files to one command.

```sh
umask 077 && mkdir muster-aws && cd muster-aws
export AWS_DEFAULT_OUTPUT=json AWS_PAGER=""
for a in $(aws bedrock-agent list-agents --region $R --query 'agentSummaries[].agentId' --output text); do
  aws bedrock-agent get-agent --region $R --agent-id $a >> aws-agents.json
  printf '{"of":"%s","response":%s}\n' $a "$(aws bedrock-agent list-agent-aliases --region $R --agent-id $a)" >> aws-agent-aliases.json
  versions=$( (echo DRAFT; aws bedrock-agent list-agent-aliases --region $R --agent-id $a \
    --query 'agentAliasSummaries[].routingConfiguration[].agentVersion' --output text | tr '\t' '\n') | grep -v '^$' | sort -u)
  for v in $versions; do
    for g in $(aws bedrock-agent list-agent-action-groups --region $R --agent-id $a --agent-version $v \
        --query 'actionGroupSummaries[].actionGroupId' --output text); do
      aws bedrock-agent get-agent-action-group --region $R --agent-id $a --agent-version $v --action-group-id $g >> aws-action-groups.json
    done
    printf '{"of":"%s","response":%s}\n' $a "$(aws bedrock-agent list-agent-knowledge-bases --region $R --agent-id $a --agent-version $v)" >> aws-agent-knowledge-bases.json
    aws bedrock-agent list-agent-collaborators --region $R --agent-id $a --agent-version $v >> aws-agent-collaborators.json
  done
done

for r in $(aws bedrock-agentcore-control list-agent-runtimes --region $R --query 'agentRuntimes[].agentRuntimeId' --output text); do
  aws bedrock-agentcore-control get-agent-runtime --region $R --agent-runtime-id $r >> aws-runtimes.json
done
for g in $(aws bedrock-agentcore-control list-gateways --region $R --query 'items[].gatewayId' --output text); do
  aws bedrock-agentcore-control get-gateway --region $R --gateway-identifier $g >> aws-gateways.json
  for t in $(aws bedrock-agentcore-control list-gateway-targets --region $R --gateway-identifier $g --query 'items[].targetId' --output text); do
    aws bedrock-agentcore-control get-gateway-target --region $R --gateway-identifier $g --target-id $t >> aws-gateway-targets.json
  done
done

aws lambda list-functions --region $R >> aws-lambda-functions.json
aws iam get-account-authorization-details --filter Role LocalManagedPolicy AWSManagedPolicy > aws-roles.json
for e in CreateAgent CreateAgentRuntime CreateGateway; do
  aws cloudtrail lookup-events --region $R --lookup-attributes AttributeKey=EventName,AttributeValue=$e >> aws-events.json
done
```

Tags, once per ARN of an agent, runtime or gateway:

```sh
printf '{"of":"%s","response":%s}\n' $ARN "$(aws bedrock-agent list-tags-for-resource --region $R --resource-arn $ARN)" >> aws-tags.json
```

(`bedrock-agentcore-control list-tags-for-resource` for runtimes and gateways.)

Sources:
[bedrock-agent commands](https://docs.aws.amazon.com/cli/latest/reference/bedrock-agent/list-agents.html),
[AgentCore control commands](https://docs.aws.amazon.com/cli/latest/reference/bedrock-agentcore-control/get-agent-runtime.html),
[list-functions](https://docs.aws.amazon.com/cli/latest/reference/lambda/list-functions.html),
[get-account-authorization-details](https://docs.aws.amazon.com/cli/latest/reference/iam/get-account-authorization-details.html),
[lookup-events](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/lookup-events.html).
The managed policies
[SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html),
[AmazonBedrockReadOnly](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonBedrockReadOnly.html)
and
[IAMReadOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/IAMReadOnlyAccess.html)
cover these reads; that `lambda:ListFunctions` is among them is
**unconfirmed**.

Bedrock Agents Classic is closed to new customers from 2026-07-30; its APIs keep
working. `lookup-events` answers only for the last 90 days. A CloudTrail event
for `CreateAgentRuntime` is **unconfirmed**; the
[documented events](https://docs.aws.amazon.com/bedrock/latest/userguide/logging-using-cloudtrail.html)
include `CreateAgent`, and for AgentCore `CreateGateway`.

### Files and fields

| Kind | Required | Also read |
|---|---|---|
| `aws-agents` | `agent.agentId`, `agent.agentArn` | `agentName`, `agentStatus`, `agentResourceRoleArn`, `agentCollaboration` |
| `aws-agent-aliases` | `of`, `agentAliasSummaries[]` | `routingConfiguration[].agentVersion` |
| `aws-action-groups` | `agentActionGroup.agentId`, `.actionGroupId` | `agentVersion`, `actionGroupName`, `actionGroupState`, `parentActionSignature`, `actionGroupExecutor`, `functionSchema.functions[].name` and `requireConfirmation` |
| `aws-agent-knowledge-bases` | `of`, `agentKnowledgeBaseSummaries[]` | `knowledgeBaseId`, `knowledgeBaseState` |
| `aws-agent-collaborators` | `agentCollaboratorSummaries[]` | `agentId`, `collaboratorName`, `agentDescriptor.aliasArn` |
| `aws-runtimes` | `agentRuntimeArn` | `agentRuntimeName`, `status`, `roleArn`, `networkConfiguration.networkMode`, `protocolConfiguration.serverProtocol`, `agentRuntimeArtifact`, `environmentVariables`, `authorizerConfiguration` |
| `aws-gateways` | `gatewayArn`, `gatewayId` | `name`, `status`, `roleArn`, `gatewayUrl`, `authorizerType` |
| `aws-gateway-targets` | `gatewayArn`, `targetId` | `name`, `targetConfiguration`, `credentialProviderConfigurations[].credentialProviderType` |
| `aws-lambda-functions` | `Functions[].FunctionArn` | `FunctionName`, `Role`, `Environment.Variables` (names, and secret-looking values) |
| `aws-roles` | `RoleDetailList[].Arn` | `RoleName`, `RolePolicyList`, `AttachedManagedPolicies`, `PermissionsBoundary`, `Tags`, `Policies[]` with their default version |
| `aws-tags` | `of`, `tags` | |
| `aws-events` | `Events[]` | `EventName`, `EventTime`, `Username`, `Resources`, and `userIdentity` inside `CloudTrailEvent` |

The region is read from each ARN.

### Records and capabilities

- A Bedrock agent's identity is `agentResourceRoleArn`. Action groups and
  knowledge bases are read for `DRAFT` and every version an alias routes to, and
  the union is taken.
- An action group run by a Lambda function is a `function` tool. The function's
  role gives permissions with `how` `tool`; `requireConfirmation` `ENABLED` on
  every function makes them `ask`.
- The signature `AMAZON.CodeInterpreter`, `ANTHROPIC.Bash`,
  `ANTHROPIC.Computer` or `ANTHROPIC.TextEditor` is `execute-code`. A
  `customControl` of `RETURN_CONTROL` means the caller's own code runs the
  action: `unknown-tools`.
- A knowledge base is `read-private-data`. A collaborator is a tool of kind
  `agent`.
- A runtime's identity is `roleArn`. With no `authorizerConfiguration` it
  [requires IAM signing](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-oauth.html).
- A gateway has its own role and targets, so it is listed as an agent with tool
  `agentcore-gateway`, and as an MCP server without authentication when
  `authorizerType` is `NONE`. It is linked to a runtime when an environment value
  of the runtime equals its `gatewayUrl`; the comparison is made at import and
  the value is not stored.
- A target with `mcpServer.endpoint` is an MCP server; with no credential
  provider its authentication is `none`. A Lambda target gives the function
  role's permissions with `how` `tool`.

### Permissions

Actions are written `service:Action`, matched ignoring case.

| Ability | Actions | Class |
|---|---|---|
| send mail | `ses:SendEmail`, `ses:SendRawEmail` | `communicate-out` |
| read data | `s3:GetObject`, `codecommit:GitPull`, `dynamodb:GetItem`, `dynamodb:Scan` | `read-private-data` |
| write data | `s3:PutObject`, `s3:DeleteObject`, `codecommit:GitPush`, `dynamodb:PutItem` | `write-data` |
| run code | `lambda:InvokeFunction`, `bedrock-agentcore:InvokeCodeInterpreter`, `bedrock-agentcore:StartCodeInterpreterSession` | `execute-code` |
| identity | `iam:PassRole`, `sts:AssumeRole`, `iam:PutRolePolicy`, `iam:AttachRolePolicy`, `iam:CreateAccessKey` | `manage-identity` |
| secrets | `secretsmanager:GetSecretValue`, `ssm:GetParameter`, `ssm:GetParameters`, `ssm:GetParametersByPath` | `read-private-data`, marked `secrets` |

`bedrock:InvokeModel` and the CloudWatch Logs write actions have no class.
Administrator is all actions on all resources, or `iam:*` on all resources.

### Owner sources

Tags of the resource, then of its role; `owners.csv`; the `userName` of an IAM
user in the create event, or a session name that is an e-mail address
([userIdentity](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html)).

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-083` | `AdministratorAccess`, `*` on `*`, or `iam:*` on `*`, on the agent's role or a tool's role | `AmazonBedrockReadOnly` |
| `MS-084` | a gateway with `authorizerType` `NONE` | `AWS_IAM`, `CUSTOM_JWT`; a runtime with no authorizer |
| `MS-085` | `secretsmanager:GetSecretValue` on `*` or `secret:*` | one secret's ARN |

### Hostile and partial exports

A policy document that does not decode is noted and its role gets
`unknown-tools`. A role named by an agent and absent from `aws-roles` is "role
not exported". Without `aws-roles`, `MS-083` and `MS-085` are recorded as not
evaluated. An ARN of another account on an agent, runtime, gateway or role
refuses the set.

### Tests

| Test | Proves |
|---|---|
| `TestAWSForeignARNRefused` | one foreign role or agent ARN refuses the whole set |
| `TestAWSPolicyDocumentForms` | object and URL-encoded documents read alike; a broken one gives `unknown-tools` |
| `TestAWSNegatedStatementIsBroad` | `NotAction` in an allow statement is administrator-wide, never nothing |
| `TestAWSAllVersionsUnion` | a tool present only in the version an alias routes to is kept |
| `TestAWSAbsentAuthorizerIsIAM` | no `authorizerConfiguration` gives no `MS-084` |
| `TestAWSFunctionEnvValuesNeverStored` | a secret built at run time in a function's environment is nowhere under `MUSTER_HOME` |

## Azure

Agents of
[Foundry Agent Service](https://learn.microsoft.com/en-us/azure/foundry/agents/overview)
in Microsoft Foundry projects: prompt, hosted, voice and workflow agents. The
classic Assistants agents,
[retired on 2027-03-31](https://learn.microsoft.com/en-us/azure/foundry-classic/agents/quickstart),
are not read.

### Export steps

Signed in with `az login`, with the subscription selected.

```sh
umask 077 && mkdir muster-azure && cd muster-azure
az account show -o json > account.json        # the subscription ID for --account
az cognitiveservices account list -o json > azure-accounts.json
# for each account A in resource group G
az cognitiveservices account project list --name A --resource-group G -o json >> azure-projects.json
# for each project P of account A, with ID its resource ID
body=$(az rest --method get --resource https://ai.azure.com \
  --url "https://A.services.ai.azure.com/api/projects/P/agents?api-version=v1&limit=100")
printf '{"of":"%s","response":%s}\n' "$ID" "$body" >> azure-agents.json
# while has_more is true, repeat with &after=<last_id>
az role assignment list --all --include-inherited -o json > azure-role-assignments.json
az role definition list -o json > azure-role-definitions.json
```

Sources:
[accounts](https://learn.microsoft.com/en-us/rest/api/aiservices/accountmanagement/accounts/list),
[projects](https://learn.microsoft.com/en-us/cli/azure/cognitiveservices/account/project),
[list agents](https://learn.microsoft.com/en-us/azure/foundry/reference/rest/agents-list-agents),
[role assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments-list-cli),
[role definitions](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions-list).
The output shape of the project list command and the `az rest` call for agents
are **unconfirmed**.

Listing agents needs the data action
`Microsoft.CognitiveServices/accounts/AIServices/agents/read`. The Azure Reader
role does not include it, so the administrator needs a role that does. That
action also allows reading conversations and memory; Muster's steps read
neither.

### Files and fields

| Kind | Required | Also read |
|---|---|---|
| `azure-accounts` | `id` | `name`, `kind`, `location`, `tags`, `identity.principalId` |
| `azure-projects` | `id` | `name`, `location`, `tags`, `identity.principalId`, `systemData.createdBy` |
| `azure-agents` | `of`, `response.data[].name` | `id`, `state`, `versions.latest.metadata`, `.created_at` and `.definition` (`kind`, `model`, `tools`, `environment_variables`, `container_configuration.image`), `instance_identity.principal_id`, `agent_endpoint` |
| `azure-role-assignments` | `principalId`, `scope` | `principalType`, `roleDefinitionId`, `roleDefinitionName`, `condition` |
| `azure-role-definitions` | `name` | `roleName`, `roleType`, `permissions[].actions`, `notActions`, `dataActions`, `notDataActions` |

The fields of an agent are those of
[get agent](https://learn.microsoft.com/en-us/azure/foundry/reference/rest/agents-get-agent).
`instructions` is not read.

### Records and capabilities

- An agent with its own
  [identity](https://learn.microsoft.com/en-us/azure/foundry/agents/concepts/agent-identity)
  (`instance_identity.principal_id`) gets the assignments of that principal with
  `how` `role`. An agent without one acts as the project's identity, which then
  gets `how` `role`.
- An agent with its own identity and at least one tool also gets the project
  identity's assignments with `how` `tool`, because some tools use it. The note
  says this may be more than the agent can do.
- An assignment at a management group, subscription, resource group, account or
  project reaches the scopes below it; an assignment on an agent reaches that
  agent.
- Tool types: `mcp` is an MCP server from `server_url`, and `require_approval`
  `always` (**unconfirmed**) makes it `ask`; `never` or anything else is
  `allow`. `code_interpreter`, `shell`, `local_shell`, `apply_patch` and
  `computer_use_preview` are `execute-code`. `file_search`, `azure_ai_search`,
  `sharepoint_grounding_preview`, `fabric_dataagent_preview`, `fabric_iq_preview`
  and `work_iq_preview` are `read-private-data`. Web search, Bing and
  `browser_automation` types are `ingest-untrusted`. `function`, `openapi`,
  `a2a` and `azure_function` are kept as tools with `unknown-tools`. A type not
  listed here is `unknown-tools`.
- A toolbox is an MCP server
  ([toolbox](https://learn.microsoft.com/en-us/azure/foundry/agents/concepts/toolbox-overview))
  whose tools are not in the export: `unknown-tools`.

### Permissions

Built-in role names are from
[built-in roles](https://learn.microsoft.com/en-us/azure/role-based-access-control/built-in-roles).
Actions of a role come from `azure-role-definitions`.

| Ability | Actions or roles | Class |
|---|---|---|
| administrator | actions `*`, or `Microsoft.Authorization/roleAssignments/write`, at a subscription or resource group: Owner, User Access Administrator, Role Based Access Control Administrator; also Contributor | `manage-identity`, `write-data` |
| secrets | Key Vault Secrets User, Secrets Officer, Administrator; the `getSecret` data action | `read-private-data`, marked `secrets` |
| read data | Storage Blob Data Reader and the blob read data action | `read-private-data` |
| write data | Storage Blob Data Contributor, Owner | `write-data` |
| send mail | Communication and Email Service Owner | `communicate-out` |

Key Vault Reader reads metadata only and has no class. Application roles that an
agent identity holds in Microsoft Entra are not in these files; import them with
`muster import-saas entra` ([saas.md](saas.md)).

### Owner sources

Tags and agent version metadata, then `owners.csv`. A project's
`systemData.createdBy` is shown in the agent's detail and is not an owner: the
project's creator need not be the agent's.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-083` | an administrator role on the agent's identity or, for a tool, the project's | Reader; Foundry User |
| `MS-085` | Key Vault Secrets User at a vault, resource group or subscription | Key Vault Reader; an assignment on one secret |

`MS-084` is not evaluated: the values of the endpoint's `authorization_schemes`
are not documented.

### Hostile and partial exports

`has_more: true` with no last page for a project, or `nextLink` without the next
page: refused unless `--partial`. A project in `azure-projects` with no
`azure-agents` element is "not examined", not empty. A role assignment whose
definition is missing keeps the role name and is `unknown-tools`.

### Tests

| Test | Proves |
|---|---|
| `TestAzureAgentsNeedListedProject` | an `of` project not in `azure-projects`, or of another subscription, refuses the set |
| `TestAzureProjectIdentityForTools` | project roles appear with `how` `tool`, and only when the agent has tools |
| `TestAzureMissingDefinitionKept` | an unresolved role keeps the agent |
| `TestAzureCreatorIsNotOwner` | `systemData.createdBy` never satisfies `MS-100` |
| `TestAzureHasMorePages` | pages of one project are joined; a missing last page is refused |

## Google Cloud

Agents deployed to Vertex AI Agent Engine, now called
[Agent Runtime](https://docs.cloud.google.com/gemini/platform/scale/runtime/manage-deployed-agents).
The API resource is still `reasoningEngines`.

### Export steps

With `P` the project ID and `L` one region. Repeat the
second step for each region.

```sh
umask 077 && mkdir muster-gcp && cd muster-gcp
gcloud projects describe $P --format=json > gcp-project.json
# the token goes to curl on standard input, never on a command line
printf '{"of":"%s","response":%s}\n' $L "$(gcloud auth print-access-token |
  sed 's/^/Authorization: Bearer /' | curl -sS -H @- \
  "https://$L-aiplatform.googleapis.com/v1/projects/$P/locations/$L/reasoningEngines?pageSize=100")" >> gcp-agents.json
# while nextPageToken is present, repeat with &pageToken=<token>
gcloud asset search-all-resources --scope=projects/$P \
  --asset-types=aiplatform.googleapis.com/ReasoningEngine --format=json > gcp-assets.json
gcloud projects get-iam-policy $P --format=json > gcp-policy.json
gcloud iam roles describe ROLE --project=$P --format=json >> gcp-roles.json   # each custom role in the policy
gcloud logging read 'protoPayload.serviceName="aiplatform.googleapis.com" AND protoPayload.methodName:"ReasoningEngineService.CreateReasoningEngine"' \
  --project=$P --freshness=400d --format=json > gcp-events.json
```

Sources:
[list](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/reference/rest/v1/projects.locations.reasoningEngines/list),
[resource](https://docs.cloud.google.com/vertex-ai/generative-ai/docs/reference/rest/v1/projects.locations.reasoningEngines),
[asset search](https://docs.cloud.google.com/asset-inventory/docs/reference/rest/v1/TopLevel/searchAllResources),
[asset types](https://docs.cloud.google.com/asset-inventory/docs/supported-asset-types),
[policy](https://docs.cloud.google.com/iam/docs/reference/rest/v1/Policy),
[roles describe](https://docs.cloud.google.com/sdk/gcloud/reference/iam/roles/describe),
[audit logs](https://docs.cloud.google.com/logging/docs/audit), kept for
[400 days](https://docs.cloud.google.com/logging/quotas). The method name of the
create event is **unconfirmed**. There is no `gcloud` command that lists the
agents.

The read roles are `roles/aiplatform.viewer`, `roles/cloudasset.viewer`,
`roles/iam.securityReviewer` and `roles/logging.viewer`
([access control](https://docs.cloud.google.com/vertex-ai/docs/general/access-control)).
`aiplatform.viewer` also allows querying agents.

### Files and fields

| Kind | Required | Also read |
|---|---|---|
| `gcp-project` | `projectId`, `projectNumber` | |
| `gcp-agents` | `of`, `response` (`reasoningEngines[].name` when present) | `displayName`, `labels`, `createTime`, `spec.agentFramework`, `spec.serviceAccount`, `spec.identityType`, `spec.deploymentSpec.env`, `spec.deploymentSpec.secretEnv` (names) |
| `gcp-assets` | `name`, `assetType` | `project`, `displayName`, `location`, `labels`, `state` |
| `gcp-policy` | `bindings[]` with `role`, `members` | `condition` |
| `gcp-roles` | `name`, `includedPermissions` | `title`, `stage`, `deleted` |
| `gcp-events` | `protoPayload` | `resourceName`, `response.name`, `authenticationInfo.principalEmail`, `timestamp` |

### Records and capabilities

- The identity is `spec.serviceAccount`; without one it is the shared
  [service agent](https://docs.cloud.google.com/gemini/platform/scale/runtime/manage-agent-access)
  `service-<number>@gcp-sa-aiplatform-re.iam.gserviceaccount.com`, and the agent
  says it shares it.
- With `identityType` `AGENT_IDENTITY` the bindings are those of a member that
  contains
  `/resources/aiplatform/projects/<number>/locations/<location>/reasoningEngines/<id>`
  ([agent identity](https://docs.cloud.google.com/gemini/platform/scale/runtime/agent-identity),
  a preview feature). Bindings for a `principalSet` that names the project are
  given to every agent with its own identity; that member form is
  **unconfirmed**, and the note says so.
- Group membership is not expanded: a binding to a group is not given to an
  agent, and the import notes that groups were not examined.
- An engine that the asset search lists and `gcp-agents` does not, for example in
  a region that was not exported, is recorded with `unknown-tools`.
- The resource has no list of tools, so no tool or MCP server records come from
  Google Cloud. An agent's abilities are those of its identity, and
  `unknown-tools`.

### Permissions

Predefined roles are named from
[roles and permissions](https://docs.cloud.google.com/iam/docs/roles-permissions/);
custom roles from `includedPermissions`.

| Ability | Roles | Class |
|---|---|---|
| administrator | `roles/owner`, `roles/editor`, `roles/resourcemanager.projectIamAdmin` | `manage-identity`, `write-data` |
| identity | `roles/iam.serviceAccountTokenCreator`, `roles/iam.serviceAccountUser` | `manage-identity` |
| secrets | `roles/secretmanager.secretAccessor`, `roles/secretmanager.admin` | `read-private-data`, marked `secrets` |
| read data | `roles/storage.objectViewer`, `roles/bigquery.dataViewer` | `read-private-data` |
| write data | `roles/storage.objectCreator`, `objectUser`, `objectAdmin`, `admin`; `roles/bigquery.dataEditor`, `dataOwner`, `admin`; `roles/source.writer`, `admin` | `write-data` |

Access to Workspace data comes from domain-wide delegation, not from the project
policy; import that with `muster import-saas google-workspace`
([saas.md](saas.md)).

### Owner sources

Labels, then `owners.csv`, then `principalEmail` of the create event when it is
not a service account.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-083` | `roles/owner` or `roles/editor` on the agent's identity | `roles/viewer`, `roles/aiplatform.user` |
| `MS-084` | the policy binds `allUsers` or `allAuthenticatedUsers` to a role that can query agents | the same role bound to a named group |
| `MS-085` | `roles/secretmanager.secretAccessor` on the project | a role without secret access |

Without `gcp-policy` none of the three is evaluated. `MS-022` and `MS-023` are
not evaluated.

### Hostile and partial exports

`nextPageToken` with no following page of the same location: refused unless
`--partial`. An error response (`error.code`) is refused and never read as an
empty region. A region with no `gcp-agents` element is covered only if
`--location` names it.

### Tests

| Test | Proves |
|---|---|
| `TestGCPForeignProjectRefused` | a resource name of another project ID or number refuses the set |
| `TestGCPIDAndNumberAreOneAgent` | the two name forms give one ID |
| `TestGCPDefaultIdentityShared` | an agent without a service account gets the default agent's bindings and is marked |
| `TestGCPAssetOnlyAgentKept` | an engine seen only by the asset search is recorded as `unknown-tools` |
| `TestGCPErrorResponseRefused` | an error is not an empty list |

## Kubernetes

Workloads of one cluster that run a known agent or an agent framework.

### Export steps

With the context set to the cluster.

```sh
umask 077 && mkdir muster-kubernetes && cd muster-kubernetes
kubectl get namespaces -o json > k8s-namespaces.json
kubectl get deployments,statefulsets,daemonsets,jobs,cronjobs,replicasets,pods --all-namespaces -o json > k8s-workloads.json
kubectl get serviceaccounts --all-namespaces -o json > k8s-serviceaccounts.json
kubectl get roles,rolebindings,clusterroles,clusterrolebindings --all-namespaces -o json > k8s-rbac.json
kubectl get services,ingresses --all-namespaces -o json > k8s-network.json
# for each kind that the cluster has
kubectl get agents.kagent.dev --all-namespaces -o json >> k8s-custom.json
```

The other custom kinds are `sandboxagents.kagent.dev`,
`modelconfigs.kagent.dev`, `remotemcpservers.kagent.dev`,
`sandboxes.agents.x-k8s.io` and
`sandboxtemplates.extensions.agents.x-k8s.io`. On Amazon EKS with Pod Identity,
which is not stored in the cluster:

```sh
aws eks list-pod-identity-associations --cluster-name C >> k8s-pod-identity.json
# for each associationId
aws eks describe-pod-identity-association --cluster-name C --association-id ID >> k8s-pod-identity.json
```

Sources:
[kubectl get](https://kubernetes.io/docs/reference/kubectl/generated/kubectl_get/),
[list chunks](https://kubernetes.io/docs/reference/using-api/api-concepts/),
[pods](https://kubernetes.io/docs/reference/kubernetes-api/workload-resources/pod-v1/),
[RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/),
[kagent API](https://kagent.dev/docs/kagent/resources/api-ref),
[Agent Sandbox](https://github.com/kubernetes-sigs/agent-sandbox),
[Pod Identity](https://docs.aws.amazon.com/eks/latest/userguide/pod-id-association.html).
The UID of the `kube-system` namespace is the
[cluster ID](https://github.com/kubernetes/enhancements/tree/master/keps/sig-multicluster/2149-clusterid):

```sh
kubectl get namespace kube-system -o jsonpath='{.metadata.uid}'
```

The reader needs `get` and `list` on these kinds. Secrets are not exported.

### Files and fields

| Kind | Required | Also read |
|---|---|---|
| `k8s-namespaces` | `items[].metadata.name`, and the `uid` of `kube-system` | labels, annotations of the owner and link keys |
| `k8s-workloads` | `items[].kind`, `.metadata.name` and `.metadata.namespace` | `ownerReferences`, labels, the owner and link annotations, and in the pod spec: `containers` and `initContainers` (`image`, `command`, `args`, `env`, `envFrom`, `securityContext.privileged`), `serviceAccountName`, `automountServiceAccountToken`, `hostNetwork`, `volumes` |
| `k8s-serviceaccounts` | `items[].metadata.name` and `.namespace` | cloud identity annotations, `automountServiceAccountToken` |
| `k8s-rbac` | `items[].kind` | `rules`, `subjects`, `roleRef` |
| `k8s-network` | `items[].kind` | Service `type` and `selector`, Ingress backends |
| `k8s-custom` | `items[].kind`, `.metadata.name` | kagent `spec.type`, `spec.declarative.modelConfig` and `.tools`, `RemoteMCPServer` address; Sandbox `spec.podTemplate` |
| `k8s-pod-identity` | `associations[]` or `association` | `namespace`, `serviceAccount`, `associationArn`, `roleArn`, `targetRoleArn` |

The annotation
[`kubectl.kubernetes.io/last-applied-configuration`](https://kubernetes.io/docs/tasks/manage-kubernetes-objects/declarative-config/)
can repeat the whole object, with values. It is never read or stored.
`systemMessage` is not read.

### Records and capabilities

- A `Pod`, `Job` or `ReplicaSet` is skipped only when its owner is in the export
  and is itself examined. Otherwise it is examined.
- The identity is `serviceAccountName`, `default` without one. It gets the rules
  of the bindings to it and to the groups `system:serviceaccounts`,
  `system:serviceaccounts:<namespace>` and `system:authenticated`, with `how`
  `role`. With `automountServiceAccountToken: false` and no projected token
  volume it gets none, and `user.cloud_token` says `not-mounted`.
- A privileged container is recorded as the permission
  `cloud:role:pod.privileged`, which the catalogue marks `execute-code` and
  administrator. `hostNetwork` is recorded in `user.cloud_exposure`.
- A cloud identity
  ([EKS](https://docs.aws.amazon.com/eks/latest/userguide/associate-service-account-role.html),
  [Azure](https://azure.github.io/azure-workload-identity/docs/topics/service-account-labels-and-annotations.html),
  [GKE](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity),
  or a Pod Identity row) is recorded. When the same tenant has an import that
  holds that identity's grants, the census adds them with `how`
  `workload-identity`. This is why an AWS import keeps every role row. It never
  crosses tenants.
- A kagent `McpServer` tool is an MCP server, and `requireApproval` for all of
  its tools makes it `ask`. A kagent `Agent` tool is a tool of kind `agent`.
- A workload with no other way to say what it can do is `unknown-tools`.

### Permissions

| Ability | Rules | Class |
|---|---|---|
| administrator | verbs `*` on resources `*`; `cluster-admin`; `escalate`, `bind` or `impersonate`; writing roles or bindings | `manage-identity`, `write-data` |
| secrets | `get`, `list` or `watch` on `secrets` without `resourceNames` | `read-private-data`, marked `secrets` |
| run code | `create` on `pods`, `pods/exec` or on a workload kind | `execute-code` |
| write | `create`, `update`, `patch`, `delete` on other resources | `write-data` |
| read | `get`, `list`, `watch` on `pods/log`, `configmaps` | `read-private-data` |

The
[risky grants](https://kubernetes.io/docs/concepts/security/rbac-good-practices/)
page is the source. RBAC has no deny rules.

### Owner sources

Annotations or labels of the workload, then of its namespace, then `owners.csv`.
Kubernetes has no
[standard owner label](https://kubernetes.io/docs/concepts/overview/working-with-objects/common-labels/),
and no export says who created an object.

### Rules

| Rule | Fires on | Does not fire on |
|---|---|---|
| `MS-083` | a mounted token bound to `cluster-admin`, or a privileged container | the same binding with the token not mounted; `edit` in one namespace without a wildcard |
| `MS-085` | `list` on `secrets`, cluster-wide or namespace-wide | `get` on one secret named in `resourceNames` |
| `MS-090` | an OpenClaw workload selected by a `LoadBalancer` or `NodePort` Service, or behind an Ingress | a `ClusterIP` Service with no Ingress |

`MS-083` and `MS-085` need `k8s-rbac`; `MS-090` needs `k8s-network`. `MS-084` is
not evaluated: the files do not say what a server asks of its callers.

### Hostile and partial exports

`metadata.continue` or `metadata.remainingItemCount` with no following page:
refused unless `--partial`. An object in a namespace that the namespaces file
does not list gets a note. A label, annotation or image name is data and is
escaped wherever it is printed. An owner reference loop ends, and every object in
it is examined.

### Tests

| Test | Proves |
|---|---|
| `TestK8sWrongClusterRefused` | another `kube-system` UID refuses the set |
| `TestK8sLastAppliedNeverStored` | a secret built at run time in the last-applied annotation is nowhere under `MUSTER_HOME` |
| `TestK8sOwnedPodSkippedOnlyWithOwner` | an orphan pod or a pod of an unknown owner kind is kept |
| `TestK8sUnmountedToken` | no mounted token, no cluster permissions |
| `TestK8sModelKeyAloneNotAnAgent` | such a workload is counted, not listed |
| `TestK8sImageFormsMatch` | tag, digest and Docker Hub prefix do not hide a catalogue image; another registry's image is not matched |

## Security properties and their tests

These run for every provider.

| Property | Test |
|---|---|
| only read fields are stored; a secret in an unread member or map key is nowhere under `MUSTER_HOME` or in output | `TestCloudImportKeepsOnlyReadFields` |
| no environment value is stored | `TestCloudEnvValuesNeverStored` |
| an account not listed for the tenant, or a file of another account, is refused | `TestCloudWrongAccountRefused`, `TestCloudAccountNotListedRefused` |
| a record of a cloud import cannot claim a host, another account or another kind of record | `TestCloudBundleCannotClaimMoreThanItsAccount` |
| one tenant's inventory never appears in another's census or report, also through a workload identity | `TestCloudTenantIsolation` |
| a partial set is refused without `--partial` | `TestCloudPartialRefused` |
| a partial import removes no agent, permission or owner | `TestCloudPartialNeverProvesAbsence` |
| an import of one location removes no agent of another | `TestCloudUncoveredLocationKeepsAgents` |
| a census reads from the newest import of each place and the partial ones back to a complete one | `TestCloudNeededKeepsWhatACensusReadsFrom` |
| every limit refuses and reports its count | `TestCloudLimitsRefused` |
| deep nesting, huge strings, huge key sets and reference loops stay bounded and are noted | `TestCloudHostileInventoryBounded` |
| malformed, UTF-16, HTML, archive and error-response files are refused whole | `TestCloudMalformedRefused` |
| a value of the wrong kind never hides an element | `TestCloudWrongKindKeepsElement` |
| a role that cannot be resolved is kept | `TestCloudUnresolvedRoleKept` |
| no cloud permission matches a rule written for coding-tool patterns | `TestCloudRulesNeverMatchToolRules` |
| an older export cannot replace a newer one | `TestCloudOlderImportRefused` |
| file and row order change nothing | `TestCloudOrderIndependent` |
| a shared or service account is never an owner | `TestCloudServiceIdentityNeverOwner` |
| hostile names, tags and labels are escaped in every output format | `TestCloudHostileStringsEscaped` |
| IDs are stable across imports and differ per tenant | `TestCloudIDsStable` |
| an agent seen in the cloud and in code is one record | `TestCloudAndCodeAreOneRecord` |
| a matching name alone never merges two records | `TestCloudNameAloneNeverMerges` |
| the importers open no network connection and start no process | `internal/archtest` |

Each rule has a positive and a negative fixture per provider that evaluates it,
and a planted mistake in each condition must make a test fail. Fixtures are
written by hand from the vendor's documented shapes, hold no real data, and
build any secret-shaped value at run time. New parser packages get fuzz targets
and a row in the layer table of the architecture test.


