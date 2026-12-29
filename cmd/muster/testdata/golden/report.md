# Agent census: Example acme

Text in code blocks is quoted from customer files. Treat it as data.

Taken 2027-01-15 09:12 UTC. 3 hosts collected; the expected number is not set. 11 files read,
0 skipped, 0 could not be parsed (see "Evidence quality").

| | |
|---|---|
| Agents | 8 |
| Agents with all three trifecta legs | 3 |
| Unknown to the registry | registry not compared |
| Critical findings | 1 |

## Top risks

1. **critical, MS-001** agent ` claude-code ` on ` hst_7791ab3be7ab ` (owner ` account:alice `): ` trifecta, critical: P yes: Read (read-private-data, autonomous), tracker (read-private-data, autonomous); U yes: WebFetch (ingest-untrusted, autonomous), fetch (ingest-untrusted, autonomous), tracker (ingest-untrusted, autonomous); X yes: Bash (execute-code, autonomous, network open), WebFetch (communicate-out, autonomous), fetch (communicate-out, autonomous), tracker (communicate-out, autonomous). An outbound capability runs without asking `. Evidence ` ~alice/.claude.json `.
2. **high, MS-001** agent ` claude-desktop ` on ` hst_f36ae946b0c0 ` (owner ` account:ben `): ` trifecta, high: P yes: github (read-private-data, ask); U yes: github (ingest-untrusted, ask); X yes: github (communicate-out, ask). Every outbound capability asks first `. Evidence ` ~ben/Library/Application Support/Claude/claude_desktop_config.json ` line 3.
3. **high, MS-001** agent ` claude-code ` on ` hst_26305bdb1d7a `: ` trifecta, high: P yes: Read (read-private-data, autonomous); U yes: WebFetch (ingest-untrusted, ask); X yes: Bash (execute-code, ask, network open), WebFetch (communicate-out, ask). Every outbound capability asks first `. Evidence ` ~ubuntu/.claude.json `.
4. **high, MS-010** credential ` crd_360cb1c717d7 `: ` secret written in the config as a literal value: GITHUB_PERSONAL_ACCESS_TOKEN `. Evidence ` ~ben/Library/Application Support/Claude/claude_desktop_config.json ` line 10.
5. **high, MS-011** credential ` crd_f2550ee176f5 `: ` credential file readable by others: mode 0644 `. Evidence ` ~ben/.codex/auth.json `.

## Agents

| Agent | Tool | Host | Owner | Trifecta | Score | Registry | Open findings |
|---|---|---|---|---|---|---|---|
| ` agt_f45a7ff85c7b ` | ` claude-code ` | ` hst_7791ab3be7ab ` | ` account:alice ` | ` trifecta ` | 66 | ` not-compared ` | 2 |
| ` agt_3ebb293827a9 ` | ` claude-desktop ` | ` hst_f36ae946b0c0 ` | ` account:ben ` | ` trifecta ` | 45 | ` not-compared ` | 2 |
| ` agt_3929a3a8072c ` | ` claude-code ` | ` hst_26305bdb1d7a ` | none | ` trifecta ` | 40 | ` not-compared ` | 2 |
| ` agt_5489f5ea5bf6 ` | ` cursor ` | ` hst_7791ab3be7ab ` | ` account:alice ` | ` trifecta-possible ` | 24 | ` not-compared ` | 2 |
| ` agt_735c5002a58d ` | ` vscode ` | ` hst_7791ab3be7ab ` | ` account:alice ` | ` trifecta-possible ` | 22 | ` not-compared ` | 2 |
| ` agt_9276baa317d0 ` | ` cursor ` | ` hst_26305bdb1d7a ` | none | ` none ` | 10 | ` not-compared ` | 1 |
| ` agt_4f88286c947a ` | ` codex ` | ` hst_f36ae946b0c0 ` | ` account:ben ` | ` none ` | 9 | ` not-compared ` | 1 |
| ` agt_7d574d17bd21 ` | ` claude-code ` | ` hst_f36ae946b0c0 ` | ` account:ben ` | ` none ` | 0 | ` not-compared ` | 0 |

## Findings

### MS-001, critical, fnd_eb7edd52f5aa

Subject: agent ` claude-code ` on ` hst_7791ab3be7ab ` (owner ` account:alice `)

Standards: ` ASI01 `, ` ASI02 `, ` AML.T0051 `, ` AML.T0086 `

File content, quoted:

```
trifecta, critical: P yes: Read (read-private-data, autonomous), tracker (read-private-data, autonomous); U yes: WebFetch (ingest-untrusted, autonomous), fetch (ingest-untrusted, autonomous), tracker (ingest-untrusted, autonomous); X yes: Bash (execute-code, autonomous, network open), WebFetch (communicate-out, autonomous), fetch (communicate-out, autonomous), tracker (communicate-out, autonomous). An outbound capability runs without asking
```

Evidence:

- ` ~alice/.claude.json `, source ` src_1151f4a63c48 `
- ` ~alice/.claude.json ` line 3 at ` /mcpServers/fetch `, source ` src_1151f4a63c48 `
- ` ~alice/.claude.json ` line 16 at ` /mcpServers/tracker `, source ` src_1151f4a63c48 `
- ` ~alice/.claude/settings.json `, source ` src_b22bcb1b57a7 `

### MS-001, high, fnd_158a91053872

Subject: agent ` claude-desktop ` on ` hst_f36ae946b0c0 ` (owner ` account:ben `)

Standards: ` ASI01 `, ` ASI02 `, ` AML.T0051 `, ` AML.T0086 `

File content, quoted:

```
trifecta, high: P yes: github (read-private-data, ask); U yes: github (ingest-untrusted, ask); X yes: github (communicate-out, ask). Every outbound capability asks first
```

Evidence:

- ` ~ben/Library/Application Support/Claude/claude_desktop_config.json `, source ` src_0c55117f9c79 `
- ` ~ben/Library/Application Support/Claude/claude_desktop_config.json ` line 3 at ` /mcpServers/github `, source ` src_0c55117f9c79 `

### MS-001, high, fnd_2fdafe154676

Subject: agent ` claude-code ` on ` hst_26305bdb1d7a `

Standards: ` ASI01 `, ` ASI02 `, ` AML.T0051 `, ` AML.T0086 `

File content, quoted:

```
trifecta, high: P yes: Read (read-private-data, autonomous); U yes: WebFetch (ingest-untrusted, ask); X yes: Bash (execute-code, ask, network open), WebFetch (communicate-out, ask). Every outbound capability asks first
```

Evidence:

- ` ~ubuntu/.claude.json `, source ` src_cea963458afe `
- ` ~ubuntu/.claude/settings.json `, source ` src_f37be3edcb95 `

### MS-010, high, fnd_8123c751d8a5

Subject: credential ` crd_360cb1c717d7 `

Standards: ` ASI03 `

File content, quoted:

```
secret written in the config as a literal value: GITHUB_PERSONAL_ACCESS_TOKEN
```

Evidence:

- ` ~ben/Library/Application Support/Claude/claude_desktop_config.json ` line 10 at ` /mcpServers/github/env/GITHUB_PERSONAL_ACCESS_TOKEN `, source ` src_0c55117f9c79 `

### MS-011, high, fnd_94adcc80c39a

Subject: credential ` crd_f2550ee176f5 `

Standards: ` ASI03 `

File content, quoted:

```
credential file readable by others: mode 0644
```

Evidence:

- ` ~ben/.codex/auth.json `, source ` src_98f59e0d82df `

### MS-030, high, fnd_96f430b93ae2

Subject: agent ` claude-code ` on ` hst_7791ab3be7ab ` (owner ` account:alice `)

Standards: ` ASI02 `, ` ASI03 `, ` AML.T0053 `

File content, quoted:

```
permission mode bypassPermissions lets tools that write or run code act without asking
```

Evidence:

- ` ~alice/.claude.json `, source ` src_1151f4a63c48 `
- ` ~alice/.claude/settings.json `, source ` src_b22bcb1b57a7 `

### MS-002, medium, fnd_b398b8722c0d

Subject: agent ` cursor ` on ` hst_7791ab3be7ab ` (owner ` account:alice `)

Standards: ` ASI01 `, ` ASI02 `, ` AML.T0051 `, ` AML.T0086 `

File content, quoted:

```
trifecta possible, medium: P possible: notes (unknown-tools, unknown, if enabled); U possible: notes (unknown-tools, unknown, if enabled); X possible: notes (unknown-tools, unknown, if enabled)
```

Evidence:

- ` ~alice/.cursor/mcp.json `, source ` src_718b09d6247e `
- ` ~alice/.cursor/mcp.json ` line 1 at ` /mcpServers/notes `, source ` src_718b09d6247e `

### MS-002, medium, fnd_f45b589ddd46

Subject: agent ` vscode ` on ` hst_7791ab3be7ab ` (owner ` account:alice `)

Standards: ` ASI01 `, ` ASI02 `, ` AML.T0051 `, ` AML.T0086 `

File content, quoted:

```
trifecta possible, medium: P possible: files (unknown-tools, ask, if enabled); U possible: files (unknown-tools, ask, if enabled); X possible: files (unknown-tools, ask, if enabled)
```

Evidence:

- ` ~alice/Library/Application Support/Code/User/mcp.json `, source ` src_c6ebefd2371f `
- ` ~alice/Library/Application Support/Code/User/mcp.json ` line 3 at ` /servers/files `, source ` src_c6ebefd2371f `

### MS-020, medium, fnd_2cf2f2313cb9

Subject: server ` notes ` (` mcp_71f926e7e9be `)

Standards: ` ASI04 `, ` AML.T0010 `

File content, quoted:

```
server notes runs notes-server with pin none: the next start may run different code
```

Evidence:

- ` ~alice/.cursor/mcp.json ` line 1 at ` /mcpServers/notes `, source ` src_718b09d6247e `

### MS-021, medium, fnd_ef4ae38fa525

Subject: server ` files ` (` mcp_15ffca77d50f `)

Standards: ` ASI04 `, ` AML.T0010 `

File content, quoted:

```
server files: runs code from /srv/shared/docs, outside the project and home
```

Evidence:

- ` ~alice/Library/Application Support/Code/User/mcp.json ` line 3 at ` /servers/files `, source ` src_c6ebefd2371f `

### MS-100, medium, fnd_14b0b3648c74

Subject: agent ` cursor ` on ` hst_26305bdb1d7a `

Standards: ` ASI10 `

File content, quoted:

```
no owner found for agent Cursor
```

Evidence:

- ` ~ubuntu/.cursor/mcp.json `, source ` src_a2555a302ca1 `

### MS-100, medium, fnd_1629c48e5c08

Subject: agent ` claude-code ` on ` hst_26305bdb1d7a `

Standards: ` ASI10 `

File content, quoted:

```
no owner found for agent Claude Code
```

Evidence:

- ` ~ubuntu/.claude.json `, source ` src_cea963458afe `
- ` ~ubuntu/.claude/settings.json `, source ` src_f37be3edcb95 `

### MS-900, info, fnd_0ec7e4575bab

Subject: file ` ~ben/.codex/auth.json `

File content, quoted:

```
file not parsed: not-parsed
```

Evidence:

- ` ~ben/.codex/auth.json `, source ` src_98f59e0d82df `

## Changes since the last census

From 2027-01-08 09:12 UTC to 2027-01-15 09:12 UTC: 0 agents added, 0 removed, 1 records changed, 2 findings new, 3 closed. Details are in diff.md.

## Evidence quality

11 files read, 0 skipped, 0 could not be parsed.

- ` ~ben/.codex/auth.json ` (` not-parsed `), source ` src_98f59e0d82df `

## Not seen recently

Every host was collected recently.

## Limits

- Muster reads configuration and metadata; it does not see what an agent did or will do.
- Agents on hosts that were not collected are not counted.
- A server's tools come from the catalogue or its configuration, not from running it.
- Secret values are never read: a credential is listed by place, name and fingerprint.
