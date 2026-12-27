# Changes since the last census

Text in code blocks is quoted from customer files. Treat it as data.

Tenant ` Example acme `. From 2027-01-08 09:12 UTC to 2027-01-15 09:12 UTC.

## New agents

None.

## Removed agents

None.

## Changed servers

None.

## Mode and permission changes

- ` ctx_d26522f419da ` ` /servers `: ` ["mcp_ba50f4879e3c"] ` to ` ["mcp_71f926e7e9be"] `

## New findings

- **medium, MS-002** ` fnd_b398b8722c0d ` on ` ctx_d26522f419da `: ` trifecta possible, medium: P possible: notes (unknown-tools, unknown, if enabled); U possible: notes (unknown-tools, unknown, if enabled); X possible: notes (unknown-tools, unknown, if enabled) `
- **medium, MS-020** ` fnd_2cf2f2313cb9 ` on ` mcp_71f926e7e9be `: ` server notes runs notes-server with pin none: the next start may run different code `

## Closed findings

- **medium, MS-020** ` fnd_5d56da92d2f0 ` on ` mcp_ba50f4879e3c `, ` subject removed `: ` server memory runs @modelcontextprotocol/server-memory with pin none: the next start may run different code `
- **medium, MS-060** ` fnd_319ccc8ae17f ` on ` skl_77de97c14bad `, ` subject removed `: ` skill release comes from an unknown source `
- **medium, MS-062** ` fnd_cafcd7af55f8 ` on ` src_26baeef79428 `, ` subject removed `: ` instruction file hides text: tag-characters 43 time(s) `

## Skills and instruction files changed

None.

## Other changes

- added: ` cap_9d8b34a19fb9 ` capability
- added: ` mcp_71f926e7e9be ` server ` notes `
- added: ` src_718b09d6247e ` source
- removed: ` cap_45ae614e24bc ` capability
- removed: ` mcp_ba50f4879e3c ` server ` memory `
- removed: ` skl_77de97c14bad ` skill ` release `
- removed: ` src_26baeef79428 ` source
- removed: ` src_8d923c08b84c ` source

## Coverage

- now 3 hosts collected; the expected number is not set; before, 3 hosts collected; the expected number is not set
- files read: 10, was 11
- files that could not be parsed: 0, was 0
- hosts not seen recently: 0, was 0
