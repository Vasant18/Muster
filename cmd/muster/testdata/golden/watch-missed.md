# Watch run

- Tenant: acme
- This census: 2027-01-11T09:12:44Z
- Previous census: 2027-01-08T09:12:44Z (72h0m0s earlier)
- Expected every: 25h0m0s
- Result: MISSED RUN

A run was missed: the last census was taken 72h0m0s before this one, and a run was expected every 25h0m0s. The changes below cover the whole 72h0m0s. Nothing was filled in for the runs that did not happen.

# Changes since the last census

Text in code blocks is quoted from customer files. Treat it as data.

Tenant ` Acme Example `. From 2027-01-08 09:12 UTC to 2027-01-11 09:12 UTC.

## New agents

None.

## Removed agents

None.

## Changed servers

None.

## Mode and permission changes

- ` agt_a58556bd5664 ` ` /modes/user.permission_mode `: ` plan ` to ` bypassPermissions `
- ` cap_26177709888f ` ` /autonomy `: ` deny ` to ` autonomous `
- ` cap_453c0fd64082 ` ` /autonomy `: ` deny ` to ` autonomous `
- ` cap_4598544976be ` ` /autonomy `: ` deny ` to ` autonomous `
- ` cap_c4889d98ce46 ` ` /autonomy `: ` deny ` to ` autonomous `

## New findings

- **critical, MS-001** ` fnd_1046f763c3dd ` on ` ctx_b1a7a3d55712 `: ` trifecta, critical: P yes: Read (read-private-data, autonomous); U yes: WebFetch (ingest-untrusted, autonomous); X yes: Bash (execute-code, autonomous, network open), WebFetch (communicate-out, autonomous). An outbound capability runs without asking `
- **high, MS-030** ` fnd_caa7d5111bdc ` on ` ctx_b1a7a3d55712 `: ` permission mode bypassPermissions lets tools that write or run code act without asking `
- **high, MS-110** ` fnd_473f6bf7289c ` on ` ctx_b1a7a3d55712 `: ` permission_mode became looser: plan to bypasspermissions `

## Closed findings

None.

## Skills and instruction files changed

None.

## Other changes

- added: ` src_d2e57c322f46 ` source
- removed: ` src_c3dd7a3eea85 ` source

## Coverage

- now 1 host collected; the expected number is not set; before, 1 host collected; the expected number is not set
- files read: 1, was 1
- files that could not be parsed: 0, was 0
- hosts not seen recently: 0, was 0
