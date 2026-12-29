# MSP summary

| TENANT | NAME | AGENTS | UNKNOWN | CRIT | HIGH | NEW | TOP | HOSTS | STALE | AGE | CHANGE |
|---|---|---|---|---|---|---|---|---|---|---|---|
| acme | Name acme | 3 | 3 | 2 | 0 | 2 | 50 | 1/3 | 2 | 3d | - |
| bolt | Name bolt | 1 | 1 | 0 | 0 | 0 | 20 | 1/- | 0 | 0d | +1/+0/+0 |
| total |  | 4 | 4 | 2 | 0 | 2 |  | 2/3 | 2 |  |  |

CHANGE is agents/critical/high since the census before.

## Names in acme

- top agents: agentAcmec (50), agentAcmeb (35), agentAcmea (20)
- stale hosts: hostAcme
- stale repositories: repoAcme

## Not read

- empty: no\-snapshot

2 of 3 tenants summarised, 1 unread, 0 not opened (limit 500 tenants, 64 MiB per snapshot)
