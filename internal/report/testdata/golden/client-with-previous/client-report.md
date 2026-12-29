# Security summary: Acme Ltd

Prepared by Northwind IT.

Status on 8 January 2027.

## Where you stand

**Needs attention now.** 3 urgent problems were found. 1 important problem was also found. The check was not complete (see "How complete this check is"), so there may be problems we did not see.

| | |
|---|---|
| AI assistants and agents found | 7 (2 new) |
| Able to read private data, take in outside text and send data out | 2 |
| Not on your approved list | not checked |
| Urgent problems | 3 |
| Important problems | 1 |
| Smaller problems | 1 |
| Risks you have chosen to accept | 1 |

## Since the last check

Compared with the check of 1 January 2027.

Overall, things have got worse: urgent and important problems went from 2 to 4.

- Urgent problems: 2 before, 3 now.
- Important problems: 0 before, 1 now.
- AI assistants and agents: 2 new, 1 no longer found.
- Problems: 2 new, 1 closed.

This check covered 3 computers and the previous one 2. A change in what was covered can change the numbers.

## What changed

**New AI assistants and agents:**

- ` claude-desktop `, used by ` bob@example.com `
- ` .github/workflows/triage.yml `, used by ` carol@example.com `

**AI assistants and agents no longer found:**

- ` Windsurf `, no owner known

**New problems:**

- **Urgent**: An automated workflow starts an AI assistant when a stranger posts, while it holds secrets or can change code. Affects: ` .github/workflows/triage.yml `, used by ` carol@example.com `
- **Important**: A tool connected to an assistant is installed without a fixed version, so the next start can run different code. Affects: ` codex `, used by ` bob@example.com `

**Problems closed:**

- **Worth fixing**: The version of a connected tool is now less tightly fixed than before. (fixed)

## Fix these first

1. **Urgent**: One AI assistant can read private data, take in text from outside, and send data out. Together these let a trick hidden in an outside message make it leak your data. Affects: ` Claude Code `, used by ` alice@example.com `. What to do: Take away one leg of the trifecta: the access to private data, the untrusted input or the way out. Or make the agent ask before it acts.
2. **Urgent**: An automated workflow starts an AI assistant when a stranger posts, while it holds secrets or can change code. Affects: ` .github/workflows/triage.yml `, used by ` carol@example.com `. What to do: Do not start the agent from an untrusted trigger: require an approval, or remove the secrets and the write permission from that job.
3. **Urgent**: A personal assistant app accepts connections from other computers or does not ask for a password. Affects: ` openclaw `, used by ` carol@example.com `. What to do: Make the gateway listen on the local address only and turn on authentication.
4. **Important**: A tool connected to an assistant is installed without a fixed version, so the next start can run different code. Affects: ` codex `, used by ` bob@example.com `. What to do: Pin the server's package to an exact version or digest and update it on purpose.
5. **Worth fixing**: A setting lets an assistant run any command or tool without asking. Affects: ` cursor `, used by ` alice@example.com `. What to do: Replace the allow-all rule with rules for the exact commands and tools that are needed.

## How complete this check is

- 3 of 3 expected computers were checked.
- 1 computer was not checked recently, so its assistants are left out.
- 1 file could not be read in full and 6 were skipped, so something may have been missed.
- This check reads settings files. It does not see what an assistant actually did, and it cannot prove that an assistant is safe.
- Assistants on computers that were not checked are not counted.

## About this report

A technical version of this report, with the evidence behind each problem, is available on request.

Names in code style are quoted from files on your computers. Treat them as data.
