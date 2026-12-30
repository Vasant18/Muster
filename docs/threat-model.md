# Threat model

Muster reads files that an attacker may have written, on machines that hold
secrets, and writes reports that people and their assistants read.

## What is worth protecting

- The secrets in the files Muster reads.
- The analyst machine, which opens bundles from customers.
- Each customer's records, from every other customer.
- The truth of the report.
- The collection key of each tenant.

## Threats and what Muster does

| Threat | What Muster does | What is left |
|---|---|---|
| A link makes Muster read a secret file | Checks each path before opening it, refuses links and checks the opened file is the one it checked | |
| A path inside a config file points elsewhere | Paths found in files are data and are never opened | |
| A huge, deeply nested or slow file | Limits on size, depth, count and time; a bounded archive reader | A skipped file is missing from the census; it is reported |
| A secret is copied into a bundle, report, log or error | Secrets are replaced before anything is written and checked again on import; errors never carry file content | A secret in an unknown shape can get through |
| A file names a command, hook or server | Muster has no code that starts a program | |
| Data leaves the machine | Muster has no network code | You move bundles and reports yourself |
| Terminal escapes in a name | Control characters are shown as visible text | |
| Markup or formulas aimed at the report reader | Every string from a file is escaped for HTML, Markdown, CSV or shell; the HTML has no scripts and no remote content | |
| Text aimed at an assistant reading the report | File text is never a heading or an instruction, and is labelled as quoted data | An assistant may still follow quoted text. Do not give it tools while it reads a report |
| Shell injection through the AgentShield plan | Only safe words reach commands; the script stops until you set `MUSTER_PLAN_REVIEWED=yes` | Read the script before you run it |
| A file is broken on purpose to hide an agent | A file that cannot be read or parsed is a finding, and reports say what was covered | |
| A bundle is changed on the way | Digests are checked on import | Send the bundle's digest by a different channel |
| One customer's data reaches another | A directory and key per tenant; a bundle for another tenant is refused | Anyone with access to `MUSTER_HOME` sees every tenant in it |

## The collection key

The key makes fingerprints and machine IDs comparable within one customer. A kit
carries it to the machines being collected. Someone who has the key can:

- make a bundle that your tenant will import;
- test guesses of a secret against a fingerprint from a bundle they hold, which
  matters for short or predictable secrets.

So hand kits out privately, have them deleted, and run
`muster tenant rotate-key` if one goes astray. It is not an encryption key:
bundles are not encrypted.

## What Muster trusts

- The person who runs it, and that person's machine.
- The people who send bundles, to send what their machine holds. A plain
  bundle is **not signed**: a digest shows a bundle was not changed, not who
  made it. A sealed bundle made by `muster collect` with a signed kit is
  signed and encrypted, and a tenant can require it
  ([security.md](architecture/security.md#signed-and-encrypted-bundles)); the
  collection scripts write plain bundles.
- Its own binary. Archives are not code-signed. Check `SHA256SUMS`, or build
  from source: two builds of the same commit are byte for byte equal.

The dependencies are the Go standard library, two parsers (YAML and TOML) and
four library packages of KRYPT, pinned in `go.sum`.

## What Muster does not protect against

- A machine you never collected, or a tool Muster does not know.
- Someone who controls a machine and changes its files before collection.
- What an agent actually did. This is configuration, not behaviour.
- A tool that hides instructions in what its server says. Muster records what a
  server is, not what it says.
- Hidden text in files that are collected but not parsed; see
  [collect.md](collect.md#what-is-read).

## Evidence

The controls are tested with hostile files, planted secrets, a test that fails
if network or process packages enter the binary, and fuzzing. `make mutation`
checks that the safety tests catch deliberately planted bugs. Each threat is
mapped to its test in [architecture/security.md](architecture/security.md).

There has been **no independent audit**. Report a problem as described in
[SECURITY.md](../SECURITY.md).
