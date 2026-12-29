# Security policy

Muster reads files that an attacker may have written, on machines that hold
secrets. A flaw in it matters, and reports are welcome.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use the repository's **Security** tab, then **Report a vulnerability**. That
opens a private advisory that only the maintainer can see.

If that is not available, write to vasantspujar018@gmail.com with "Muster
security" in the subject.

Include:

- the version (`muster version`) and the operating system;
- the steps or the smallest input file that shows the problem;
- what you expected and what happened;
- whether a secret, a file outside the allowlist or another customer's data was
  reached.

Do not send real secrets or a real bundle. Make up a value with the same shape.

You will get an answer within a few days. Please allow time for a fix before
you describe the problem in public. You will be credited unless you ask not to
be.

## Supported versions

| Version | Security fixes |
|---|---|
| 0.1.x | yes |

This is an early release. No independent audit has been done. How a fix
reaches you is in [docs/support.md](docs/support.md).

## What is in scope

- A secret value reaching a bundle, the store, a report, a log or an error.
- Muster following a link, or reading a file outside its allowlist.
- Muster running something named in a file it read, or using the network.
- Text from a file breaking out of its place in a report, the terminal or the
  AgentShield plan.
- One customer's data appearing in another customer's output.
- A crafted file that hides an agent without any finding or coverage note.
- A crafted file or bundle that makes Muster crash, hang or use memory without
  limit.

What Muster does not defend against is listed in
[docs/threat-model.md](docs/threat-model.md).
