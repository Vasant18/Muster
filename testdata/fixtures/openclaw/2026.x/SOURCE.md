# OpenClaw fixtures

Written by hand from the OpenClaw documentation (`openclaw.json`, JSON5:
`gateway.port`, `gateway.bind`, `gateway.auth`, `models.providers.<name>.apiKey`,
`channels.<name>`, `skills.load.extraDirs`, `skills.entries.<key>.apiKey` and
`.env`, `env.vars`, `security.installPolicy`). No OpenClaw is installed on the
machine that wrote them, so nothing here is confirmed against a real install.
Every value was written for these fixtures; secrets appear as redaction
placeholders with made-up fingerprints.

- `exposed-config.json5`: a gateway bound to `0.0.0.0` with a token; provider
  keys written as a literal, as `env:NAME` and as a reference object; channels
  with a literal token, a `${VAR}` token, one switched off, one empty and one
  that is only defaults; extra skill directories; a skill entry with a key and
  an env map; an environment section; an install policy; comments and trailing
  commas.
- `loopback-config.json5`: a gateway on loopback with a token read from the
  environment, for another user.
- `skill-SKILL.md`: a user skill.
- `files.json` maps each file to the bundle entry it stands for.
