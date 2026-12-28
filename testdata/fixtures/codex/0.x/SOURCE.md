# Codex CLI fixtures

Written by hand to the `config.toml` format of Codex CLI 0.x. Table and key
names (`approval_policy`, `sandbox_mode`, `[sandbox_workspace_write]`,
`[mcp_servers.<name>]` with `http_headers`, `bearer_token_env_var`,
`[plugins."<name>".mcp_servers.<name>]`, `[model_providers.<name>]`,
`[projects."<path>"] trust_level`, `[[hooks.<Event>]]`, `[hooks.state]`,
`notify`) were checked against a real install (names only, no values were
read or copied). Every value was written for these fixtures; secrets appear as
redaction placeholders with made-up fingerprints.

- `user-config.toml`: a default profile (`fast`, no approval and full access),
  a second profile, network off, web search on, MCP servers of each shape,
  a plugin server, a model provider with a header, a trusted and an untrusted
  project, a hook, a notify command, state, and an unknown key.
- `project-config.toml`: `<project>/.codex/config.toml` of the trusted project
  (approval off, network on). A key after a table header belongs to that table
  in TOML, so `approval_policy` is above the table on purpose.
- `untrusted-project-config.toml`: the project the user marked untrusted, with a
  planted server. Codex ignores it.
- `unknown-project-config.toml`: a project the user config does not mention.
- `skill-SKILL.md`: a user skill with a script beside it (listed in `siblings`).
- `files.json` maps each file to the bundle entry it stands for; the
  credential file has metadata only, as in a bundle.
