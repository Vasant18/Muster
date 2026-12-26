# VS Code and GitHub Copilot fixtures

`mcp.json` follows the VS Code documentation (`servers`, `inputs`,
`${input:id}`); `.mcp.json` and `~/.copilot/mcp-config.json` follow the
newer Copilot shape (`mcpServers`); `~/.copilot/config.json` has the key
names seen on a real install (`banner`, `logged_in_users`, `trusted_folders`,
a token fallback). The `chat.tools.*` and `chat.mcp.*` settings names come from
the VS Code documentation and are not confirmed on a current install: the
collector reads them as optional. Every value was written for these fixtures;
secrets appear as redaction placeholders with made-up fingerprints.
