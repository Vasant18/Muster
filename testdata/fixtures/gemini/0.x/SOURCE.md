# Gemini CLI fixtures, sections layout

Written by hand from the Gemini CLI documentation and its settings schema
(`general.defaultApprovalMode`, `tools.allowed`, `tools.exclude`, `tools.core`,
`mcp.allowed`, `mcp.excluded`, `mcpServers.<name>` with `command`, `args`,
`env`, `cwd`, `url`, `httpUrl`, `headers`, `timeout`, `trust`, `includeTools`,
`excludeTools`). No Gemini CLI is installed on the machine that wrote them, so
nothing here is confirmed against a real install: the parser treats every
field as optional. Every value was written for these fixtures; secrets appear
as redaction placeholders with made-up fingerprints.

- `user-settings.json`: approval mode `auto_edit`; allowed and excluded tools
  (a class name as well as a tool name); server allow and exclude lists; a
  server of each shape (stdio with narrowing lists, trusted stdio, streamable
  HTTP with a header secret, SSE at an IP address with `trust` written as a
  string, one with no command or URL, one the exclude list names); comments;
  an unknown section.
- `project-settings.json`: `<project>/.gemini/settings.json` with approval mode
  `yolo` (a value the documentation says only the command line sets), a
  trusted server and a server with OAuth.
- `oauth_creds.json`, `.env`: credential files, metadata only.
- `files.json` maps each file to the bundle entry it stands for.
