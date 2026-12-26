# Claude Desktop fixtures

The configuration follows `claude_desktop_config.json` as Claude Desktop writes
it; the extension manifests follow the MCPB manifest at version 0.3, and one is
written as a newer version (0.9) with a key this collector does not know.

What was replaced: everything. Every value (paths, names, hosts, commands) was
written for these fixtures; secrets appear only as redaction placeholders with
made-up fingerprints. The OS user is `fixture`; hosts are under
`example.test`.
