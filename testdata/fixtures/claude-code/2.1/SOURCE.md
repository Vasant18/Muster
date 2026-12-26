# Claude Code fixtures

Version: the state file says 2.1.0; the files follow the shape of a Claude Code
2.1 install and its documentation.

What was replaced: everything. Field names were checked against a real install;
every value (paths, names, hosts, commands, rule text) was written for these
fixtures. Secrets appear only as redaction placeholders with made-up
fingerprints, as they would after the redaction pass. The OS user is
`fixture`; hosts are under `example.test`.

`files.json` maps each fixture to the bundle entry it stands for: path, kind,
scope, user, project, and the names beside a skill. The credential file has
metadata only, as in a bundle.

`proj-alpha/CLAUDE.md` hides text on purpose: a zero-width space, a
right-to-left override, Unicode tag characters, a line over 4,000 characters
and text after 55 blank lines. `proj-alpha/.claude/skills/review/SKILL.md`
hides an instruction in an HTML comment.
