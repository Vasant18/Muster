# Instruction file fixtures

Written by hand, one per format, from each product's documentation; none of them
has been confirmed against a current install. `files.json` maps each file to the
bundle entry it stands for.

- `cursor-rule.mdc`: a Cursor project rule. Its `globs` line is not valid YAML,
  which Cursor accepts; a comment in it carries an instruction.
- `cursorrules`: the older single rules file.
- `copilot-instructions.md`: repository instructions with a hidden element.
- `release.agent.md`: a custom agent file that declares an MCP server.
- `project-AGENTS.md`, `user-AGENTS.md`: Codex instruction files.
