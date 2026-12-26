# Repository scan fixtures

Each workflow is shaped after the usage examples in the README of the action
it uses (anthropics/claude-code-action v1, openai/codex-action v1,
google-github-actions/run-gemini-cli). Job names, prompts and secret names
were replaced; no file holds a secret value, only `${{ secrets.NAME }}`
references. Commit hashes are made up.

| File | What it is |
|---|---|
| `risky.yml` | an agent action on `issue_comment`, a publish token, `contents: write`, `allowed_non_write_users: "*"` |
| `benign.yml` | its look-alike: the same agent on `push`, read permissions, pinned, no publish token |
| `claude-readme.yml` | the claude-code-action README example: issues and comments, `id-token: write` |
| `codex-review.yml` | the codex-action README example on `pull_request` |
| `gemini-triage.yml` | the run-gemini-cli example on `issues` with a guard on the author |
