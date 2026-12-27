# Muster

Muster finds every AI agent running in a company and says what each one can
reach. It reads the configuration files that agents and assistants leave on
laptops, servers and in repositories, and produces a census: which agents
exist, who owns them, which tools, servers and credentials they hold, and
which of them combine private data, untrusted content and a way to send data
out.

It is built for companies of 50 to 500 people and for the managed-service
providers who look after them. It runs offline, reads files only, never runs a
command found in a config, never opens a network connection, and never keeps a
secret value: credentials are replaced by placeholders and keyed fingerprints
before anything is written.

## Status

Early. Muster has no release yet and is built from source. The parts below are
built and tested.

| Part | Status |
|---|---|
| Record model and output sanitising | built |
| Readers for JSON, JSON5, YAML, TOML, `.env`, CSV | built |
| Secret redaction (Go, `sh` and PowerShell versions that give identical output) | built |
| Safe file walking, bundles, per-customer storage | built |
| Analysis: capabilities, the three-way risk check, rules, owners, scores | built |
| Repository and workflow scanner | built |
| Collectors for Claude Code, Claude Desktop, Cursor, VS Code, GitHub Copilot, Codex | built |
| Collector for background agent services (systemd, launchd, Compose) | built |
| Census, week-to-week diffs, accepted risks, registry comparison | built |
| Reports (HTML, Markdown, JSON, CSV) and the AgentShield plan | built |
| Collect and import commands, collection kit, census from bundles | built |
| Collectors for Gemini CLI and OpenClaw | planned for the next release |
| Simulator and evaluation | built; one author wrote both the detection rules and the simulated worlds |
| The command-line program ([every command](docs/architecture/cli.md)) | built |
| Repository findings in the census and the report | not built; `muster repo` prints its own |
| Packaging and release | not started |

For a first look at one machine:

```
go run ./cmd/muster scan
go run ./cmd/muster report --tenant local
```

## Read more

- [DESIGN.md](DESIGN.md): the problem, goals, data model, threat model and limits.
- [docs/architecture/](docs/architecture/): package layout, formats, rules and the test plan.
- [docs/research.md](docs/research.md): the research behind the design.

## Build and test

Go 1.27 or later.

```
make check
```

This runs vet, the tests, the safety tests, the fuzz targets, module
verification, a format check and the repository audit. The script twin tests
take about 20 minutes.

## Licence

See [LICENSE](LICENSE).
