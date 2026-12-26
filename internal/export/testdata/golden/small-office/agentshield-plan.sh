#!/bin/sh
# Muster plan for tenant acme, census 2027-01-08T10:00:00Z.
# Review every line. Nothing here has been applied.
# No registry export was compared, so every agent is listed.
# Each -key is a placeholder: make the key on the agent's host with
# veilctl agent keygen -out NAME.key and copy NAME.key.pub to ./keys/NAME.pub.
set -eu
[ "${MUSTER_PLAN_REVIEWED:-}" = "yes" ] || { echo "Set MUSTER_PLAN_REVIEWED=yes after review." >&2; exit 2; }

# agt_9aa5deb22867 claude-code on hst_59e040fea34b, owner alice@example.com
# name in the configuration: Claude Code
# evidence: ~/.claude/settings.json:3; MS-001 critical
# mode permission_mode: bypassPermissions
# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code)
veilctl agent add alice-claude-code -owner alice -role developer-assistant \
  -attr muster_id=agt_9aa5deb22867 -attr source=muster -attr owner=alice@example.com -key ./keys/alice-claude-code.pub

# agt_2165fcd26305 codex on hst_7a303ea1d1bd, owner bob@example.com
# name in the configuration: codex
# evidence: ~/.codex/config.toml:7; MS-020 high
# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code)
veilctl agent add bob-codex -owner bob -role developer-assistant \
  -attr muster_id=agt_2165fcd26305 -attr source=muster -attr owner=bob@example.com -key ./keys/bob-codex.pub

# agt_c67d598b616b claude-code-action, owner carol@example.com
# name in the configuration: .github/workflows/triage.yml
# evidence: .github/workflows/triage.yml:12; MS-070 critical
# suggested role: assistant (from capabilities: ingest-untrusted, write-data)
veilctl agent add carol-claude-code-action -owner carol -role assistant \
  -attr muster_id=agt_c67d598b616b -attr source=muster -attr owner=carol@example.com -key ./keys/carol-claude-code-action.pub

# agt_7b9d0ba446ba openclaw on hst_42b1e40a8385, owner carol@example.com
# name in the configuration: openclaw
# evidence: ~/.openclaw/openclaw.json:4; MS-090 critical
# suggested role: messenger (from capabilities: read-private-data, communicate-out)
veilctl agent add carol-openclaw -owner carol -role messenger \
  -attr muster_id=agt_7b9d0ba446ba -attr source=muster -attr owner=carol@example.com -key ./keys/carol-openclaw.pub

# agt_f042320877d6 cursor on hst_59e040fea34b, owner alice@example.com
# name in the configuration: cursor
# evidence: ~/.cursor/cli.json:5; MS-031 medium
# suggested role: developer-assistant (from capabilities: ingest-untrusted, execute-code)
veilctl agent add alice-cursor -owner alice -role developer-assistant \
  -attr muster_id=agt_f042320877d6 -attr source=muster -attr owner=alice@example.com -key ./keys/alice-cursor.pub

# agt_98ff8452ab15 claude-desktop on hst_7a303ea1d1bd, owner bob@example.com
# name in the configuration: claude-desktop
# evidence: ~/.claude/settings.json:3
# suggested role: reader (from capabilities: read-private-data)
veilctl agent add bob-claude-desktop -owner bob -role reader \
  -attr muster_id=agt_98ff8452ab15 -attr source=muster -attr owner=bob@example.com -key ./keys/bob-claude-desktop.pub

# agt_a86e6a97f211 gemini-cli on hst_7a303ea1d1bd
# name in the configuration: gemini-cli
# evidence: ~/.claude/settings.json:3
# suggested role: researcher (from capabilities: ingest-untrusted)
# skipped: no owner was found; register it by hand once one is known
