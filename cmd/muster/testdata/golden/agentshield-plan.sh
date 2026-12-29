#!/bin/sh
# Muster plan for tenant acme, census 2027-01-15T09:12:44Z.
# Review every line. Nothing here has been applied.
# No registry export was compared, so every agent is listed.
# Each -key is a placeholder: make the key on the agent's host with
# veilctl agent keygen -out NAME.key and copy NAME.key.pub to ./keys/NAME.pub.
set -eu
[ "${MUSTER_PLAN_REVIEWED:-}" = "yes" ] || { echo "Set MUSTER_PLAN_REVIEWED=yes after review." >&2; exit 2; }

# agt_f45a7ff85c7b claude-code on hst_7791ab3be7ab, owner account:alice
# name in the configuration: Claude Code
# evidence: ~alice/.claude.json; MS-001 critical
# mode mcp_state@ctx_3206127e1952: known
# mode user.permission_mode: bypassPermissions
# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code, write-data, unknown-tools)
# skipped: name has characters outside the safe set

# agt_3ebb293827a9 claude-desktop on hst_f36ae946b0c0, owner account:ben
# name in the configuration: Claude Desktop
# evidence: ~ben/Library/Application Support/Claude/claude_desktop_config.json:3; MS-001 high
# mode mcp_state@ctx_931fc56c36db: known
# mode user.permission_mode: default
# suggested role: data-operator (from capabilities: read-private-data, ingest-untrusted, communicate-out, write-data)
# skipped: name has characters outside the safe set

# agt_3929a3a8072c claude-code on hst_26305bdb1d7a
# name in the configuration: Claude Code
# evidence: ~ubuntu/.claude.json; MS-001 high
# mode mcp_state@ctx_5553f8012197: known
# mode user.permission_mode: default
# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code, write-data, persist)
# skipped: no owner was found; register it by hand once one is known

# agt_5489f5ea5bf6 cursor on hst_7791ab3be7ab, owner account:alice
# name in the configuration: Cursor
# evidence: ~alice/.cursor/mcp.json:1; MS-002 medium
# suggested role: assistant (from capabilities: unknown-tools)
# skipped: name has characters outside the safe set

# agt_735c5002a58d vscode on hst_7791ab3be7ab, owner account:alice
# name in the configuration: Visual Studio Code
# evidence: ~alice/Library/Application Support/Code/User/mcp.json:3; MS-002 medium
# suggested role: assistant (from capabilities: unknown-tools)
# skipped: name has characters outside the safe set

# agt_9276baa317d0 cursor on hst_26305bdb1d7a
# name in the configuration: Cursor
# evidence: ~ubuntu/.cursor/mcp.json; MS-100 medium
# suggested role: assistant (from capabilities: persist)
# skipped: no owner was found; register it by hand once one is known

# agt_4f88286c947a codex on hst_f36ae946b0c0, owner account:ben
# name in the configuration: Codex CLI
# evidence: ~ben/.codex/auth.json; MS-011 high
# mode user.approval_policy: untrusted
# mode user.mcp_state: known
# mode user.sandbox_mode: read-only
# suggested role: developer-assistant (from capabilities: execute-code, write-data, persist)
# skipped: name has characters outside the safe set

# agt_7d574d17bd21 claude-code on hst_f36ae946b0c0, owner account:ben
# name in the configuration: Claude Code
# evidence: ~ben/.claude.json
# mode mcp_state@ctx_5e2fcc2cd297: known
# mode user.permission_mode: default
# suggested role: developer-assistant (from capabilities: read-private-data, ingest-untrusted, communicate-out, execute-code, write-data, persist)
# skipped: name has characters outside the safe set
