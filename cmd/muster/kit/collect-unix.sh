#!/bin/sh
# collect-unix.sh: Muster's collection script for macOS, Linux and BSD.
#
# It reads agent configuration files, redacts secrets and writes a bundle.
# The redaction here is a twin of the binary's textual pass, and the bundle a
# twin of the binary's bundle without its structural pass; scripts/*_test.go
# compare them. Only POSIX sh and standard tools are used: awk, cat, cut,
# date, grep, gzip, head, id, ls, mkdir, od, readlink, rm, sed, sort, tr,
# uname, wc and a SHA-256 tool.
#
#   sh collect-unix.sh [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]
#                                           write a bundle and its digest
#   sh collect-unix.sh --redact-only FILE   print FILE redacted to stdout
#   sh collect-unix.sh --list [--home DIR]... [--projects DIR]... [--os darwin|linux]
#                                           print every path it would read; read nothing
#
# MUSTER_COLLECT_KEY names a file holding the collection key (32 raw bytes);
# without it, collect.key next to the script is used. With neither, a random
# salt is drawn, so fingerprints link only within one run. MUSTER_TENANT names
# the tenant when --tenant does not.
#
# Exit status: 0 done, 1 not written, 2 usage or key error, 3 file not copied.

set -u
LC_ALL=C
export LC_ALL

mu_nl='
'
mu_cr=$(printf '\r')
mu_tab=$(printf '\t')
mu_bom=$(printf '\357\273\277')

# The limits of a bundle, the same as the binary's.
mu_max_file=8388608
mu_max_files=5000
mu_max_matches=500
mu_max_projects=200
mu_max_named_projects=100
mu_max_rule_files=200
mu_max_cut=5000
mu_max_named=5000
mu_max_named_bytes=1572864
mu_max_named_path=1024
mu_max_notes=7340032
# What a bundle holds, each under the limit import sets on it.
mu_max_content=419430400
mu_max_file_bytes=4194304
mu_max_skipped_bytes=2097152
mu_max_member=8388608
mu_max_path=4096
mu_max_keys=128
mu_max_entries=5000
mu_max_sibling_bytes=4194304

# BEGIN GENERATED: redaction data (go generate ./scripts)
mu_catalog_version='1'
mu_rules_version='1'
mu_schema='muster.bundle/1.1'
mu_instruction_bytes=65536

mu_shapes() {
	cat <<'MUSTER_SHAPES'
anthropic	whole	sk-ant-[A-Za-z0-9_-]{20,}
openrouter	whole	sk-or-v1-[a-f0-9]{64}
openai-project	whole	sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}
openai-legacy	whole	sk-[A-Za-z0-9]{32,}
github-classic	whole	gh[pousr]_[A-Za-z0-9]{36,}
github-fine	whole	github_pat_[A-Za-z0-9_]{22,}
gitlab	whole	glpat-[A-Za-z0-9_-]{20,}
aws-key-id	whole	(AKIA|ASIA)[A-Z0-9]{16}
google-api	whole	AIza[A-Za-z0-9_-]{35}
google-access	whole	ya29[.][A-Za-z0-9_-]{20,}
google-refresh	whole	1//[A-Za-z0-9_-]{30,}
slack-token	whole	xox[abposr]-[A-Za-z0-9-]{10,}
slack-webhook	whole	https://hooks[.]slack[.]com/services/[A-Za-z0-9/]{20,}
stripe	whole	(sk|rk)_(live|test)_[A-Za-z0-9]{16,}
huggingface	whole	hf_[A-Za-z0-9]{30,}
npm	whole	npm_[A-Za-z0-9]{36}
groq	whole	gsk_[A-Za-z0-9]{40,}
xai	whole	xai-[A-Za-z0-9]{40,}
jwt	whole	eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}
bearer	after-space	[Bb]earer [A-Za-z0-9._~+/=-]{16,}
url-userinfo	userinfo	://[A-Za-z0-9._~%!$&*+;=-]{1,64}:[A-Za-z0-9._~%!$&*+;=-]{1,255}@
query-secret	after-eq	[?&]([Kk][Ee][Yy]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss]_[Tt][Oo][Kk][Ee][Nn]|[Ss][Ii][Gg]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd])=[A-Za-z0-9._~%+/=-]{4,}
MUSTER_SHAPES
}

mu_kv_pattern() {
	cat <<'MUSTER_KV'
(^|[ 	"'{,?&;])([A-Za-z0-9_.-]*([._-][Kk][Ee][Yy]|[._-][Tt][Oo][Kk][Ee][Nn]|[._-][Ss][Ee][Cc][Rr][Ee][Tt]|[._-][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[._-][Pp][Aa][Ss][Ss][Ww][Dd]|[._-][Pp][Aa][Tt]|[._-][Aa][Pp][Ii][Kk][Ee][Yy]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[._-][Dd][Ss][Nn]|[._-][Ww][Ee][Bb][Hh][Oo][Oo][Kk])|[Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg]|[Oo][Aa][Uu][Tt][Hh][Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt]|[Ss][Ee][Cc][Rr][Ee][Tt][Aa][Cc][Cc][Ee][Ss][Ss][Kk][Ee][Yy]|[Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Ss][Ii][Gg][Nn][Ii][Nn][Gg][Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn][Tt][Oo][Kk][Ee][Nn]|[Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll]|[Aa][Cc][Cc][Ee][Ss][Ss][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][Kk][Ee][Yy]|[Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Pp][Ss][Ee][Cc][Rr][Ee][Tt]|[Ss][Ee][Cc][Rr][Ee][Tt][Kk][Ee][Yy]|[Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Bb][Oo][Tt][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Pp][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk]|[Ii][Dd][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][Kk][Ee][Yy]|[Kk][Ee][Yy][._-][Ii][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Bb][Ee][Aa][Rr][Ee][Rr]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh]|[Kk][Ee][Yy]|[Pp][Ww][Dd]|[Dd][Ss][Nn])["']?[ 	]*(:|=)[ 	]*["']?[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]{4,}
MUSTER_KV
}

# mu_secret_key succeeds when key name $1 holds a secret.
mu_secret_key() {
	case $1 in
	[Pp][Uu][Bb][Ll][Ii][Cc][._-][Kk][Ee][Yy] | [Ss][Oo][Rr][Tt][._-][Kk][Ee][Yy] | [Pp][Rr][Ii][Mm][Aa][Rr][Yy][._-][Kk][Ee][Yy] | [Ff][Oo][Rr][Ee][Ii][Gg][Nn][._-][Kk][Ee][Yy] | [Kk][Ee][Yy][Bb][Ii][Nn][Dd][Ii][Nn][Gg][Ss] | [Mm][Aa][Xx][._-][Tt][Oo][Kk][Ee][Nn][Ss] | [Tt][Oo][Kk][Ee][Nn][._-][Ll][Ii][Mm][Ii][Tt] | [Tt][Oo][Kk][Ee][Nn][Ss][._-][Pp][Ee][Rr][._-][Mm][Ii][Nn][Uu][Tt][Ee] | [Kk][Ee][Yy][Cc][Hh][Aa][Ii][Nn] | [Kk][Ee][Yy][Ss]) return 1 ;;
	[Aa][Pp][Ii][Kk][Ee][Yy] | [Aa][Pp][Ii][._-][Kk][Ee][Yy] | [Aa][Uu][Tt][Hh] | [Kk][Ee][Yy] | [Kk][Ee][Yy][._-][Ii][Dd] | [Ss][Ee][Cc][Rr][Ee][Tt] | [Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt] | [Tt][Oo][Kk][Ee][Nn] | [Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn] | [Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn] | [Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn] | [Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn] | [Bb][Ee][Aa][Rr][Ee][Rr] | [Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd] | [Pp][Aa][Ss][Ss][Ww][Dd] | [Pp][Ww][Dd] | [Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee] | [Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy] | [Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn] | [Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy] | [Cc][Oo][Oo][Kk][Ii][Ee] | [Ss][Ee][Ss][Ss][Ii][Oo][Nn] | [Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss] | [Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg] | [Dd][Ss][Nn] | [Ww][Ee][Bb][Hh][Oo][Oo][Kk] | [Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll] | [Bb][Oo][Tt][Tt][Oo][Kk][Ee][Nn] | [Aa][Pp][Pp][Tt][Oo][Kk][Ee][Nn] | [Aa][Cc][Cc][Ee][Ss][Ss][Tt][Oo][Kk][Ee][Nn] | [Rr][Ee][Ff][Rr][Ee][Ss][Hh][Tt][Oo][Kk][Ee][Nn] | [Aa][Uu][Tt][Hh][Tt][Oo][Kk][Ee][Nn] | [Ii][Dd][Tt][Oo][Kk][Ee][Nn] | [Aa][Pp][Ii][Tt][Oo][Kk][Ee][Nn] | [Ss][Ee][Ss][Ss][Ii][Oo][Nn][Tt][Oo][Kk][Ee][Nn] | [Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt] | [Oo][Aa][Uu][Tt][Hh][Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt] | [Ss][Ii][Gg][Nn][Ii][Nn][Gg][Ss][Ee][Cc][Rr][Ee][Tt] | [Aa][Pp][Pp][Ss][Ee][Cc][Rr][Ee][Tt] | [Pp][Rr][Ii][Vv][Aa][Tt][Ee][Kk][Ee][Yy] | [Ss][Ee][Cc][Rr][Ee][Tt][Kk][Ee][Yy] | [Ss][Ee][Cc][Rr][Ee][Tt][Aa][Cc][Cc][Ee][Ss][Ss][Kk][Ee][Yy]) return 0 ;;
	*[._-][Kk][Ee][Yy] | *[._-][Tt][Oo][Kk][Ee][Nn] | *[._-][Ss][Ee][Cc][Rr][Ee][Tt] | *[._-][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd] | *[._-][Pp][Aa][Ss][Ss][Ww][Dd] | *[._-][Pp][Aa][Tt] | *[._-][Aa][Pp][Ii][Kk][Ee][Yy] | *[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll] | *[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss] | *[._-][Dd][Ss][Nn] | *[._-][Ww][Ee][Bb][Hh][Oo][Oo][Kk]) return 0 ;;
	esac
	return 1
}

# mu_keep_value succeeds when value $1 is left alone.
mu_keep_value() {
	[ ${#1} -lt 4 ] && return 0
	case $1 in
	'${'* | 'env:'* | '{env:'* | '{{'* | 'op://'* | 'keychain:'* | 'vault:'* | 'MUSTER-REDACTED-'* | '$'[A-Za-z]* | 'true' | 'false' | 'null' | 'none' | 'Bearer' | 'bearer' | 'Basic' | 'basic' | 'Token' | 'token') return 0 ;;
	esac
	case $1 in
	*[!*x]*) ;;
	*) return 0 ;;
	esac
	return 1
}
# END GENERATED: redaction data

# BEGIN GENERATED: allowlist (go generate ./scripts)
# Columns: OS list, root, path, kind, scope, format, size, read.
mu_allow() {
	cat <<'MUSTER_ALLOW'
darwin,linux,windows	home	.claude/settings.json	claude-code/settings	user	json	config	content
darwin,linux,windows	project	.claude/settings.json	claude-code/settings	project	json	config	content
darwin,linux,windows	project	.claude/settings.local.json	claude-code/settings	local	json	config	content
darwin	fixed	/Library/Application Support/ClaudeCode/managed-settings.json	claude-code/settings	managed	json	config	content
darwin	fixed	/Library/Application Support/ClaudeCode/managed-mcp.json	claude-code/managed-mcp	managed	json	config	content
linux	fixed	/etc/claude-code/managed-settings.json	claude-code/settings	managed	json	config	content
linux	fixed	/etc/claude-code/managed-mcp.json	claude-code/managed-mcp	managed	json	config	content
windows	fixed	C:/ProgramData/ClaudeCode/managed-settings.json	claude-code/settings	managed	json	config	content
windows	fixed	C:/ProgramData/ClaudeCode/managed-mcp.json	claude-code/managed-mcp	managed	json	config	content
darwin,linux,windows	home	.claude.json	claude-code/state	user	json	config	content
darwin,linux,windows	project	.mcp.json	claude-code/mcp	project	json	config	content
darwin,linux,windows	home	.claude/skills/*/SKILL.md	claude-code/skill	user	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/SKILL.md	claude-code/skill	project	front-matter	instructions	content
darwin,linux,windows	home	.claude/agents/*.md	claude-code/agent	user	front-matter	instructions	content
darwin,linux,windows	project	.claude/agents/*.md	claude-code/agent	project	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/*/.claude-plugin/plugin.json	claude-code/plugin	user	json	config	content
darwin,linux,windows	home	.claude/plugins/*/*/.claude-plugin/plugin.json	claude-code/plugin	user	json	config	content
darwin,linux,windows	home	.claude/plugins/*/*/*/.claude-plugin/plugin.json	claude-code/plugin	user	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/.claude-plugin/plugin.json	claude-code/plugin	user	json	config	content
darwin,linux,windows	home	.claude/skills/*/.claude-plugin/plugin.json	claude-code/plugin	user	json	config	content
darwin,linux,windows	project	.claude/skills/*/.claude-plugin/plugin.json	claude-code/plugin	project	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/.mcp.json	claude-code/plugin-mcp	user	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/hooks/hooks.json	claude-code/plugin-hooks	user	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/.lsp.json	claude-code/plugin-lsp	user	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/monitors/monitors.json	claude-code/plugin-monitors	user	json	config	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/commands/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/commands/*/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/agents/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/agents/*/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/skills/*/SKILL.md	claude-code/plugin-skill	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/cache/*/*/*/SKILL.md	claude-code/plugin-skill	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/.mcp.json	claude-code/plugin-mcp	user	json	config	content
darwin,linux,windows	home	.claude/plugins/synced/*/hooks/hooks.json	claude-code/plugin-hooks	user	json	config	content
darwin,linux,windows	home	.claude/plugins/synced/*/.lsp.json	claude-code/plugin-lsp	user	json	config	content
darwin,linux,windows	home	.claude/plugins/synced/*/monitors/monitors.json	claude-code/plugin-monitors	user	json	config	content
darwin,linux,windows	home	.claude/plugins/synced/*/commands/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/commands/*/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/agents/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/agents/*/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/skills/*/SKILL.md	claude-code/plugin-skill	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/plugins/synced/*/SKILL.md	claude-code/plugin-skill	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/skills/*/.mcp.json	claude-code/plugin-mcp	user	json	config	content
darwin,linux,windows	home	.claude/skills/*/hooks/hooks.json	claude-code/plugin-hooks	user	json	config	content
darwin,linux,windows	home	.claude/skills/*/.lsp.json	claude-code/plugin-lsp	user	json	config	content
darwin,linux,windows	home	.claude/skills/*/monitors/monitors.json	claude-code/plugin-monitors	user	json	config	content
darwin,linux,windows	home	.claude/skills/*/commands/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/skills/*/commands/*/*.md	claude-code/plugin-command	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/skills/*/agents/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/skills/*/agents/*/*.md	claude-code/plugin-agent	user	front-matter	instructions	content
darwin,linux,windows	home	.claude/skills/*/skills/*/SKILL.md	claude-code/plugin-skill	user	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/.mcp.json	claude-code/plugin-mcp	project	json	config	content
darwin,linux,windows	project	.claude/skills/*/hooks/hooks.json	claude-code/plugin-hooks	project	json	config	content
darwin,linux,windows	project	.claude/skills/*/.lsp.json	claude-code/plugin-lsp	project	json	config	content
darwin,linux,windows	project	.claude/skills/*/monitors/monitors.json	claude-code/plugin-monitors	project	json	config	content
darwin,linux,windows	project	.claude/skills/*/commands/*.md	claude-code/plugin-command	project	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/commands/*/*.md	claude-code/plugin-command	project	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/agents/*.md	claude-code/plugin-agent	project	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/agents/*/*.md	claude-code/plugin-agent	project	front-matter	instructions	content
darwin,linux,windows	project	.claude/skills/*/skills/*/SKILL.md	claude-code/plugin-skill	project	front-matter	instructions	content
darwin,linux,windows	home	.claude/CLAUDE.md	claude-code/instructions	user	text	instructions	content
darwin,linux,windows	project	CLAUDE.md	claude-code/instructions	project	text	instructions	content
darwin,linux,windows	project	.claude/CLAUDE.md	claude-code/instructions	project	text	instructions	content
darwin,linux,windows	home	.claude/.credentials.json	claude-code/credentials	user	json	config	metadata
darwin	home	Library/Application Support/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
windows	home	AppData/Roaming/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
linux	home	.config/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
darwin,linux,windows	home	.cursor/mcp.json	cursor/mcp	user	json	config	content
darwin,linux,windows	project	.cursor/mcp.json	cursor/mcp	project	json	config	content
darwin,linux,windows	project	.cursorrules	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	.cursor/rules/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	.cursor/rules/*/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	.cursor/rules/*/*/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	*/.cursor/rules/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	*/*/.cursor/rules/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	.vscode/mcp.json	vscode/mcp	project	json	config	content
darwin	home	Library/Application Support/Code/User/mcp.json	vscode/mcp	user	json	config	content
linux	home	.config/Code/User/mcp.json	vscode/mcp	user	json	config	content
windows	home	AppData/Roaming/Code/User/mcp.json	vscode/mcp	user	json	config	content
darwin,linux,windows	project	.vscode/settings.json	vscode/settings	project	json	config	content
darwin	home	Library/Application Support/Code/User/settings.json	vscode/settings	user	json	config	content
linux	home	.config/Code/User/settings.json	vscode/settings	user	json	config	content
windows	home	AppData/Roaming/Code/User/settings.json	vscode/settings	user	json	config	content
darwin,linux,windows	home	.copilot/mcp-config.json	copilot/mcp	user	json	config	content
darwin,linux,windows	home	.copilot/config.json	copilot/config	user	json	config	content
darwin,linux,windows	home	.config/github-copilot/hosts.json	copilot/credentials	user	json	config	metadata
darwin,linux,windows	home	.config/github-copilot/apps.json	copilot/credentials	user	json	config	metadata
darwin,linux,windows	project	.github/copilot-instructions.md	copilot/instructions	project	text	instructions	content
darwin,linux,windows	project	.github/instructions/*.instructions.md	copilot/instructions	project	text	instructions	content
darwin,linux,windows	project	.github/agents/*.md	copilot/instructions	project	front-matter	instructions	content
darwin,linux,windows	home	.codex/config.toml	codex/config	user	toml	config	content
darwin,linux,windows	project	.codex/config.toml	codex/config	project	toml	config	content
darwin,linux,windows	home	.codex/AGENTS.md	codex/instructions	user	text	instructions	content
darwin,linux,windows	home	.codex/AGENTS.override.md	codex/instructions	user	text	instructions	content
darwin,linux,windows	project	AGENTS.md	codex/instructions	project	text	instructions	content
darwin,linux,windows	project	AGENTS.override.md	codex/instructions	project	text	instructions	content
darwin,linux,windows	home	.codex/skills/*/SKILL.md	codex/skill	user	front-matter	instructions	content
darwin,linux,windows	home	.codex/auth.json	codex/credentials	user	json	config	metadata
darwin,linux,windows	home	.gemini/settings.json	gemini/settings	user	json	config	content
darwin,linux,windows	project	.gemini/settings.json	gemini/settings	project	json	config	content
darwin,linux,windows	home	.gemini/GEMINI.md	gemini/instructions	user	text	instructions	content
darwin,linux,windows	project	GEMINI.md	gemini/instructions	project	text	instructions	content
darwin,linux,windows	home	.gemini/oauth_creds.json	gemini/credentials	user	json	config	metadata
darwin,linux,windows	home	.gemini/gemini-credentials.json	gemini/credentials	user	json	config	metadata
darwin,linux,windows	home	.gemini/.env	gemini/credentials	user	env	config	metadata
darwin,linux,windows	project	.gemini/.env	gemini/credentials	project	env	config	metadata
darwin,linux,windows	home	.openclaw/openclaw.json	openclaw/config	user	json5	config	content
darwin,linux,windows	home	.openclaw/skills/*/SKILL.md	openclaw/skill	user	front-matter	instructions	content
darwin,linux,windows	project	skills/*/SKILL.md	openclaw/skill	project	front-matter	instructions	content
linux	fixed	/etc/systemd/system/*.service	services/systemd	system	systemd	config	content
linux	home	.config/systemd/user/*.service	services/systemd	user	systemd	config	content
darwin	home	Library/LaunchAgents/*.plist	services/launchd	user	plist	config	content
darwin	fixed	/Library/LaunchDaemons/*.plist	services/launchd	system	plist	config	content
darwin,linux,windows	project	docker-compose*.yml	services/compose	project	yaml	config	content
darwin,linux,windows	project	docker-compose*.yaml	services/compose	project	yaml	config	content
darwin,linux,windows	project	compose*.yml	services/compose	project	yaml	config	content
darwin,linux,windows	project	compose*.yaml	services/compose	project	yaml	config	content
darwin,linux	home	.config/devin/mcp_config.json	windsurf/mcp	user	json5	config	content
windows	home	AppData/Roaming/devin/mcp_config.json	windsurf/mcp	user	json5	config	content
darwin,linux,windows	home	.codeium/windsurf/mcp_config.json	windsurf/mcp	user	json5	config	content
darwin,linux,windows	home	.codeium/windsurf-next/mcp_config.json	windsurf/mcp	user	json5	config	content
darwin,linux,windows	project	.devin/mcp_config.json	windsurf/mcp	project	json5	config	content
darwin,linux,windows	project	.devin/mcp_config.local.json	windsurf/mcp	local	json5	config	content
darwin,linux	home	.config/devin/config.json	windsurf/config	user	json5	config	content
windows	home	AppData/Roaming/devin/config.json	windsurf/config	user	json5	config	content
darwin,linux,windows	project	.devin/config.json	windsurf/config	project	json5	config	content
darwin,linux,windows	project	.devin/config.local.json	windsurf/config	local	json5	config	content
darwin,linux,windows	project	.devin/hooks.v1.json	windsurf/hooks	project	json5	config	content
darwin,linux,windows	project	.windsurf/hooks.json	windsurf/hooks	project	json5	config	content
darwin,linux,windows	home	.codeium/windsurf/hooks.json	windsurf/hooks	user	json5	config	content
darwin,linux,windows	project	.devin/global_rules.md	windsurf/rules	project	text	instructions	content
darwin,linux,windows	project	.windsurf/global_rules.md	windsurf/rules	project	text	instructions	content
darwin,linux,windows	project	AGENTS.local.md	windsurf/rules	project	text	instructions	content
darwin,linux,windows	project	.devin/rules/*.md	windsurf/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.windsurf/rules/*.md	windsurf/rules	project	front-matter	instructions	content
darwin,linux,windows	home	.devin/global_rules.md	windsurf/rules	user	front-matter	instructions	content
darwin,linux	home	.config/devin/AGENTS.md	windsurf/rules	user	text	instructions	content
windows	home	AppData/Roaming/devin/AGENTS.md	windsurf/rules	user	text	instructions	content
darwin,linux,windows	home	.codeium/windsurf/memories/global_rules.md	windsurf/rules	user	text	instructions	content
darwin,linux,windows	home	.devin/rules/*.md	windsurf/rules	user	front-matter	instructions	content
darwin,linux,windows	project	.devin/skills/*/SKILL.md	windsurf/skill	project	front-matter	instructions	content
darwin,linux,windows	project	.windsurf/skills/*/SKILL.md	windsurf/skill	project	front-matter	instructions	content
darwin,linux	home	.config/devin/skills/*/SKILL.md	windsurf/skill	user	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Devin/system.json	windsurf/policy	managed	json	config	content
darwin	fixed	/Library/Application Support/Devin/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Devin/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Devin/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Devin/hooks.json	windsurf/hooks	managed	json5	config	content
darwin	fixed	/Library/Application Support/Windsurf/system.json	windsurf/policy	managed	json	config	content
darwin	fixed	/Library/Application Support/Windsurf/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Windsurf/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Windsurf/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
darwin	fixed	/Library/Application Support/Windsurf/hooks.json	windsurf/hooks	managed	json5	config	content
linux	fixed	/etc/devin/system.json	windsurf/policy	managed	json	config	content
linux	fixed	/etc/devin/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
linux	fixed	/etc/devin/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
linux	fixed	/etc/devin/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
linux	fixed	/etc/devin/hooks.json	windsurf/hooks	managed	json5	config	content
linux	fixed	/etc/windsurf/system.json	windsurf/policy	managed	json	config	content
linux	fixed	/etc/windsurf/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
linux	fixed	/etc/windsurf/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
linux	fixed	/etc/windsurf/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
linux	fixed	/etc/windsurf/hooks.json	windsurf/hooks	managed	json5	config	content
windows	fixed	C:/ProgramData/Devin/system.json	windsurf/policy	managed	json	config	content
windows	fixed	C:/ProgramData/Devin/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Devin/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Devin/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Devin/hooks.json	windsurf/hooks	managed	json5	config	content
windows	fixed	C:/ProgramData/Windsurf/system.json	windsurf/policy	managed	json	config	content
windows	fixed	C:/ProgramData/Windsurf/rules/*.md	windsurf/rules	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Windsurf/workflows/*.md	windsurf/rules	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Windsurf/skills/*/SKILL.md	windsurf/skill	managed	front-matter	instructions	content
windows	fixed	C:/ProgramData/Windsurf/hooks.json	windsurf/hooks	managed	json5	config	content
darwin	home	Library/Application Support/Windsurf/User/settings.json	windsurf/settings	user	json5	config	content
darwin	home	Library/Application Support/Devin/User/settings.json	windsurf/settings	user	json5	config	content
linux	home	.config/Windsurf/User/settings.json	windsurf/settings	user	json5	config	content
linux	home	.config/Devin/User/settings.json	windsurf/settings	user	json5	config	content
windows	home	AppData/Roaming/Windsurf/User/settings.json	windsurf/settings	user	json5	config	content
windows	home	AppData/Roaming/Devin/User/settings.json	windsurf/settings	user	json5	config	content
darwin,linux,windows	home	.cline/data/settings/cline_mcp_settings.json	cline/mcp	user	json5	config	content
darwin	home	Library/Application Support/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json	cline/mcp	user	json5	config	content
linux	home	.config/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json	cline/mcp	user	json5	config	content
windows	home	AppData/Roaming/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json	cline/mcp	user	json5	config	content
darwin,linux,windows	home	.cline/data/settings/providers.json	cline/providers	user	json	config	metadata
darwin,linux,windows	home	.cline/data/settings/global-settings.json	cline/settings	user	json5	config	content
darwin,linux,windows	home	.agents/AGENTS.md	cline/rules	user	text	instructions	content
darwin,linux,windows	home	.cline/rules/*.md	cline/rules	user	front-matter	instructions	content
darwin,linux,windows	home	.cline/rules/*.txt	cline/rules	user	front-matter	instructions	content
darwin,linux,windows	home	Documents/Cline/Rules/*.md	cline/rules	user	front-matter	instructions	content
darwin,linux,windows	home	Documents/Cline/Rules/*.txt	cline/rules	user	front-matter	instructions	content
darwin,linux,windows	home	Cline/Rules/*.md	cline/rules	user	front-matter	instructions	content
darwin,linux,windows	project	.clinerules	cline/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.cline/rules/*.md	cline/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.cline/rules/*.txt	cline/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.clinerules/*.md	cline/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.clinerules/*.txt	cline/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.cline/workflows/*.md	cline/rules	project	text	instructions	content
darwin,linux,windows	project	.clinerules/workflows/*.md	cline/rules	project	text	instructions	content
darwin,linux,windows	project	.cline/skills/*/SKILL.md	cline/skill	project	front-matter	instructions	content
darwin,linux,windows	project	.clinerules/skills/*/SKILL.md	cline/skill	project	front-matter	instructions	content
darwin,linux,windows	home	.cline/skills/*/SKILL.md	cline/skill	user	front-matter	instructions	content
darwin,linux,windows	project	.cline/hooks/*	cline/hook	project	text	instructions	content
darwin,linux,windows	project	.clinerules/hooks/*	cline/hook	project	text	instructions	content
darwin,linux,windows	home	.cline/hooks/*	cline/hook	user	text	instructions	content
darwin,linux,windows	home	Documents/Cline/Hooks/*	cline/hook	user	text	instructions	content
darwin,linux,windows	project	.cline/plugins/*.js	cline/plugin	project	text	instructions	content
darwin,linux,windows	home	.cline/plugins/*.js	cline/plugin	user	text	instructions	content
darwin,linux,windows	home	Documents/Cline/Plugins/*.js	cline/plugin	user	text	instructions	content
darwin,linux,windows	project	.cline/plugins/*.ts	cline/plugin	project	text	instructions	content
darwin,linux,windows	home	.cline/plugins/*.ts	cline/plugin	user	text	instructions	content
darwin,linux,windows	home	Documents/Cline/Plugins/*.ts	cline/plugin	user	text	instructions	content
darwin	home	Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json	roo/mcp	user	json5	config	content
darwin	home	Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml	roo/modes	user	yaml	config	content
darwin	home	Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json	roo/modes	user	yaml	config	content
linux	home	.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json	roo/mcp	user	json5	config	content
linux	home	.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml	roo/modes	user	yaml	config	content
linux	home	.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json	roo/modes	user	yaml	config	content
windows	home	AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json	roo/mcp	user	json5	config	content
windows	home	AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml	roo/modes	user	yaml	config	content
windows	home	AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json	roo/modes	user	yaml	config	content
darwin,linux,windows	project	.roo/mcp.json	roo/mcp	project	json5	config	content
darwin,linux,windows	project	.roomodes	roo/modes	project	yaml	config	content
darwin,linux,windows	project	.roorules	roo/rules	project	text	instructions	content
darwin,linux,windows	project	.roorules-*	roo/rules	project	text	instructions	content
darwin,linux,windows	project	.roo/rules/*.md	roo/rules	project	text	instructions	content
darwin,linux,windows	project	.roo/rules/*.txt	roo/rules	project	text	instructions	content
darwin,linux,windows	project	.roo/rules-*/*.md	roo/rules	project	text	instructions	content
darwin,linux,windows	project	.roo/rules-*/*.txt	roo/rules	project	text	instructions	content
darwin,linux,windows	home	.roo/rules/*.md	roo/rules	user	text	instructions	content
darwin,linux,windows	home	.roo/rules/*.txt	roo/rules	user	text	instructions	content
darwin,linux,windows	home	.roo/rules-*/*.md	roo/rules	user	text	instructions	content
darwin,linux,windows	home	.roo/rules-*/*.txt	roo/rules	user	text	instructions	content
darwin,linux,windows	home	.continue/config.yaml	continue/config	user	yaml	config	content
darwin,linux,windows	home	.continue/config.yml	continue/config	user	yaml	config	content
darwin,linux,windows	home	.continue/config.json	continue/config	user	json5	config	content
darwin,linux,windows	project	.continuerc.json	continue/config	project	json5	config	content
darwin,linux,windows	home	.continue/config.ts	continue/script	user	text	instructions	content
darwin,linux,windows	project	.continue/mcpServers/*.yaml	continue/block	project	yaml	config	content
darwin,linux,windows	project	.continue/mcpServers/*.yml	continue/block	project	yaml	config	content
darwin,linux,windows	project	.continue/mcpServers/*.json	continue/block	project	json5	config	content
darwin,linux,windows	project	.continue/models/*.yaml	continue/block	project	yaml	config	content
darwin,linux,windows	project	.continue/agents/*.yaml	continue/block	project	yaml	config	content
darwin,linux,windows	project	.continue/rules/*.yaml	continue/block	project	yaml	config	content
darwin,linux,windows	project	.continue/rules/*.md	continue/rules	project	front-matter	instructions	content
darwin,linux,windows	home	.continue/mcpServers/*.yaml	continue/block	user	yaml	config	content
darwin,linux,windows	home	.continue/mcpServers/*.yml	continue/block	user	yaml	config	content
darwin,linux,windows	home	.continue/mcpServers/*.json	continue/block	user	json5	config	content
darwin,linux,windows	home	.continue/models/*.yaml	continue/block	user	yaml	config	content
darwin,linux,windows	home	.continue/agents/*.yaml	continue/block	user	yaml	config	content
darwin,linux,windows	home	.continue/rules/*.yaml	continue/block	user	yaml	config	content
darwin,linux,windows	home	.continue/rules/*.md	continue/rules	user	front-matter	instructions	content
darwin,linux,windows	home	.continue/.env	continue/credentials	user	env	config	metadata
darwin,linux,windows	project	.env	continue/credentials	project	env	config	metadata
darwin,linux,windows	project	.continue/.env	continue/credentials	project	env	config	metadata
darwin,linux	home	.config/goose/config.yaml	goose/config	user	yaml	config	content
windows	home	AppData/Roaming/Block/goose/config/config.yaml	goose/config	user	yaml	config	content
darwin,linux	home	.config/goose/permission.yaml	goose/permission	user	yaml	config	content
windows	home	AppData/Roaming/Block/goose/config/permission.yaml	goose/permission	user	yaml	config	content
darwin,linux	home	.config/goose/secrets.yaml	goose/secrets	user	yaml	config	metadata
windows	home	AppData/Roaming/Block/goose/config/secrets.yaml	goose/secrets	user	yaml	config	metadata
darwin,linux	home	.config/goose/.goosehints	goose/hints	user	text	instructions	content
windows	home	AppData/Roaming/Block/goose/config/.goosehints	goose/hints	user	text	instructions	content
darwin,linux,windows	project	.goosehints	goose/hints	project	text	instructions	content
darwin,linux,windows	home	.agents/skills/*/SKILL.md	goose/skill	user	front-matter	instructions	content
darwin,linux,windows	home	.agents/plugins/*/plugin.json	goose/plugin	user	json5	config	content
darwin,linux,windows	home	.agents/plugins/*/hooks/hooks.json	goose/plugin	user	json5	config	content
darwin,linux,windows	project	.agents/skills/*/SKILL.md	goose/skill	project	front-matter	instructions	content
darwin,linux,windows	project	.agents/plugins/*/plugin.json	goose/plugin	project	json5	config	content
darwin,linux,windows	project	.agents/plugins/*/hooks/hooks.json	goose/plugin	project	json5	config	content
darwin,linux	home	.config/zed/settings.json	zed/settings	user	json5	config	content
windows	home	AppData/Roaming/Zed/settings.json	zed/settings	user	json5	config	content
darwin,linux,windows	project	.zed/settings.json	zed/settings	project	json5	config	content
darwin,linux,windows	project	*/.zed/settings.json	zed/settings	project	json5	config	content
darwin,linux,windows	project	*/*/.zed/settings.json	zed/settings	project	json5	config	content
darwin,linux	home	.config/zed/AGENTS.md	zed/instructions	user	text	instructions	content
windows	home	AppData/Roaming/Zed/AGENTS.md	zed/instructions	user	text	instructions	content
darwin,linux,windows	project	.rules	zed/instructions	project	text	instructions	content
darwin,linux,windows	home	.jetbrains/acp.json	jetbrains/acp	user	json5	config	content
darwin,linux,windows	project	.junie/guidelines.md	jetbrains/rules	project	text	instructions	content
darwin,linux,windows	project	.aiassistant/rules/*.md	jetbrains/rules	project	front-matter	instructions	content
darwin,linux,windows	project	.aiassistant/rules/*/*.md	jetbrains/rules	project	front-matter	instructions	content
darwin	home	Library/Application Support/JetBrains/*/options/llm.mcpServers.xml	jetbrains/product	user	text	config	metadata
darwin	home	Library/Application Support/JetBrains/*/plugins/ml-llm/lib/ml-llm.jar	jetbrains/product	user	text	config	metadata
linux	home	.config/JetBrains/*/options/llm.mcpServers.xml	jetbrains/product	user	text	config	metadata
linux	home	.local/share/JetBrains/*/ml-llm/lib/ml-llm.jar	jetbrains/product	user	text	config	metadata
windows	home	AppData/Roaming/JetBrains/*/options/llm.mcpServers.xml	jetbrains/product	user	text	config	metadata
windows	home	AppData/Roaming/JetBrains/*/plugins/ml-llm/lib/ml-llm.jar	jetbrains/product	user	text	config	metadata
MUSTER_ALLOW
}
# END GENERATED: allowlist

mu_die() {
	printf 'muster: %s\n' "$1" >&2
	exit "${2:-2}"
}

# mu_sha prints the lowercase hex SHA-256 of stdin.
mu_sha() {
	case $mu_sha_tool in
	sha256sum) mu_h=$(sha256sum) ;;
	shasum) mu_h=$(shasum -a 256) ;;
	openssl) mu_h=$(openssl dgst -sha256 -r) ;;
	esac
	printf '%s' "${mu_h%%[!0-9a-f]*}"
}

# mu_oct sets mu_o3 to the printf octal escape of byte value $1.
mu_oct() {
	mu_o3=\\$(($1 / 64))$(($1 / 8 % 8))$(($1 % 8))
}

# mu_esc sets mu_e to printf octal escapes for the hex pairs in $1.
mu_esc() {
	mu_e=
	mu_ex=$1
	while [ -n "$mu_ex" ]; do
		mu_er=${mu_ex#??}
		mu_oct $((0x${mu_ex%"$mu_er"}))
		mu_e=$mu_e$mu_o3
		mu_ex=$mu_er
	done
}

# mu_pads builds the HMAC inner and outer pads from the key's hex bytes.
mu_pads() {
	mu_k=$1
	mu_ipad=
	mu_opad=
	mu_i=0
	while [ "$mu_i" -lt 64 ]; do
		if [ -n "$mu_k" ]; then
			mu_r=${mu_k#??}
			mu_b=$((0x${mu_k%"$mu_r"}))
			mu_k=$mu_r
		else
			mu_b=0
		fi
		mu_oct $((mu_b ^ 54))
		mu_ipad=$mu_ipad$mu_o3
		mu_oct $((mu_b ^ 92))
		mu_opad=$mu_opad$mu_o3
		mu_i=$((mu_i + 1))
	done
}

mu_find_sha() {
	mu_sha_tool=
	for mu_t in sha256sum shasum openssl; do
		if command -v "$mu_t" >/dev/null 2>&1; then
			mu_sha_tool=$mu_t
			break
		fi
	done
}

mu_key_bad() {
	mu_die "the key file named by $mu_key_from cannot be used: $1"
}

# mu_find_key sets mu_key_path to the key file, or leaves it empty.
mu_find_key() {
	mu_key_path=
	mu_key_from=MUSTER_COLLECT_KEY
	if [ -n "${MUSTER_COLLECT_KEY:-}" ]; then
		mu_key_path=$MUSTER_COLLECT_KEY
	else
		case $0 in
		*/*) mu_t=${0%/*} ;;
		*) mu_t=. ;;
		esac
		if [ -e "$mu_t/collect.key" ] || [ -h "$mu_t/collect.key" ]; then
			mu_key_from="collect.key next to the script"
			case $mu_t in
			/*) ;;
			*) mu_t=./$mu_t ;;
			esac
			mu_t=$(CDPATH= cd -- "$mu_t" && pwd) || mu_key_bad key-unreadable
			mu_key_path=$mu_t/collect.key
		fi
	fi
}

# mu_init_key loads the key, or draws a salt for this run only.
mu_init_key() {
	mu_find_sha
	mu_find_key
	mu_salted=0
	if [ -n "$mu_key_path" ]; then
		case $mu_key_path in
		/*) mu_kf=$mu_key_path ;;
		*) mu_kf=./$mu_key_path ;;
		esac
		[ -h "$mu_kf" ] && mu_key_bad key-not-regular
		[ -e "$mu_kf" ] || mu_key_bad key-unreadable
		[ -f "$mu_kf" ] || mu_key_bad key-not-regular
		case $(ls -ld "$mu_kf") in
		-???------*) ;;
		*) mu_key_bad key-readable-by-others ;;
		esac
		[ -r "$mu_kf" ] || mu_key_bad key-unreadable
		mu_khex=$(od -An -tx1 -v -N65 <"$mu_kf" | tr -d ' \n')
		mu_klen=$((${#mu_khex} / 2))
		if [ "$mu_klen" -lt 1 ] || [ "$mu_klen" -gt 64 ]; then
			mu_key_bad key-length
		fi
	else
		mu_khex=$(od -An -tx1 -v -N32 /dev/urandom | tr -d ' \n')
		mu_salted=1
		[ "${#mu_khex}" -eq 64 ] || mu_die "no random bytes for a salt"
	fi
	[ -n "$mu_sha_tool" ] && mu_pads "$mu_khex"
}

# mu_fp sets mu_fpv to the fingerprint of $1.
mu_fp() {
	if [ -z "$mu_sha_tool" ]; then
		mu_fpv=none
		return
	fi
	mu_hin=$({
		printf "$mu_ipad"
		printf 'muster-fp-v1\000'
		printf '%s' "$1"
	} | mu_sha)
	mu_esc "$mu_hin"
	mu_out=$({
		printf "$mu_opad"
		printf "$mu_e"
	} | mu_sha)
	if [ "$mu_salted" = 1 ]; then
		mu_r=${mu_out#???????????}
		mu_fpv=b${mu_out%"$mu_r"}
	else
		mu_r=${mu_out#????????????}
		mu_fpv=${mu_out%"$mu_r"}
	fi
}

# mu_placeholder sets mu_ph to the placeholder for secret $1.
mu_placeholder() {
	mu_n=${#1}
	if [ "$mu_n" -le 8 ]; then mu_lc=l8
	elif [ "$mu_n" -le 16 ]; then mu_lc=l16
	elif [ "$mu_n" -le 32 ]; then mu_lc=l32
	elif [ "$mu_n" -le 64 ]; then mu_lc=l64
	elif [ "$mu_n" -le 128 ]; then mu_lc=l128
	else mu_lc=lx
	fi
	mu_fp "$1"
	mu_ph=MUSTER-REDACTED-$mu_lc-$mu_fpv
}

# mu_replace replaces every literal $1 in mu_t with $2. Matches never span a
# line, so awk works line by line; a newline is added and taken off again so
# trailing newlines survive.
mu_replace() {
	mu_t=$(
		printf '%s\n' "$mu_t" | MU_FROM=$1 MU_TO=$2 awk '
			BEGIN { f = ENVIRON["MU_FROM"]; r = ENVIRON["MU_TO"]; n = length(f) }
			{
				o = ""; s = $0
				while ((i = index(s, f)) > 0) { o = o substr(s, 1, i - 1) r; s = substr(s, i + n) }
				print o s
			}'
		printf x
	)
	mu_t=${mu_t%x}
	mu_t=${mu_t%"$mu_nl"}
}

# mu_matches prints the distinct matches of pattern $1 in $2, line by line
# as grep -o finds them, longest first, then in the order first seen.
mu_matches() {
	printf '%s' "$2" | grep -aoE -e "$1" |
		awk '!seen[$0]++ { printf "%d\t%d\t%s\n", length($0), NR, $0 }' |
		sort -t "$mu_tab" -k1,1nr -k2,2n | cut -f3-
}

mu_apply_shape() {
	mu_ms=$(mu_matches "$3" "$mu_t")
	[ -n "$mu_ms" ] || return 0
	while IFS= read -r mu_m; do
		mu_post=
		case $2 in
		whole)
			mu_pre=
			mu_part=$mu_m
			;;
		after-eq)
			mu_pre=${mu_m%%=*}=
			mu_part=${mu_m#*=}
			;;
		after-space)
			mu_pre="${mu_m%% *} "
			mu_part=${mu_m#* }
			;;
		userinfo)
			mu_x=${mu_m#://}
			mu_pre=://${mu_x%%:*}:
			mu_part=${mu_x#*:}
			mu_part=${mu_part%@}
			mu_post=@
			;;
		*) continue ;;
		esac
		case $mu_part in
		MUSTER-REDACTED-*) continue ;;
		esac
		mu_placeholder "$mu_part"
		mu_replace "$mu_m" "$mu_pre$mu_ph$mu_post"
	done <<MUSTER_MATCHES
$mu_ms
MUSTER_MATCHES
}

mu_trim_blank() {
	while :; do
		case $mu_v in
		" "* | "$mu_tab"*) mu_v=${mu_v#?} ;;
		*) return 0 ;;
		esac
	done
}

mu_apply_kv() {
	mu_src=$mu_t
	case $mu_src in
	"$mu_bom"*) mu_src=${mu_src#"$mu_bom"} ;;
	esac
	mu_ms=$(mu_matches "$(mu_kv_pattern)" "$mu_src")
	[ -n "$mu_ms" ] || return 0
	while IFS= read -r mu_m; do
		mu_v=$mu_m
		case $mu_v in
		" "* | "$mu_tab"* | '"'* | "'"* | "{"* | ","* | "?"* | "&"* | ";"*) mu_v=${mu_v#?} ;;
		esac
		mu_key=${mu_v%%[!A-Za-z0-9_.-]*}
		mu_v=${mu_v#"$mu_key"}
		case $mu_v in
		'"'* | "'"*) mu_v=${mu_v#?} ;;
		esac
		mu_trim_blank
		case $mu_v in
		:* | =*) mu_v=${mu_v#?} ;;
		*) continue ;;
		esac
		mu_trim_blank
		case $mu_v in
		'"'* | "'"*) mu_v=${mu_v#?} ;;
		esac
		mu_secret_key "$mu_key" || continue
		mu_keep_value "$mu_v" && continue
		mu_placeholder "$mu_v"
		mu_replace "$mu_m" "${mu_m%"$mu_v"}$mu_ph"
	done <<MUSTER_MATCHES
$mu_ms
MUSTER_MATCHES
}

# mu_opening sets mu_pre and mu_blk when line $1 opens a private key block.
mu_opening() {
	case $1 in
	*"-----BEGIN "*) ;;
	*) return 1 ;;
	esac
	case ${1#*"-----BEGIN "} in
	*"PRIVATE KEY-----"*) ;;
	*) return 1 ;;
	esac
	mu_pre=${1%%"-----BEGIN "*}
	mu_blk=${1#"$mu_pre"}
}

mu_apply_pem() {
	case $mu_t in
	*"-----BEGIN "*) ;;
	*) return 0 ;;
	esac
	mu_rest=$mu_t
	mu_o2=
	mu_in=0
	mu_bph=
	while :; do
		case $mu_rest in
		*"$mu_nl"*)
			mu_line=${mu_rest%%"$mu_nl"*}
			mu_rest=${mu_rest#*"$mu_nl"}
			mu_more=1
			;;
		*)
			mu_line=$mu_rest
			mu_more=0
			;;
		esac
		mu_lcr=
		case $mu_line in
		*"$mu_cr")
			mu_line=${mu_line%"$mu_cr"}
			mu_lcr=$mu_cr
			;;
		esac
		mu_acc=
		mu_cur=$mu_line
		mu_skip=0
		if [ "$mu_in" = 1 ]; then
			case $mu_cur in
			*"-----END "*)
				mu_x=${mu_cur#*"-----END "}
				case $mu_x in
				*-----*) mu_cur=${mu_x#*-----} ;;
				*) mu_cur= ;;
				esac
				mu_acc=$mu_bph
				mu_in=0
				;;
			*) mu_skip=1 ;;
			esac
		fi
		if [ "$mu_skip" = 1 ]; then
			mu_acc=$mu_bph
		else
			while mu_opening "$mu_cur"; do
				case $mu_blk in
				*"-----END "*-----*)
					mu_a=${mu_blk%%"-----END "*}
					mu_b=${mu_blk#*"-----END "}
					mu_c=${mu_b%%-----*}
					mu_placeholder "$mu_a-----END $mu_c-----"
					mu_acc=$mu_acc$mu_pre$mu_ph
					mu_cur=${mu_b#*-----}
					continue
					;;
				esac
				if [ "$mu_more" = 1 ]; then
					mu_x=${mu_rest%%"$mu_nl"*}
					mu_x=${mu_x%"$mu_cr"}
				else
					mu_x=$mu_blk
				fi
				mu_placeholder "$mu_x"
				mu_bph=$mu_ph
				mu_acc=$mu_acc$mu_pre$mu_bph
				mu_in=1
				mu_cur=
				break
			done
			mu_acc=$mu_acc$mu_cur
		fi
		mu_o2=$mu_o2$mu_acc$mu_lcr
		[ "$mu_more" = 1 ] || break
		mu_o2=$mu_o2$mu_nl
	done
	mu_t=$mu_o2
}

mu_round() {
	mu_apply_pem
	# One grep for all shapes first: most files match none.
	if printf '%s' "$mu_t" | grep -aqE -e "$mu_any"; then
		while IFS="$mu_tab" read -r mu_name mu_kind mu_pat; do
			mu_apply_shape "$mu_name" "$mu_kind" "$mu_pat"
		done <<MUSTER_SHAPES
$(mu_shapes)
MUSTER_SHAPES
	fi
	mu_apply_kv
}

# mu_text_ok fails for a file with a NUL byte or invalid UTF-8.
mu_text_ok() {
	[ "$(tr -d '\000' <"$1" | wc -c)" -eq "$(wc -c <"$1")" ] || return 1
	mu_hi=$(printf '\200-\377')
	grep -q "[$mu_hi]" "$1" || return 0
	mu_c=$(printf '\200-\277')
	mu_u="^([$(printf '\001-\177')]|[$(printf '\302-\337')][$mu_c]|$(printf '\340')[$(printf '\240-\277')][$mu_c]|[$(printf '\341-\354\356\357')][$mu_c][$mu_c]|$(printf '\355')[$(printf '\200-\237')][$mu_c]|$(printf '\360')[$(printf '\220-\277')][$mu_c][$mu_c]|[$(printf '\361-\363')][$mu_c][$mu_c][$mu_c]|$(printf '\364')[$(printf '\200-\217')][$mu_c][$mu_c])*\$"
	! grep -avqE "$mu_u" "$1"
}

# mu_redact_file sets mu_t to the redacted text of file $1, or fails with
# the reason in mu_why.
mu_redact_file() {
	if ! mu_text_ok "$1"; then
		mu_why="not UTF-8 text"
		return 1
	fi
	mu_t=$(
		cat "$1"
		printf x
	)
	mu_t=${mu_t%x}
	mu_round_n=0
	while [ "$mu_round_n" -lt 4 ]; do
		mu_prev=$mu_t
		mu_round
		[ "$mu_t" = "$mu_prev" ] && return 0
		mu_round_n=$((mu_round_n + 1))
	done
	mu_why="redaction did not settle"
	return 1
}

# mu_os_name sets mu_os: darwin, or linux for every other Unix.
mu_os_name() {
	case $(uname -s) in
	Darwin) mu_os=darwin ;;
	*) mu_os=linux ;;
	esac
}

# mu_list_root prints a list line for each allowlist entry of root $1 under
# directory $2, for the OS in mu_os.
mu_list_root() {
	mu_allow | while IFS="$mu_tab" read -r mu_aos mu_aroot mu_apath mu_akind mu_ascope mu_afmt mu_asize mu_aread; do
		case ,$mu_aos, in
		*",$mu_os,"*) ;;
		*) continue ;;
		esac
		[ "$mu_aroot" = "$1" ] || continue
		if [ "$1" = fixed ]; then
			printf '%s\t%s\t%s\t%s\n' "$mu_akind" "$mu_ascope" "$mu_aread" "$mu_apath"
		else
			printf '%s\t%s\t%s\t%s/%s\n' "$mu_akind" "$mu_ascope" "$mu_aread" "${2%/}" "$mu_apath"
		fi
	done
}

# mu_homes_all prints every user home, for a run as root.
mu_homes_all() {
	for mu_d in /Users/.* /Users/* /home/.* /home/*; do
		[ -d "$mu_d" ] && [ ! -h "$mu_d" ] || continue
		case ${mu_d##*/} in
		. | .. | Shared | Guest | .localized | lost+found | Public | Default | "Default User" | "All Users") continue ;;
		esac
		printf '%s\n' "$mu_d"
	done
}

# mu_homes_known prints every folder that is some user's home, links to
# folders included.
mu_homes_known() {
	for mu_d in /Users/.* /Users/* /home/.* /home/* /root /var/root; do
		[ -d "$mu_d" ] || continue
		case ${mu_d##*/} in
		. | .. | Shared | Guest | .localized | lost+found | Public | Default | "Default User" | "All Users") continue ;;
		esac
		printf '%s\n' "$mu_d"
	done
}

# Writing a bundle. Byte values pass to awk as hex, so no awk has to read a
# byte above 127.
mb_awk_hex='function h(x) { return (index("0123456789abcdef", substr(x, 1, 1)) - 1) * 16 + index("0123456789abcdef", substr(x, 2, 1)) - 1 }'

mb_awk_term=$mb_awk_hex'
{ for (i = 1; i <= NF; i++) { c = h($i); if (c >= 32 && c < 127) printf "%c", c; else printf "\\x%s", $i } }'

# The output is a printf format made only of octal escapes.
mb_awk_json=$mb_awk_hex'
function o(c) { printf "\\%03o", c }
function esc(x) { o(92); o(x) }
function cont(j) { return b[j] >= 128 && b[j] <= 191 }
function seq(i, c, d) {
	c = b[i]; d = b[i + 1]
	if (c >= 194 && c <= 223) return cont(i + 1) ? 2 : 0
	if (c == 224) return (d >= 160 && d <= 191 && cont(i + 2)) ? 3 : 0
	if ((c >= 225 && c <= 236) || c == 238 || c == 239) return (cont(i + 1) && cont(i + 2)) ? 3 : 0
	if (c == 237) return (d >= 128 && d <= 159 && cont(i + 2)) ? 3 : 0
	if (c == 240) return (d >= 144 && d <= 191 && cont(i + 2) && cont(i + 3)) ? 4 : 0
	if (c >= 241 && c <= 243) return (cont(i + 1) && cont(i + 2) && cont(i + 3)) ? 4 : 0
	if (c == 244) return (d >= 128 && d <= 143 && cont(i + 2) && cont(i + 3)) ? 4 : 0
	return 0
}
{ for (i = 1; i <= NF; i++) b[++n] = h($i) }
END {
	o(34)
	for (i = 1; i <= n; i++) {
		c = b[i]
		if (c == 34 || c == 92) esc(c)
		else if (c == 8) esc(98)
		else if (c == 12) esc(102)
		else if (c == 10) esc(110)
		else if (c == 13) esc(114)
		else if (c == 9) esc(116)
		else if (c < 32) { esc(117); o(48); o(48); o(48 + int(c / 16)); o(c % 16 < 10 ? 48 + c % 16 : 87 + c % 16) }
		else if (c < 128) o(c)
		else {
			len = seq(i)
			if (len) { for (k = 0; k < len; k++) o(b[i + k]); i += len - 1 }
			else { o(239); o(191); o(189) }
		}
	}
	o(34)
}'

# mb_json sets mb_j to $1 as a JSON string.
mb_json() {
	case $1 in
	*[!\ -~]* | *'"'* | *\\*)
		mb_j=$(printf '%s' "$1" | od -An -tx1 -v | awk "$mb_awk_json")
		mb_j=$(printf "$mb_j")
		;;
	*) mb_j=\"$1\" ;;
	esac
}

# mb_say prints a line about the run, with nothing a terminal would act on.
mb_say() {
	case $1 in
	*[!\ -~]*) printf 'muster: %s\n' "$(printf '%s' "$1" | od -An -tx1 -v | awk "$mb_awk_term")" >&2 ;;
	*) printf 'muster: %s\n' "$1" >&2 ;;
	esac
}

mb_note() {
	printf '%s\n' "$1" >>"$mb_w/notes"
}

# mb_skip records that path $1 was not copied, for reason $2. It fails when the
# manifest has no room to list it, and only counts it then.
mb_skip() {
	mb_json "$1"
	mb_t=$mb_j
	mb_json "$2"
	mb_line="{\"path\":$mb_t,\"reason\":$mb_j}"
	# The rule files left out have a budget of their own.
	if [ "$2" != rule-file-limit ]; then
		if [ "$mb_unlisted" -gt 0 ] || [ $((mb_skbytes + ${#mb_line} + 1)) -gt "$mu_max_skipped_bytes" ]; then
			mb_unlisted=$((mb_unlisted + 1))
			return 1
		fi
		mb_skbytes=$((mb_skbytes + ${#mb_line} + 1))
	fi
	printf '%s\n' "$mb_line" >>"$mb_w/skipped"
	mb_nskip=$((mb_nskip + 1))
	printf 'skipped %s: %s\n' "$1" "$2" >>"$mb_w/skiptext"
	[ "$2" = "credential-file: metadata only" ] && return
	printf 'skipped %s: %s\n' "$1" "$2" >>"$mb_w/later"
}

# mb_clean sets mb_c to path $1 without empty, "." and ".." segments.
mb_clean() {
	mb_cabs=
	case $1 in /*) mb_cabs=/ ;; esac
	mb_crest=$1/
	mb_c=
	while [ -n "$mb_crest" ]; do
		mb_cseg=${mb_crest%%/*}
		mb_crest=${mb_crest#*/}
		case $mb_cseg in
		"" | .) ;;
		..)
			case $mb_c in
			"") [ -n "$mb_cabs" ] || mb_c=.. ;;
			.. | */..) mb_c=$mb_c/.. ;;
			*/*) mb_c=${mb_c%/*} ;;
			*) mb_c= ;;
			esac
			;;
		*) mb_c=${mb_c:+$mb_c/}$mb_cseg ;;
		esac
	done
	mb_c=$mb_cabs$mb_c
	[ -n "$mb_c" ] || mb_c=.
}

mb_valid_slug() {
	case $1 in
	"" | *[!abcdefghijklmnopqrstuvwxyz0123456789-]*) return 1 ;;
	esac
	[ ${#1} -le 40 ]
}

# mb_find_tenant sets mb_tenant from --tenant, MUSTER_TENANT or the kit's
# directory name, in that order.
mb_find_tenant() {
	[ -n "$mb_tenant" ] || mb_tenant=${MUSTER_TENANT:-}
	if [ -z "$mb_tenant" ] && [ -n "$mu_key_path" ]; then
		mb_clean "$mu_key_path"
		case $mb_c in
		*/*)
			mb_t=${mb_c%/*}
			mb_t=${mb_t##*/}
			case $mb_t in
			kit-*-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z)
				mb_t=${mb_t#kit-}
				mb_t=${mb_t%-*}
				mb_valid_slug "$mb_t" && mb_tenant=$mb_t
				;;
			esac
			;;
		esac
	fi
	[ -n "$mb_tenant" ] || mb_tenant=local
	mb_valid_slug "$mb_tenant" || mu_die "a tenant slug is 1 to 40 of a-z, 0-9 and -"
}

# mb_awk_scan reads JSON5 and prints nothing unless the whole document is
# good. Mode keys lists the top object's keys, as JSON strings in MB_OUT and
# as plain text in MB_RAW. Mode projects writes, as printf formats, the keys
# of the last "projects" object.
mb_awk_scan='
function fail() { bad = 1 }
function hexval(c) { return index("0123456789abcdef", tolower(c)) - 1 }
function fmt(s, i, c, x) {
	for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); x = x ((c in ord) ? sprintf("\\%03o", ord[c]) : c) }
	return x
}
function take(s, i, c) {
	if (hi) { hi = 0; putu(65533) }
	if (s == "" || !cap) return
	if (index(s, "\r")) nl = 1
	len += length(s)
	if (len > 4200) return
	r = r s
	if (mode == "projects") f = f fmt(s)
	if (s ~ /[\001-\037"\\]/)
		for (i = 1; i <= length(s); i++) {
			c = substr(s, i, 1)
			if (c == "\"" || c == "\\") j = j "\\" c
			else j = j (((c in ord) && ord[c] < 32) ? sprintf("\\u%04x", ord[c]) : c)
		}
	else j = j s
}
function putc(code, c) {
	if (!cap || ++len > 4200) return
	if (code == 0) nul = 1
	if (code == 10 || code == 13) nl = 1
	c = sprintf("%c", code)
	if (mode == "projects") f = f sprintf("\\%03o", code)
	if (code == 34 || code == 92) j = j "\\" c
	else if (code < 32) j = j sprintf("\\u%04x", code)
	else j = j c
	r = r ((code == 0 || code == 10 || code == 13) ? " " : c)
}
function putu(cp, n, a) {
	if (!cap) return
	n = (cp < 2048) ? 2 : (cp < 65536) ? 3 : 4
	len += n
	if (len > 4200) return
	r = r "\002"
	if (cp < 65536) j = j sprintf("\\u%04x", cp)
	else j = j sprintf("\\u%04x\\u%04x", 55296 + int((cp - 65536) / 1024), 56320 + (cp - 65536) % 1024)
	if (mode != "projects") return
	if (n == 2) f = f sprintf("\\%03o\\%03o", 192 + int(cp / 64), 128 + cp % 64)
	else if (n == 3) f = f sprintf("\\%03o\\%03o\\%03o", 224 + int(cp / 4096), 128 + int(cp / 64) % 64, 128 + cp % 64)
	else f = f sprintf("\\%03o\\%03o\\%03o\\%03o", 240 + int(cp / 262144), 128 + int(cp / 4096) % 64, 128 + int(cp / 64) % 64, 128 + cp % 64)
}
function uni(cp) {
	if (hi) {
		if (cp >= 56320 && cp <= 57343) { cp = 65536 + (hi - 55296) * 1024 + cp - 56320; hi = 0; putu(cp); return }
		hi = 0; putu(65533)
	}
	if (cp >= 55296 && cp <= 56319) { hi = cp; return }
	if (cp >= 56320 && cp <= 57343) cp = 65533
	if (cp < 128) putc(cp); else putu(cp)
}
function escape(c) {
	st = "str"
	if (c == "u") { st = "hex"; need = 4; acc = 0; return }
	if (c == "x") { st = "hex"; need = 2; acc = 0; return }
	if (c == "\n") return
	if (c == "\r") { st = "crlf"; return }
	if (c ~ /[1-9]/) { fail(); return }
	if (c == "n") uni(10)
	else if (c == "t") uni(9)
	else if (c == "r") uni(13)
	else if (c == "b") uni(8)
	else if (c == "f") uni(12)
	else if (c == "v") uni(11)
	else if (c == "0") uni(0)
	else take(c)
}
function startstr(c) {
	st = "str"; q = c
	len = 0; r = ""; j = ""; f = ""; nul = 0; nl = 0; hi = 0
	cap = (ps == "K" && (depth == 1 || ((depth == 2 || depth == 3) && under))) || (ps == "V" && ga && under && depth == 3)
}
function key(isword) {
	if (depth == 1) {
		isproj = (r == "projects" && len == 8)
		if (mode == "projects" && isproj) np = 0
		if (mode == "keys" && stack[1] == "{" && len <= 128) { np++; oj[np] = "\"" j "\""; orw[np] = r }
	} else if (depth == 2 && under && mode == "projects") {
		cur = 0; gk = 0; ga = 0
		if (nl) { np++; oj[np] = "!newline"; g[np] = 0 }
		else if (!nul && len < 4096) { np++; oj[np] = f; g[np] = 0; cur = np }
	} else if (depth == 3 && under && mode == "projects") {
		gk = (r == "mcpServers" && len == 10) || (r == "allowedTools" && len == 12) || (r == "enabledMcpjsonServers" && len == 21)
		# This one grants only when it reads as true.
		ga = (r == "enableAllProjectMcpServers" && len == 26)
	}
}
# A project entry grants something when one of those holds anything.
function count() { if (++values > 200000) fail(); if (gk && cur && under && depth >= 4) g[cur] = 1 }
function after() { ps = depth ? "N" : "END" }
function punct(c) {
	if (c == "{" || c == "[") {
		if (ps != "V" && ps != "E") { fail(); return }
		if (mode == "projects" && depth == 1 && isproj && c == "{") under = 1
		count()
		stack[++depth] = c
		if (depth > 64) fail()
		ps = (c == "{") ? "K" : "E"
	} else if (c == "}" || c == "]") {
		if ((c == "}" && (stack[depth] != "{" || (ps != "K" && ps != "N"))) || (c == "]" && (stack[depth] != "[" || (ps != "E" && ps != "N")))) { fail(); return }
		depth--
		if (depth < 2) under = 0
		after()
	} else if (c == ":") {
		if (ps != "C") fail()
		else ps = "V"
	} else {
		if (ps != "N") fail()
		else ps = (stack[depth] == "{") ? "K" : "E"
	}
}
function endstr() {
	st = ""
	if (hi) { hi = 0; putu(65533) }
	if (ps == "K") { key(); ps = "C" }
	else if (ps == "V" || ps == "E") { if (cur && under && depth == 3 && (gk || (ga && tolower(r) ~ /^[ \t\r\n]*(true|1|yes|on)[ \t\r\n]*$/))) g[cur] = 1; count(); after() }
	else fail()
}
function endword(w) {
	st = ""; w = word
	if (ps == "K") {
		if (w ~ /^[0-9+.-]/) { fail(); return }
		len = 0; r = ""; j = ""; f = ""; nul = 0; nl = 0
		cap = (depth == 1 || ((depth == 2 || depth == 3) && under))
		take(w)
		key(); ps = "C"
	} else if (ps == "V" || ps == "E") {
		if (w != "true" && w != "false" && w != "null" && w !~ /^[+-]?(Infinity|NaN)$/ && w !~ /^[+-]?0[xX][0-9a-fA-F]+$/ && w !~ /^[+-]?([0-9]+([.][0-9]*)?|[.][0-9]+)([eE][+-]?[0-9]+)?$/) { fail(); return }
		if (cur && under && depth == 3 && ((gk && w != "null") || (ga && w == "true"))) g[cur] = 1
		count(); after()
	} else fail()
}
function inword(c) { if (st != "word") { st = "word"; word = "" }; if (length(word) <= 4200) word = word c }
function feed(s, n, i, c, t) {
	n = length(s); i = 1
	while (i <= n && !bad) {
		if (st == "str") {
			t = substr(s, i)
			if (!match(t, /["\047\\\r\n]/)) { take(t); return }
			if (RSTART > 1) take(substr(t, 1, RSTART - 1))
			i += RSTART - 1; c = substr(s, i, 1); i++
			if (c == q) endstr()
			else if (c == "\\") st = "esc"
			else if (c == "\r" || c == "\n") fail()
			else take(c)
			continue
		}
		c = substr(s, i, 1); i++
		if (st == "esc") { escape(c); continue }
		if (st == "crlf") { st = "str"; if (c != "\n") i--; continue }
		if (st == "hex") {
			if (hexval(c) < 0) { fail(); continue }
			acc = acc * 16 + hexval(c)
			if (--need == 0) { st = "str"; uni(acc) }
			continue
		}
		if (st == "lc") { if (c == "\n" || c == "\r") st = ""; continue }
		if (st == "bc") { if (prev == "*" && c == "/") st = ""; prev = c; continue }
		if (st == "slash") {
			if (c == "/") st = "lc"
			else if (c == "*") { st = "bc"; prev = "" }
			else fail()
			continue
		}
		if (st == "uw") {
			uw = uw c
			if (length(uw) < uwn) continue
			st = uwback
			if (uw in isws) { if (st == "word") endword() }
			else inword(uw)
			continue
		}
		if (c in lead) { uwback = st; st = "uw"; uw = c; uwn = lead[c]; continue }
		if (c !~ /[A-Za-z0-9_$.+-]/ && st == "word") endword()
		if (c ~ /[A-Za-z0-9_$.+-]/) inword(c)
		else if (c == " " || c == "\t" || c == "\n" || c == "\r" || c == "\013" || c == "\014") continue
		else if (c == "\"" || c == "\047") startstr(c)
		else if (c == "/") st = "slash"
		else if (index("{}[]:,", c)) punct(c)
		else if (!(c in ord)) inword(c)
		else fail()
	}
}
BEGIN {
	mode = ENVIRON["MB_MODE"]; out = ENVIRON["MB_OUT"]; raw = ENVIRON["MB_RAW"]; bom = ENVIRON["MB_BOM"]
	for (i = 1; i < 128; i++) ord[sprintf("%c", i)] = i
	n = split(ENVIRON["MB_SPACES"], sp, " ")
	for (i = 1; i <= n; i++) { isws[sp[i]] = 1; lead[substr(sp[i], 1, 1)] = length(sp[i]) }
	ps = "V"; st = ""
}
{
	line = $0
	if (NR == 1 && substr(line, 1, length(bom)) == bom) line = substr(line, length(bom) + 1)
	line = line "\n"
	m = length(line)
	for (p = 1; p <= m && !bad; p += 1024) feed(substr(line, p, 1024))
}
END {
	if (bad || ps != "END" || (st != "" && st != "lc")) exit
	if (mode == "projects") {
		for (i = 1; i <= np; i++) if (g[i]) print oj[i] > out
		for (i = 1; i <= np; i++) if (!g[i]) print oj[i] > out
		exit
	}
	for (i = 1; i <= np; i++) {
		print oj[i] > out
		print orw[i] > raw
	}
}'

# The whitespace JSON5 allows beyond ASCII, as UTF-8.
mb_spaces=$(printf '\302\240 \357\273\277 \341\232\200 \342\200\200 \342\200\201 \342\200\202 \342\200\203 \342\200\204 \342\200\205 \342\200\206 \342\200\207 \342\200\210 \342\200\211 \342\200\212 \342\200\250 \342\200\251 \342\200\257 \342\201\237 \343\200\200')

# mb_scan_json scans JSON file $1 in mode $2, "keys" or "projects".
mb_scan_json() {
	: >"$mb_w/scan"
	: >"$mb_w/scan.raw"
	MB_MODE=$2 MB_OUT=$mb_w/scan MB_RAW=$mb_w/scan.raw MB_BOM=$mu_bom MB_SPACES=$mb_spaces awk "$mb_awk_scan" <"$1"
}

# mb_awk_env lists the names a .env file sets, reading it as the binary does.
mb_awk_env='
{ L[NR] = $0 }
END {
	bom = ENVIRON["MB_BOM"]; out = ENVIRON["MB_OUT"]; raw = ENVIRON["MB_RAW"]
	for (n = 1; n <= NR; n++) {
		s = L[n]; sub(/\r$/, "", s)
		if (n == 1 && substr(s, 1, length(bom)) == bom) s = substr(s, length(bom) + 1)
		sub(/^[ \t]+/, "", s)
		if (substr(s, 1, 7) == "export ") { s = substr(s, 8); sub(/^[ \t]+/, "", s) }
		if (s == "" || substr(s, 1, 1) == "#") continue
		e = index(s, "=")
		if (e < 2) continue
		k = substr(s, 1, e - 1); sub(/[ \t]+$/, "", k)
		if (k !~ /^[A-Za-z_][A-Za-z0-9_.-]*$/) continue
		v = substr(s, e + 1); sub(/^[ \t]+/, "", v)
		c = substr(v, 1, 1)
		if (c == "\047") { if (!index(substr(v, 2), "\047")) continue }
		else if (c == "\"") {
			# An unclosed quote can only happen once: a later one would close it.
			t = substr(v, 2); gsub(/\\./, "", t)
			for (m = n; !index(t, "\""); ) {
				if (++m > NR) break
				t = L[m]; gsub(/\\./, "", t)
			}
			if (m > NR) continue
			n = m
		}
		if (length(k) <= 128) { print "\"" k "\"" > out; print k > raw }
	}
}'

mb_scan_env() {
	: >"$mb_w/scan"
	: >"$mb_w/scan.raw"
	MB_OUT=$mb_w/scan MB_RAW=$mb_w/scan.raw MB_BOM=$mu_bom awk "$mb_awk_env" <"$1"
}

# mb_awk_yaml lists the top-level names of a YAML map, such as a secrets file.
# A value that runs over several lines is passed over.
mb_awk_yaml='
function depth(s,    t, o) {
	t = s
	gsub(/"([^"\\]|\\.)*"/, "", t); gsub(/\047[^\047]*\047/, "", t); sub(/(^|[ \t])#.*$/, "", t)
	o = gsub(/[[{]/, "", t)
	return o - gsub(/[]}]/, "", t)
}
function unquoted(s, q) {
	if (q == "\"") gsub(/\\./, "", s)
	else gsub(/\047\047/, "", s)
	return s
}
{ L[NR] = $0 }
END {
	bom = ENVIRON["MB_BOM"]; out = ENVIRON["MB_OUT"]; raw = ENVIRON["MB_RAW"]
	for (n = 1; n <= NR; n++) {
		s = L[n]; sub(/\r$/, "", s)
		if (n == 1 && substr(s, 1, length(bom)) == bom) s = substr(s, length(bom) + 1)
		q = substr(s, 1, 1)
		if (q == "\"" || q == "\047") {
			e = index(substr(s, 2), q)
			if (!e) continue
			k = substr(s, 2, e - 1); rest = substr(s, e + 2)
		} else {
			e = index(s, ":")
			if (e < 2) continue
			k = substr(s, 1, e - 1); rest = substr(s, e)
			sub(/[ \t]+$/, "", k)
		}
		if (k !~ /^[A-Za-z_][A-Za-z0-9_.-]*$/) continue
		sub(/^[ \t]+/, "", rest)
		if (substr(rest, 1, 1) != ":") continue
		v = substr(rest, 2)
		if (v != "" && v !~ /^[ \t]/) continue
		sub(/^[ \t]+/, "", v)
		while (v ~ /^[!&]/) sub(/^[^ \t]*[ \t]*/, "", v)
		c = substr(v, 1, 1)
		if (c == "\"" || c == "\047") {
			t = unquoted(substr(v, 2), c)
			while (!index(t, c) && n < NR) t = unquoted(L[++n], c)
		} else if (c == "[" || c == "{") {
			d = depth(v)
			while (d > 0 && n < NR) d += depth(L[++n])
		}
		if (length(k) <= 128) { print "\"" k "\"" > out; print k > raw }
	}
}'

mb_scan_yaml() {
	: >"$mb_w/scan"
	: >"$mb_w/scan.raw"
	MB_OUT=$mb_w/scan MB_RAW=$mb_w/scan.raw MB_BOM=$mu_bom awk "$mb_awk_yaml" <"$1"
}

# A place is a home, a project or the file system root: mb_base opens it,
# mb_disp names it, mb_phys is its physical path and mb_uid, unless -1, must
# own what is read.

mb_walknote() {
	printf '%s\n' "$1" >>"$mb_w/pnotes"
}

mb_refuse() {
	mb_skip "$1" "$2"
	mb_walknote "$2: $1"
}

# mb_lstat looks at path $1 of the place without following a link. It sets
# mb_p and mb_kind and returns 0, returns 1 when there is nothing, and 2 with
# mb_why when the path is refused.
mb_lstat() {
	mb_d=${mb_base:-/}
	mb_lrest=$1
	while :; do
		case $mb_lrest in
		*/*) ;;
		*) break ;;
		esac
		mb_seg=${mb_lrest%%/*}
		mb_lrest=${mb_lrest#*/}
		[ -x "$mb_d" ] || { mb_why=unreadable; return 2; }
		mb_d=${mb_d%/}/$mb_seg
		[ -h "$mb_d" ] && { mb_why=link; return 2; }
		[ -e "$mb_d" ] || return 1
		[ -d "$mb_d" ] || { mb_why=not-regular; return 2; }
	done
	[ -x "$mb_d" ] || { mb_why=unreadable; return 2; }
	mb_p=${mb_d%/}/$mb_lrest
	if [ -h "$mb_p" ]; then
		mb_kind=link
	elif [ ! -e "$mb_p" ]; then
		return 1
	elif [ -d "$mb_p" ]; then
		mb_kind=dir
	elif [ -f "$mb_p" ]; then
		mb_kind=file
	else
		mb_kind=other
	fi
}

# mb_stat sets mb_sino, mb_sperm, mb_suid and mb_ssize for path $1.
mb_stat() {
	mb_t=$(ls -lnid "$1" 2>/dev/null) || return 1
	read -r mb_sino mb_sperm mb_snl mb_suid mb_sgid mb_ssize mb_srest <<MUSTER_STAT
$mb_t
MUSTER_STAT
}

# mb_stat_meta also sets mb_mode and mb_mtime.
mb_stat_meta() {
	mb_stat "$1" || return 1
	mb_mrest=${mb_sperm#?}
	mb_mode=0
	for mb_t in 1 2 3; do
		mb_triad=${mb_mrest%"${mb_mrest#???}"}
		mb_mrest=${mb_mrest#???}
		mb_digit=0
		case $mb_triad in r??) mb_digit=4 ;; esac
		case $mb_triad in ?w?) mb_digit=$((mb_digit + 2)) ;; esac
		case $mb_triad in ??[xst]) mb_digit=$((mb_digit + 1)) ;; esac
		mb_mode=$mb_mode$mb_digit
	done
	mb_mtime=$(date -u -r "$1" '+%Y-%m-%dT%H:%M:%SZ')
}

# mb_read copies the regular file mb_p, at path $1 of the place and at most $3
# bytes long, into $2, after checking that it is the file mb_stat looked at.
mb_read() {
	case $1 in
	*/*) mb_rexp=$mb_phys/${1%/*} ;;
	*) mb_rexp=${mb_phys:-/} ;;
	esac
	(
		CDPATH= cd -P -- "${mb_p%/*}/" || exit 1
		mb_pwd=$(pwd -P)
		if [ "$mb_pwd" != "$mb_rexp" ]; then
			[ "$mu_os" = darwin ] &&
				[ "$(printf '%s' "$mb_pwd" | tr A-Z a-z)" = "$(printf '%s' "$mb_rexp" | tr A-Z a-z)" ] || exit 21
		fi
		mb_rn=./${mb_p##*/}
		[ -h "$mb_rn" ] && exit 22
		[ -f "$mb_rn" ] || exit 23
		[ -r "$mb_rn" ] || exit 1
		{
			mb_t=$(ls -lniLd /dev/fd/0) || exit 1
			read -r mb_fino mb_fperm mb_fnl mb_fuid mb_frest <<MUSTER_STAT
$mb_t
MUSTER_STAT
			case $mb_fperm in
			-*) ;;
			*) exit 23 ;;
			esac
			[ "$mb_fino" = "$mb_sino" ] || exit 21
			[ "$mb_uid" -lt 0 ] || [ "$mb_fuid" = "$mb_uid" ] || exit 24
			head -c $(($3 + 1)) >"$2" || exit 1
		} <"$mb_rn" || exit $?
	) 2>/dev/null
	case $? in
	0) ;;
	21) mb_why=changed && return 1 ;;
	22) mb_why=link && return 1 ;;
	23) mb_why=not-regular && return 1 ;;
	24) mb_why=foreign-owner && return 1 ;;
	*) mb_why=unreadable && return 1 ;;
	esac
	[ "$(wc -c <"$2")" -le "$3" ] || { mb_why=too-large && return 1; }
}

# mb_load reads the file at path $1 of the place into $2, at most $3 bytes,
# or sets mb_why.
mb_load() {
	mb_stat "$mb_p" || { mb_why=unreadable && return 1; }
	[ "$mb_kind" = file ] || { mb_why=not-regular && return 1; }
	[ "$mb_uid" -lt 0 ] || [ "$mb_suid" = "$mb_uid" ] || { mb_why=foreign-owner && return 1; }
	[ "$mb_ssize" -le "$3" ] || { mb_why=too-large && return 1; }
	mb_read "$1" "$2" "$3"
}

mb_link() {
	mb_t=$(readlink "$mb_p" && printf x)
	mb_t=${mb_t%x}
	mb_json "${mb_t%"$mu_nl"}"
	mb_target=$mb_j
	mb_json "$1"
	mb_link_line="{\"path\":$mb_j,\"target\":$mb_target}"
	mb_skip "$1" "link: not followed" || return 0
	mb_skbytes=$((mb_skbytes + ${#mb_link_line} + 1))
	printf '%s\n' "$mb_link_line" >>"$mb_w/links"
}

# mb_name_projects names the listed projects that were left out.
mb_name_projects() {
	mb_npn=0
	while IFS= read -r mb_pdir <&9; do
		[ "$mb_npn" -lt "$mu_max_named_projects" ] || break
		mb_clean "$mb_pdir"
		case $mb_seen in
		*"$mu_nl$mb_c$mu_nl"*) continue ;;
		esac
		mb_json "$mb_pdir"
		[ ${#mb_j} -le "$mu_max_named_path" ] || continue
		mb_seen=$mb_seen$mb_c$mu_nl
		mb_npn=$((mb_npn + 1))
		mb_skip "$mb_pdir" project-left-out
	done 9<"$mb_w/unread"
}

# mb_state_projects adds the projects named in the state file $1.
mb_state_projects() {
	mb_scan_json "$mb_w/raw" projects
	mb_np=0
	mb_nleft=0
	mb_least=
	mb_uniq=$mu_nl
	: >"$mb_w/leftout"
	while IFS= read -r mb_pl <&6; do
		if [ "$mb_pl" = "!newline" ]; then
			mb_note "bad-path: a project name with a line break in $1"
			continue
		fi
		mb_pp=$(printf "$mb_pl" && printf x)
		mb_pp=${mb_pp%x}
		case $mb_pp in
		/*) ;;
		*) continue ;;
		esac
		mb_clean "$mb_pp"
		[ "$mb_c" = "$mb_pp" ] || continue
		case $mb_uniq in
		*"$mu_nl$mb_pp$mu_nl"*) continue ;;
		esac
		if [ "$mb_np" -ge "$mu_max_projects" ]; then
			printf '%s\n' "$mb_pp" >>"$mb_w/leftout"
			mb_nleft=$((mb_nleft + 1))
			[ "$mb_nleft" -lt "$mu_max_cut" ] && continue
			mb_least='at least '
			break
		fi
		mb_uniq=$mb_uniq$mb_pp$mu_nl
		mb_np=$((mb_np + 1))
		printf '%s\n' "$mb_pp" >>"$mb_w/projects"
	done 6<"$mb_w/scan"
	if [ -s "$mb_w/leftout" ]; then
		mb_t=$(($(sort -u "$mb_w/leftout" | wc -l)))
		mb_note "too-many projects in $1: only the first $mb_np were read; left out: $mb_least$mb_t"
		cat "$mb_w/leftout" >>"$mb_w/unread"
	fi
}

# mb_user_fields sets mb_t to the user and project members of a file entry.
mb_user_fields() {
	mb_fields=
	if [ -n "$mb_user" ]; then
		mb_json "$mb_user"
		mb_fields="\"user\":$mb_j,"
	fi
	if [ -n "$mb_project" ]; then
		mb_json "$mb_project"
		mb_fields="$mb_fields\"project\":$mb_j,"
	fi
}

# mb_rule_key sets mb_rtool and mb_rkey to the tool and place that the file at
# path $1 of the place counts for. A file that can declare servers has none.
mb_rule_key() {
	mb_rtool=
	case $mb_fkind in
	claude-code/instructions | cursor/rules | copilot/instructions | codex/instructions | gemini/instructions | \
		windsurf/rules | cline/rules | roo/rules | continue/rules | goose/hints | zed/instructions | jetbrains/rules)
		mb_rtool=${mb_fkind%/*}
		;;
	esac
	if [ "$mb_fkind" = copilot/instructions ]; then
		case $mb_disp$1 in */.github/agents/*) mb_rtool= ;; esac
	fi
	mb_rkey=$mb_aroot$mu_tab$mb_rtool$mu_tab$mb_disp
}

# mb_stopped succeeds if files like $1 are no longer looked for: their tool and
# place are past the limit, and enough files were left out.
mb_stopped() {
	mb_rule_key "$1"
	case $mb_stops in
	*"$mu_nl$mb_rkey$mu_nl"*) [ -n "$mb_rtool" ] ;;
	*) return 1 ;;
	esac
}

# mb_file takes the file at path $1 of the place, if it may be copied, for the
# allowlist entry in mb_fkind, mb_fscope, mb_ffmt, mb_fsize and mb_fread.
mb_file() {
	mb_shown=$mb_disp$1
	mb_lstat "$1"
	case $? in
	1) return ;;
	2)
		mb_refuse "$mb_shown" "$mb_why"
		return
		;;
	esac
	# A folder that is a project of its own is reached from the one above too.
	case $mb_taken in
	*"$mu_nl$mb_shown$mu_nl"*) return ;;
	esac
	mb_taken=$mb_taken$mb_shown$mu_nl
	if [ ${#mb_shown} -gt "$mu_max_path" ]; then
		mb_skip "$mb_shown" path-too-long
		return
	fi
	if [ "$mb_kind" = link ]; then
		mb_link "$mb_shown"
		return
	fi
	if [ "$mb_fread" = metadata ]; then
		mb_credential "$1"
		return
	fi
	mb_rule_key "$1"
	[ "$mb_kind" = file ] || mb_rtool=
	if [ -n "$mb_rtool" ]; then
		if [ "$(grep -c -x -F -e "$mb_rkey" "$mb_w/rkept")" -ge "$mu_max_rule_files" ]; then
			printf '%s\n' "$mb_rkey" >>"$mb_w/rcut"
			mb_ncut=$((mb_ncut + 1))
			[ "$mb_ncut" -lt "$mu_max_cut" ] || mb_stops=$mb_stops$mb_rkey$mu_nl
			mb_name_cut
			return
		fi
	fi
	if [ "$mb_nfiles" -ge "$mu_max_files" ]; then
		mb_full=1
		mb_note "the bundle holds at most $mu_max_files files; the rest were not read"
		return
	fi
	mb_say "reading $mb_shown"
	mb_load "$1" "$mb_w/raw" "$mu_max_file" || {
		: >"$mb_w/raw"
		mb_refuse "$mb_shown" "$mb_why"
		return
	}
	if [ "$mb_fkind" = claude-code/state ] && [ "$1" = .claude.json ] && mu_text_ok "$mb_w/raw"; then
		mb_state_projects "$mb_shown"
	fi
	mu_redact_file "$mb_w/raw" || {
		: >"$mb_w/raw"
		case $mu_why in
		"not UTF-8 text") mb_skip "$mb_shown" not-text ;;
		*) mb_skip "$mb_shown" redaction-unstable ;;
		esac
		return
	}
	: >"$mb_w/raw"
	mb_nfiles=$((mb_nfiles + 1))
	mb_copy=$mb_w/content/$(printf '%06d' "$mb_nfiles")
	printf '%s' "$mu_t" >"$mb_copy"
	mb_truncated=
	if [ "$mb_fsize" = instructions ] && [ "$(wc -c <"$mb_copy")" -gt "$mu_instruction_bytes" ]; then
		head -c "$mu_instruction_bytes" "$mb_copy" >"$mb_w/cut"
		mb_lines=$(wc -l <"$mb_w/cut")
		if [ $mb_lines -gt 0 ]; then
			head -n $mb_lines "$mb_w/cut" >"$mb_copy"
		else
			cat "$mb_w/cut" >"$mb_copy"
		fi
		mb_truncated=',"truncated":true'
	fi
	# A placeholder can be longer than the secret it stands for.
	mb_len=$(($(wc -c <"$mb_copy")))
	if [ "$mb_len" -gt "$mu_max_member" ]; then
		rm -f "$mb_copy"
		mb_nfiles=$((mb_nfiles - 1))
		mb_skip "$mb_shown" too-large
		return
	fi
	mb_stat_meta "$mb_p"
	mb_user_fields
	mb_sib=
	case $mb_fkind in
	*skill)
		case $1 in
		SKILL.md) mb_skill . ;;
		*/SKILL.md) mb_skill "${1%/*}" ;;
		esac
		;;
	esac
	mb_json "$mb_shown"
	mb_line=$(printf '{"n":%s,"path":%s,"kind":"%s","scope":"%s",%s"sha256":"%s","size":%s,"orig_size":%s,"mode":"%s","uid":%s,"mtime":"%s"%s' \
		"$mb_nfiles" "$mb_j" "$mb_fkind" "$mb_fscope" "$mb_fields" "$(mu_sha <"$mb_copy")" \
		"$mb_len" "$mb_ssize" "$mb_mode" "$mb_suid" "$mb_mtime" "$mb_truncated")
	mb_room "$mb_len" $((${#mb_line} + 2)) || {
		rm -f "$mb_copy"
		mb_nfiles=$((mb_nfiles - 1))
		return
	}
	printf '%s%s}\n' "$mb_line" "$mb_sib" >>"$mb_w/files"
	[ -z "$mb_rtool" ] || printf '%s\n' "$mb_rkey" >>"$mb_w/rkept"
}

# mb_name_cut names the rule file left out while there is room; after that the
# rest are only counted, as is a path too long to repeat.
mb_name_cut() {
	[ "$mb_namesfull" = 0 ] || return 0
	mb_json "$mb_shown"
	[ ${#mb_j} -le "$mu_max_named_path" ] || return 0
	if [ "$mb_nnamed" -ge "$mu_max_named" ] || [ $((mb_nbytes + ${#mb_j} + 1)) -gt "$mu_max_named_bytes" ]; then
		mb_namesfull=1
		return 0
	fi
	mb_nnamed=$((mb_nnamed + 1))
	mb_nbytes=$((mb_nbytes + ${#mb_j} + 1))
	mb_skip "$mb_shown" rule-file-limit
}

# mb_notes_text writes notes.txt: what was skipped, then the notes, each on a
# line of its own. Too long for a bundle, the list of skipped files is cut first.
mb_notes_text() {
	printf 'Collected by muster %s\n' "$mu_catalog_version" >"$mb_w/notestext"
	# A carriage return in a name must not pass for the end of a line.
	tr '\r' '?' <"$mb_w/skiptext" >"$mb_w/nskip"
	awk '!s[$0]++ { print "note " $0 }' "$mb_w/notes" | tr '\r' '?' >"$mb_w/nnote"
	awk -v max="$mu_max_notes" -v head=$(($(wc -c <"$mb_w/notestext"))) '
		function fit(l, n, i) {
			for (i = 1; i <= n; i++) {
				if (length(l[i]) + 1 > room) {
					left += n - i + 1
					return i - 1
				}
				room -= length(l[i]) + 1
			}
			return n
		}
		{ size += length($0) + 1 }
		FILENAME == ARGV[1] { sk[++ns] = $0; next }
		{ no[++nn] = $0 }
		END {
			ks = ns
			kn = nn
			if (head + size > max) {
				room = max - head - 100
				kn = fit(no, nn)
				ks = fit(sk, ns)
			}
			for (i = 1; i <= ks; i++) print sk[i]
			for (i = 1; i <= kn; i++) print no[i]
			if (left) printf "note too-many lines for notes.txt: %d are not listed\n", left
		}' "$mb_w/nskip" "$mb_w/nnote" >>"$mb_w/notestext"
}

# mb_rule_notes counts what was left out, ahead of the other notes.
mb_rule_notes() {
	printf '%s' "$mb_stops" >"$mb_w/rstops"
	awk -v max="$mu_max_rule_files" '
		FILENAME == ARGV[1] { least[$0] = "at least "; next }
		!($0 in n) { k[++c] = $0 }
		{ n[$0]++ }
		END {
			for (i = 1; i <= c; i++) {
				t = k[i]
				sub(/^[^\t]*\t/, "", t)
				tool = t
				sub(/\t.*/, "", tool)
				sub(/^[^\t]*\t/, "", t)
				sub(/\/$/, "", t)
				if (t == "") t = "/"
				printf "too-many rule or instruction files of %s under %s: only the first %d were read; left out: %s%d\n", tool, t, max, least[k[i]], n[k[i]]
			}
		}' "$mb_w/rstops" "$mb_w/rcut" >"$mb_w/rnotes"
	[ "$(($(wc -l <"$mb_w/rcut")))" -le "$mb_nnamed" ] ||
		printf 'too-many rule or instruction files were left out to name: only %s of them are named\n' "$mb_nnamed" >>"$mb_w/rnotes"
	[ "$mb_unlisted" -eq 0 ] ||
		printf 'too-many skipped paths to list: %s more are counted here and not listed\n' "$mb_unlisted" >>"$mb_w/rnotes"
	cat "$mb_w/notes" >>"$mb_w/rnotes"
	cat "$mb_w/rnotes" >"$mb_w/notes"
}

# mb_room spends the bundle's budgets on a file of $1 bytes and an entry of $2,
# and stops the reading when one is spent.
mb_room() {
	if [ $((mb_cbytes + $1)) -gt "$mu_max_content" ]; then
		mb_note "the bundle holds at most $mu_max_content bytes of files; the rest were not read"
	elif [ $((mb_fbytes + $2)) -gt "$mu_max_file_bytes" ]; then
		mb_note "the bundle holds at most $mu_max_file_bytes bytes of file entries; the rest were not read"
	else
		mb_cbytes=$((mb_cbytes + $1))
		mb_fbytes=$((mb_fbytes + $2))
		return 0
	fi
	mb_full=1
	return 1
}

# mb_skill sets mb_sib to the manifest members that name the files beside the
# SKILL.md in folder $1 of the place, level by level. Nothing is opened.
mb_skill() {
	mb_sroot=${mb_base:-/}
	if [ "$1" != . ]; then
		mb_lstat "$1" && [ "$mb_kind" = dir ] || {
			mb_sib=',"siblings_cut":true'
			return
		}
		mb_sroot=$mb_p
	fi
	mb_snames=
	mb_scut=
	mb_sn=0
	mb_sdepth=0
	mb_sfull=0
	printf '\n' >"$mb_w/slevel"
	while [ -s "$mb_w/slevel" ] && [ $mb_sfull = 0 ]; do
		: >"$mb_w/snext"
		while IFS= read -r mb_sdir <&8; do
			[ $mb_sfull = 0 ] || break
			mb_skill_dir "$mb_sdir"
		done 8<"$mb_w/slevel"
		cat "$mb_w/snext" >"$mb_w/slevel"
		mb_sdepth=$((mb_sdepth + 1))
	done
	[ -z "$mb_snames" ] || mb_sib=",\"siblings\":[$mb_snames]"
	[ -z "$mb_scut" ] || mb_sib="$mb_sib,\"siblings_cut\":true"
}

# mb_skill_dir lists folder $1 of the skill folder, "" for the folder itself.
mb_skill_dir() {
	mb_sa=${mb_sroot%/}${1:+/$1}
	if [ ! -r "${mb_sa:-/}" ] || [ ! -x "${mb_sa:-/}" ]; then
		mb_scut=1
		return
	fi
	: >"$mb_w/snames"
	set +f
	for mb_e in "$mb_sa"/* "$mb_sa"/.*; do
		set -f
		mb_name=${mb_e##*/}
		case $mb_name in
		. | ..) continue ;;
		esac
		[ -e "$mb_e" ] || [ -h "$mb_e" ] || continue
		case $mb_name in
		*"$mu_nl"*)
			mb_scut=1
			continue
			;;
		esac
		printf '%s\n' "$mb_name" >>"$mb_w/snames"
	done
	set -f
	sort "$mb_w/snames" >"$mb_w/ssorted"
	if [ "$(wc -l <"$mb_w/ssorted")" -gt "$mu_max_entries" ]; then
		mb_scut=1
		head -n "$mu_max_entries" "$mb_w/ssorted" >"$mb_w/snames"
		cat "$mb_w/snames" >"$mb_w/ssorted"
	fi
	while IFS= read -r mb_name <&5; do
		mb_sr=${1:+$1/}$mb_name
		[ "$mb_sr" != SKILL.md ] || continue
		mb_e=$mb_sa/$mb_name
		if [ -h "$mb_e" ] || [ ! -f "$mb_e" ]; then
			if [ ! -h "$mb_e" ] && [ -d "$mb_e" ] && [ "$mb_sdepth" -lt 2 ]; then
				printf '%s\n' "$mb_sr" >>"$mb_w/snext"
				continue
			fi
			mb_sr=$mb_sr/
		fi
		# A name that cannot be written as it is, or looks like a secret, is left out.
		printf '%s' "$mb_sr" >"$mb_w/sname"
		if [ ${#mb_sr} -gt 255 ] || ! mu_text_ok "$mb_w/sname" || printf '%s\n' "$mb_sr" | grep -aEq -e "$mu_any"; then
			mb_scut=1
			continue
		fi
		if [ $mb_sn -ge 100 ]; then
			mb_scut=1
			mb_sfull=1
			break
		fi
		mb_json "$mb_sr"
		if [ $((mb_sbytes + ${#mb_j} + 1)) -gt "$mu_max_sibling_bytes" ]; then
			mb_scut=1
			mb_sfull=1
			break
		fi
		mb_sbytes=$((mb_sbytes + ${#mb_j} + 1))
		mb_sn=$((mb_sn + 1))
		mb_snames=$mb_snames${mb_snames:+,}$mb_j
	done 5<"$mb_w/ssorted"
}

# mb_credential records a credential file: its metadata and the names of its
# keys, never a value.
mb_credential() {
	mb_stat_meta "$mb_p" || {
		mb_refuse "$mb_shown" unreadable
		return
	}
	mb_cmeta="\"mode\":\"$mb_mode\",\"uid\":$mb_suid,\"size\":$mb_ssize,\"mtime\":\"$mb_mtime\""
	mb_jkeys=
	case $mb_ffmt in
	json | json5 | env | yaml)
		mb_cmax=1048576
		[ "$mu_max_file" -lt $mb_cmax ] && mb_cmax=$mu_max_file
		if ! mb_load "$1" "$mb_w/raw" $mb_cmax; then
			mb_walknote "$mb_why: $mb_shown"
		elif mu_text_ok "$mb_w/raw"; then
			case $mb_ffmt in
			env) mb_scan_env "$mb_w/raw" ;;
			yaml) mb_scan_yaml "$mb_w/raw" ;;
			*) mb_scan_json "$mb_w/raw" keys ;;
			esac
			mb_keys
		fi
		: >"$mb_w/raw"
		;;
	esac
	mb_json "$mb_shown"
	mb_line="{\"path\":$mb_j,$mb_cmeta$mb_jkeys}"
	if [ $((mb_fbytes + ${#mb_line} + 1)) -le "$mu_max_file_bytes" ]; then
		mb_fbytes=$((mb_fbytes + ${#mb_line} + 1))
		printf '%s\n' "$mb_line" >>"$mb_w/creds"
		mb_ncred=$((mb_ncred + 1))
	else
		mb_note "the bundle holds at most $mu_max_file_bytes bytes of file entries; not every credential file is listed"
	fi
	mb_skip "$mb_shown" "credential-file: metadata only"
}

# mb_keys sets mb_jkeys from the last scan, leaving out names that look like
# secrets themselves.
mb_keys() {
	grep -aEn -e "$mu_any" "$mb_w/scan.raw" | cut -d: -f1 >"$mb_w/drop"
	MB_DROP=$mb_w/drop awk 'BEGIN { d = ENVIRON["MB_DROP"]; while ((getline l < d) > 0) drop[l] = 1 }
		!(FNR in drop)' <"$mb_w/scan" >"$mb_w/keys"
	: >"$mb_w/scan.raw"
	if [ "$(wc -l <"$mb_w/keys")" -gt "$mu_max_keys" ]; then
		mb_note "too-many keys in $mb_shown: only the first $mu_max_keys are listed"
	fi
	mb_t=$(head -n "$mu_max_keys" "$mb_w/keys" | tr '\n' ,)
	[ -n "$mb_t" ] && mb_jkeys=",\"json_keys\":[${mb_t%,}]"
}

# mb_glob adds to the next list the entries of directory $1 whose names match
# $2; more segments, $3, mean that only directories do. With $4 set, the
# search passes over node_modules and homes.
mb_glob() {
	mb_gname=${1:-.}
	mb_a=${mb_base:-/}
	if [ -n "$1" ]; then
		mb_lstat "$1"
		case $? in
		1) return ;;
		2)
			mb_walknote "$mb_why: $mb_disp$1"
			return
			;;
		esac
		if [ "$mb_kind" != dir ]; then
			mb_walknote "not-regular: $mb_disp$1"
			return
		fi
		mb_a=$mb_p
	fi
	if [ ! -r "$mb_a" ]; then
		mb_walknote "unreadable: $mb_disp$mb_gname"
		return
	fi
	: >"$mb_w/names"
	set +f
	for mb_e in "${mb_a%/}"/* "${mb_a%/}"/.*; do
		set -f
		mb_name=${mb_e##*/}
		case $mb_name in
		. | ..) continue ;;
		esac
		if [ -x "$mb_a" ]; then
			[ -e "$mb_e" ] || [ -h "$mb_e" ] || continue
		fi
		case $mb_name in
		*"$mu_nl"*)
			mb_walknote "bad-path: $mb_disp$mb_gname"
			continue
			;;
		esac
		printf '%s\n' "$mb_name" >>"$mb_w/names"
	done
	set -f
	sort "$mb_w/names" >"$mb_w/sorted"
	if [ "$(wc -l <"$mb_w/sorted")" -gt "$mu_max_entries" ]; then
		mb_walknote "too-many: $mb_disp$mb_gname"
		head -n "$mu_max_entries" "$mb_w/sorted" >"$mb_w/names"
		cat "$mb_w/names" >"$mb_w/sorted"
	fi
	while IFS= read -r mb_name <&5; do
		if [ ! -x "$mb_a" ]; then
			mb_walknote "unreadable: $mb_disp${1:+$1/}$mb_name"
			continue
		fi
		case $mb_name in
		$2) ;;
		*) continue ;;
		esac
		mb_e=${mb_a%/}/$mb_name
		mb_isdir=0
		[ -d "$mb_e" ] && [ ! -h "$mb_e" ] && mb_isdir=1
		if [ -n "$3" ]; then
			[ $mb_isdir = 1 ] || continue
			if [ "$4" = 1 ]; then
				[ "$mb_name" != node_modules ] || continue
				mb_is_home "$mb_e" && continue
			fi
		else
			[ $mb_isdir = 0 ] || continue
		fi
		printf '%s\n' "${1:+$1/}$mb_name" >>"$mb_w/next"
	done 5<"$mb_w/sorted"
}

# mb_expand lists the paths of the place that allowlist path $1 names.
mb_expand() {
	mb_erest=$1
	mb_capped=0
	mb_lead=1
	printf '\n' >"$mb_w/list"
	while [ -n "$mb_erest" ]; do
		case $mb_erest in
		*/*)
			mb_eseg=${mb_erest%%/*}
			mb_erest=${mb_erest#*/}
			;;
		*)
			mb_eseg=$mb_erest
			mb_erest=
			;;
		esac
		[ "$mb_eseg" = '*' ] || mb_lead=0
		: >"$mb_w/next"
		while IFS= read -r mb_cur <&4; do
			case $mb_eseg in
			*\**) mb_glob "$mb_cur" "$mb_eseg" "$mb_erest" "$mb_lead" ;;
			*) printf '%s\n' "${mb_cur:+$mb_cur/}$mb_eseg" >>"$mb_w/next" ;;
			esac
		done 4<"$mb_w/list"
		if [ "$(wc -l <"$mb_w/next")" -gt "$mu_max_matches" ]; then
			head -n "$mu_max_matches" "$mb_w/next" >"$mb_w/list"
			mb_capped=1
		else
			cat "$mb_w/next" >"$mb_w/list"
		fi
	done
}

# mb_entry handles allowlist path $1 in the place.
mb_entry() {
	# A leading "*" marks an entry that looks for nested folders.
	case $1 in
	'*/'*) [ $mb_nested = 1 ] || return ;;
	*) [ $mb_nested = 0 ] || return ;;
	esac
	mb_stopped "$1" && return
	mb_expand "$1"
	if [ $mb_capped = 1 ]; then
		mb_t=${mb_disp%/}
		mb_note "too-many matches of $1: only the first $mu_max_matches under ${mb_t:-/} were read"
	fi
	while IFS= read -r mb_rel <&7; do
		[ $mb_full = 0 ] || return
		mb_stopped "$1" && return
		mb_file "$mb_rel"
	done 7<"$mb_w/list"
}

# mb_place reads every allowlist entry of root $1 in the place.
mb_place() {
	: >"$mb_w/pnotes"
	while IFS="$mu_tab" read -r mb_aos mb_aroot mb_apath mb_fkind mb_fscope mb_ffmt mb_fsize mb_fread <&3; do
		case ,$mb_aos, in
		*",$mu_os,"*) ;;
		*) continue ;;
		esac
		[ "$mb_aroot" = "$1" ] || continue
		if [ "$1" = fixed ]; then
			mb_apath=${mb_apath#/}
		fi
		mb_entry "$mb_apath"
		[ "$1" = fixed ] && mb_flush_notes
	done 3<<MUSTER_ENTRIES
$(mu_allow)
MUSTER_ENTRIES
}

mb_flush_notes() {
	cat "$mb_w/pnotes" >>"$mb_w/notes"
	: >"$mb_w/pnotes"
}

# mb_open sets mb_base and mb_phys for the place at directory $1.
mb_open() {
	mb_base=$1
	while :; do
		case $mb_base in
		?*/) mb_base=${mb_base%/} ;;
		*) break ;;
		esac
	done
	[ "$mb_base" = / ] && mb_base=
	mb_phys=$(CDPATH= cd -P -- "$1" 2>/dev/null && pwd -P)
	[ "$mb_phys" = / ] && mb_phys=
}

# mb_is_home succeeds if directory $1 is a user's home.
mb_is_home() {
	mb_krest=$mb_known
	while [ -n "$mb_krest" ]; do
		mb_kh=${mb_krest%%"$mu_nl"*}
		mb_krest=${mb_krest#*"$mu_nl"}
		case $mb_kh in -*) mb_kh=./$mb_kh ;; esac
		[ -n "$mb_kh" ] && [ "$1" -ef "$mb_kh" ] && return 0
	done
	return 1
}

# mb_elsewhere succeeds if the folder at $1, its links resolved, lies in a
# user's home other than $2.
mb_elsewhere() {
	mb_ea=$(CDPATH= cd -P -- "$1" 2>/dev/null && pwd -P) || return 1
	while :; do
		case $mb_ea in
		"" | /) return 1 ;;
		esac
		[ "$mb_ea" -ef "$2" ] && return 1
		mb_is_home "$mb_ea" && return 0
		mb_ea=${mb_ea%/*}
	done
}

# mb_project_place reads the project at $1, named by user $2, whose files
# user id $3 must own. $4 is the home whose state file named it, if one did.
# A project is read once, however often it is named.
mb_project_place() {
	[ -n "$1" ] || return
	mb_hp=$1
	case $mb_hp in -*) mb_hp=./$mb_hp ;; esac
	# Refused before it counts as read: the home it lies in may name it too.
	if [ -n "${4:-}" ] && [ ! -h "$mb_hp" ] && [ -d "$mb_hp" ] && [ -r "$mb_hp" ] && mb_elsewhere "$mb_hp" "$4"; then
		mb_skip "$1" other-home
		return
	fi
	mb_clean "$1"
	case $mb_seen in
	*"$mu_nl$mb_c$mu_nl"*) return ;;
	esac
	mb_seen=$mb_seen$mb_c$mu_nl
	if [ -h "$mb_hp" ] || { [ -e "$mb_hp" ] && { [ ! -d "$mb_hp" ] || [ ! -r "$mb_hp" ]; }; }; then
		mb_skip "$1" project-unreadable
		return
	fi
	if [ ! -e "$mb_hp" ]; then
		# Nothing there is silent; a way there that is closed is not.
		mb_a=$mb_hp
		while :; do
			case $mb_a in
			*/*) mb_a=${mb_a%/*} ;;
			*) mb_a=. ;;
			esac
			[ -n "$mb_a" ] || mb_a=/
			case $mb_a in . | /) break ;; esac
			[ -e "$mb_a" ] && break
		done
		if [ -e "$mb_a" ] && { [ ! -d "$mb_a" ] || [ ! -x "$mb_a" ]; }; then
			mb_skip "$1" project-unreadable
		fi
		return
	fi
	mb_open "$mb_hp"
	mb_project=${1%/}
	mb_disp=$mb_project/
	mb_user=$2
	mb_uid=$3
	mb_place project
	mb_flush_notes
	# Nested folders are searched for later, and never in a home.
	mb_is_home "$mb_hp" || printf '%s\n%s\n%s\n' "$3" "$2" "$1" >>"$mb_w/nested"
}

# mb_nested_place searches the folders below the project at $1, once every
# project has had its own files read. $2 and $3 are as in mb_project_place.
mb_nested_place() {
	mb_hp=$1
	case $mb_hp in -*) mb_hp=./$mb_hp ;; esac
	if [ -h "$mb_hp" ] || [ ! -d "$mb_hp" ] || [ ! -r "$mb_hp" ]; then
		mb_skip "$1" project-unreadable
		return
	fi
	mb_open "$mb_hp"
	mb_project=${1%/}
	mb_disp=$mb_project/
	mb_user=$2
	mb_uid=$3
	mb_place project
	mb_flush_notes
}

# mb_home reads the home at $1 and queues the projects its state file names.
mb_home() {
	mb_h=$1
	while :; do
		case $mb_h in
		?*/) mb_h=${mb_h%/} ;;
		*) break ;;
		esac
	done
	case $mb_h in
	/) mb_user=/ ;;
	"") mb_user=. ;;
	*) mb_user=${mb_h##*/} ;;
	esac
	mb_hp=$1
	case $mb_hp in -*) mb_hp=./$mb_hp ;; esac
	if [ -h "$mb_hp" ] || [ ! -d "$mb_hp" ] || [ ! -r "$mb_hp" ]; then
		mb_skip "~$mb_user" home-unreadable
		return
	fi
	mb_uid=$mb_myuid
	if [ "$mb_root" = 1 ]; then
		mb_stat "${mb_hp%/}/." || {
			mb_skip "~$mb_user" home-unreadable
			return
		}
		mb_uid=$mb_suid
	fi
	mb_open "$mb_hp"
	mb_json "$mb_user"
	printf '%s\n' "$mb_j" >>"$mb_w/users"
	mb_project=
	mb_disp="~$mb_user/"
	: >"$mb_w/projects"
	mb_place home
	mb_flush_notes
	while IFS= read -r mb_pdir <&8; do
		printf '%s\n%s\n%s\n%s\n' "$mb_uid" "$mb_user" "$mb_hp" "$mb_pdir" >>"$mb_w/queued"
	done 8<"$mb_w/projects"
}

# mb_flag_projects writes the first distinct --projects to the flagged list.
mb_flag_projects() {
	mb_fseen=$mu_nl
	mb_nflag=0
	mb_nleft=0
	: >"$mb_w/flagged"
	mb_cr=$(printf '\r')
	while IFS= read -r mb_pdir <&9; do
		[ -n "$mb_pdir" ] || continue
		case $mb_pdir in
		*"$mb_cr"*)
			mb_note "bad-path: a project name with a line break in --projects"
			continue
			;;
		esac
		mb_clean "$mb_pdir"
		case $mb_fseen in
		*"$mu_nl$mb_c$mu_nl"*) continue ;;
		esac
		mb_fseen=$mb_fseen$mb_c$mu_nl
		if [ "$mb_nflag" -ge "$mu_max_projects" ]; then
			mb_nleft=$((mb_nleft + 1))
			continue
		fi
		mb_nflag=$((mb_nflag + 1))
		printf '%s\n' "$mb_pdir" >>"$mb_w/flagged"
	done 9<<MUSTER_PROJECTS
$mb_projects
MUSTER_PROJECTS
	[ "$mb_nleft" -eq 0 ] || mb_note "too-many projects in --projects: only the first $mu_max_projects were read; left out: $mb_nleft"
}

# mb_fixed reads the fixed paths: managed settings and system services.
mb_fixed() {
	mb_base=
	mb_phys=
	mb_disp=/
	mb_user=
	mb_project=
	mb_uid=-1
	: >"$mb_w/pnotes"
	mb_place fixed
}

# mb_join prints the lines of file $1 joined by commas.
mb_join() {
	mb_sep=
	while IFS= read -r mb_jl; do
		printf '%s%s' "$mb_sep" "$mb_jl"
		mb_sep=,
	done <"$1"
}

mb_manifest() {
	mb_hostname=$(uname -n)
	mb_machine=
	if [ "$mu_os" = linux ] && [ "$(uname -s)" = Linux ] &&
		[ -f /etc/machine-id ] && [ ! -h /etc/machine-id ] && [ -r /etc/machine-id ] &&
		[ "$(wc -c </etc/machine-id)" -le 256 ]; then
		mb_machine=$(tr -d '\000' </etc/machine-id)
		case $mb_machine in
		*[!0123456789abcdef]*) mb_machine= ;;
		esac
		[ ${#mb_machine} -eq 32 ] || mb_machine=
	fi
	mb_hos=$mu_os
	case $(uname -s) in
	Darwin | Linux) ;;
	*) mb_hos=other ;;
	esac
	mb_arch=$(uname -m)
	case $mb_arch in
	x86_64 | amd64) mb_arch=amd64 ;;
	aarch64 | arm64) mb_arch=arm64 ;;
	i?86) mb_arch=386 ;;
	arm*) mb_arch=arm ;;
	esac
	if [ "$mb_root" = 1 ]; then
		mb_ranas=root
	else
		mb_clean "${HOME:-}"
		mb_ranas=${mb_c##*/}
		[ -n "${HOME:-}" ] || mb_ranas=
	fi
	printf '{"schema":"%s","tenant":"%s","bundle_kind":"host",' "$mu_schema" "$mb_tenant"
	printf '"collector":{"kind":"script-sh","version":"%s","catalog":"%s","redaction":"textual/%s"},' \
		"$mu_catalog_version" "$mu_catalog_version" "$mu_rules_version"
	mb_json "$mb_hostname"
	printf '"collection_key_id":"%s","collected_at":"%s","host":{"hostname":%s,' "$mb_key_id" "$mb_at" "$mb_j"
	if [ -n "$mb_machine" ]; then
		printf '"machine_id":"%s","machine_id_present":true,' "$mb_machine"
	else
		printf '"machine_id_present":false,'
	fi
	mb_json "$mb_arch"
	printf '"os":"%s","arch":%s' "$mb_hos" "$mb_j"
	if [ -s "$mb_w/users" ]; then
		printf ',"users":['
		mb_join "$mb_w/users"
		printf ']'
	fi
	if [ -n "$mb_ranas" ]; then
		mb_json "$mb_ranas"
		printf ',"ran_as":%s' "$mb_j"
	fi
	printf '},"limits":{"max_file":%s,"max_files":%s,"max_depth":12},"files":[' "$mu_max_file" "$mu_max_files"
	mb_join "$mb_w/files"
	printf ']'
	if [ -s "$mb_w/links" ]; then
		printf ',"links":['
		mb_join "$mb_w/links"
		printf ']'
	fi
	printf ',"skipped":['
	mb_join "$mb_w/skipped"
	printf ']'
	if [ -s "$mb_w/creds" ]; then
		printf ',"credential_files":['
		mb_join "$mb_w/creds"
		printf ']'
	fi
	printf '}\n'
}

mb_zero() {
	[ "$1" -eq 0 ] || head -c "$1" /dev/zero
}

# mb_member prints the tar member named $1 holding file $2, and adds its
# length to the file of lengths.
mb_member() {
	mb_size=$(($(wc -c <"$2")))
	mb_pad=$(((512 - mb_size % 512) % 512))
	{
		printf '%s' "$1"
		mb_zero $((100 - ${#1}))
		printf '0000400\0000000000\0000000000\000%011o\000%011o\000' "$mb_size" "$mb_epoch"
	} >"$mb_w/h1"
	{
		printf 0
		mb_zero 100
		printf 'ustar\00000'
		mb_zero 64
		printf '0000000\0000000000\000'
		mb_zero 167
	} >"$mb_w/h2"
	mb_check=$(cat "$mb_w/h1" "$mb_w/h2" | od -An -tu1 -v |
		awk '{ for (i = 1; i <= NF; i++) s += $i } END { printf "%06o", s + 256 }')
	cat "$mb_w/h1"
	printf '%s\000 ' "$mb_check"
	cat "$mb_w/h2" "$2"
	mb_zero $mb_pad
	echo $((512 + mb_size + mb_pad)) >>"$mb_w/lengths"
}

mb_tar() {
	mb_member bundle.json "$mb_w/manifest"
	mb_member notes.txt "$mb_w/notestext"
	mb_i=1
	while [ $mb_i -le $mb_nfiles ]; do
		mb_t=$(printf '%06d' $mb_i)
		mb_member "files/$mb_t" "$mb_w/content/$mb_t"
		mb_i=$((mb_i + 1))
	done
	mb_zero 1024
}

# mb_save writes the archive and its digest, and never over another file.
# mb_packs_too_well succeeds if import would refuse the gzip of file $1: past
# 1 MiB it takes at most 100 bytes for each byte read, at every point of the
# file, so growing lengths of it are tried, with a margin.
mb_packs_too_well() {
	mb_zs=$(($(wc -c <"$1")))
	[ "$mb_zs" -gt 1048576 ] || return 1
	mb_zp=1048576
	while :; do
		mb_zc=$(($(head -c "$mb_zp" "$1" | gzip -n -9 -c | wc -c)))
		mb_zn=$((mb_zp + mb_zp / 4))
		[ "$mb_zn" -le "$mb_zs" ] || mb_zn=$mb_zs
		[ "$mb_zn" -le $((mb_zc * 80)) ] || return 0
		[ "$mb_zp" -lt "$mb_zs" ] || return 1
		mb_zp=$mb_zn
	done
}

# mb_store writes file $1 as a gzip stream that does not compress it: stored
# blocks, then the checksum and length that gzip gives the same bytes.
mb_store() {
	mb_zl=$(($(wc -c <"$1")))
	mb_zk=0
	printf '\037\213\010\000\000\000\000\000\000\003'
	while :; do
		mb_zn=65535
		mb_zf=0
		if [ "$mb_zl" -le 65535 ]; then
			mb_zn=$mb_zl
			mb_zf=1
		fi
		# shellcheck disable=SC2059
		printf "$(printf '\\%03o\\%03o\\%03o\\%03o\\%03o' "$mb_zf" $((mb_zn % 256)) $((mb_zn / 256)) \
			$((255 - mb_zn % 256)) $((255 - mb_zn / 256)))"
		dd if="$1" bs=65535 skip="$mb_zk" count=1 2>/dev/null
		[ "$mb_zf" = 0 ] || break
		mb_zl=$((mb_zl - mb_zn))
		mb_zk=$((mb_zk + 1))
	done
	gzip -n -1 -c <"$1" | tail -c 8
}

mb_save() {
	: >"$mb_w/lengths"
	mb_tar >"$mb_w/tar"
	mb_want=$(awk '{ s += $1 } END { print s + 1024 }' "$mb_w/lengths")
	[ "$(wc -c <"$mb_w/tar")" -eq "$mb_want" ] || mu_die "cannot write the bundle: the archive is short" 1
	mb_dest=${mb_outp%/}/$mb_name
	for mb_t in "$mb_dest" "$mb_dest.sha256"; do
		if [ -e "$mb_t" ] || [ -h "$mb_t" ]; then
			mu_die "cannot write $mb_name: the file exists" 1
		fi
	done
	gzip -n -9 -c <"$mb_w/tar" >"$mb_w/gz" || mu_die "cannot write $mb_name" 1
	# Import refuses a bundle that packs too well: then it is not packed.
	if mb_packs_too_well "$mb_w/tar"; then
		mb_store "$mb_w/tar" >"$mb_w/gz" || mu_die "cannot write $mb_name" 1
		[ "$(($(wc -c <"$mb_w/gz")))" -gt "$(($(wc -c <"$mb_w/tar")))" ] ||
			mu_die "cannot write the bundle: import would refuse how well it packs" 1
	fi
	(
		set -C
		cat "$mb_w/gz" >"$mb_dest"
	) || mu_die "cannot write $mb_name" 1
	mb_sum=$(mu_sha <"$mb_dest")
	(
		set -C
		printf '%s  %s\n' "$mb_sum" "$mb_name" >"$mb_dest.sha256"
	) || mu_die "cannot write $mb_name.sha256" 1
}

# mb_bundle collects into a bundle; its arguments are the command line.
mb_bundle() {
	mb_homes=
	mb_projects=
	mb_tenant=
	mb_out=.
	while [ $# -gt 0 ]; do
		case $1 in
		--home | --projects | --tenant | --out) ;;
		*) mu_die "$mu_usage" ;;
		esac
		[ $# -ge 2 ] || mu_die "$mu_usage"
		case $2 in
		*"$mu_nl"*) mu_die "a line break in the value of $1" ;;
		esac
		case $1 in
		--home) mb_homes=$mb_homes$2$mu_nl ;;
		--projects) mb_projects=$mb_projects$2$mu_nl ;;
		--tenant) mb_tenant=$2 ;;
		--out) mb_out=$2 ;;
		esac
		shift 2
	done
	mu_os_name
	mb_myuid=$(id -u)
	mb_root=0
	[ "$mb_myuid" = 0 ] && mb_root=1
	if [ -z "$mb_homes" ]; then
		if [ "$mb_root" = 1 ]; then
			mb_homes=$(mu_homes_all)$mu_nl
		else
			[ -n "${HOME:-}" ] || mu_die "HOME is not set: give --home"
			mb_homes=$HOME$mu_nl
		fi
	fi
	mu_find_sha
	[ -n "$mu_sha_tool" ] || mu_die "no SHA-256 tool: sha256sum, shasum or openssl is needed"
	for mb_t in gzip date awk od; do
		command -v "$mb_t" >/dev/null 2>&1 || mu_die "no $mb_t: it is needed to write a bundle"
	done
	mu_init_key
	mb_key_id=none
	if [ "$mu_salted" = 1 ]; then
		mb_say "no collection key: fingerprints in this bundle link only with each other"
	else
		mb_t=$({
			printf 'muster key id\000'
			cat "$mu_kf"
		} | mu_sha)
		mb_key_id=${mb_t%"${mb_t#????????????????}"}
		mb_say "collection key $mb_key_id"
	fi
	mb_find_tenant
	mu_any=$(mu_shapes | cut -f3 | awk '{ printf "%s(%s)", (NR > 1 ? "|" : ""), $0 }')

	umask 077
	mb_outp=$mb_out
	case $mb_outp in
	"") mu_die "$mu_usage" ;;
	-*) mb_outp=./$mb_outp ;;
	esac
	mkdir -p "$mb_outp" || mu_die "cannot make the directory named by --out" 1
	mb_w=$(CDPATH= cd -- "$mb_outp" && pwd) || mu_die "cannot open the directory named by --out" 1
	mb_w=$mb_w/.muster-work-$$
	mkdir "$mb_w" || mu_die "cannot make a work directory under --out" 1
	trap 'rm -rf "$mb_w"' EXIT
	trap 'exit 1' HUP INT TERM
	mkdir "$mb_w/content" || mu_die "cannot make a work directory under --out" 1
	for mb_t in files links skipped skiptext later creds notes pnotes users projects queued rkept rcut; do
		: >"$mb_w/$mb_t"
	done
	mb_known=$mb_homes$(mu_homes_known)$mu_nl
	set -f

	mb_nfiles=0
	mb_sbytes=0
	mb_nskip=0
	mb_ncred=0
	mb_full=0
	: >"$mb_w/unread"
	mb_nnamed=0
	mb_nbytes=0
	mb_namesfull=0
	mb_cbytes=0
	mb_fbytes=0
	mb_skbytes=0
	mb_unlisted=0
	mb_seen=$mu_nl
	mb_taken=$mu_nl
	mb_ncut=0
	mb_stops=$mu_nl
	mb_nested=0
	: >"$mb_w/nested"
	read -r mb_at mb_stamp mb_epoch <<MUSTER_NOW
$(date -u '+%Y-%m-%dT%H:%M:%SZ %Y%m%dT%H%M%SZ %s')
MUSTER_NOW
	while IFS= read -r mb_hdir <&9; do
		[ -n "$mb_hdir" ] && mb_home "$mb_hdir"
	done 9<<MUSTER_HOMES
$mb_homes
MUSTER_HOMES
	# Every user's and the system's own files come before any project's.
	[ "$mb_root" = 1 ] && mb_fixed
	while IFS= read -r mb_quid <&9 && IFS= read -r mb_quser <&9 && IFS= read -r mb_qown <&9 && IFS= read -r mb_pdir <&9; do
		mb_project_place "$mb_pdir" "$mb_quser" "$mb_quid" "$mb_qown"
	done 9<"$mb_w/queued"
	mb_flag_projects
	while IFS= read -r mb_pdir <&9; do
		mb_uid=$mb_myuid
		[ "$mb_root" = 1 ] && mb_uid=-1
		mb_project_place "$mb_pdir" "" "$mb_uid"
	done 9<"$mb_w/flagged"
	mb_name_projects
	mb_nested=1
	while IFS= read -r mb_nuid <&9 && IFS= read -r mb_nuser <&9 && IFS= read -r mb_pdir <&9; do
		mb_nested_place "$mb_pdir" "$mb_nuser" "$mb_nuid"
	done 9<"$mb_w/nested"
	mb_nested=0
	mb_rule_notes

	mb_manifest >"$mb_w/manifest"
	[ "$(wc -c <"$mb_w/manifest")" -le 16777216 ] || mu_die "the manifest is over the size a bundle may have" 1
	mb_notes_text
	mb_hpart=$(uname -n | tr ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz |
		sed 's/[^abcdefghijklmnopqrstuvwxyz0123456789][^abcdefghijklmnopqrstuvwxyz0123456789]*/-/g; s/^-//' | head -c 40)
	mb_hpart=${mb_hpart%-}
	[ -n "$mb_hpart" ] || mb_hpart=host
	mb_name=$mb_tenant-$mb_hpart-$mb_stamp.muster.tgz
	mb_save
	while IFS= read -r mb_t <&9; do
		mb_say "$mb_t"
	done 9<"$mb_w/later"
	mb_say "$mb_nfiles files, $mb_nskip skipped, $mb_ncred credential files (metadata only)"
	mb_clean "$mb_out/$mb_name"
	case $mb_c in
	*[!\ -~]*) mb_c=$(printf '%s' "$mb_c" | od -An -tx1 -v | awk "$mb_awk_term") ;;
	esac
	printf '%s\nsha256 %s\n' "$mb_c" "$mb_sum"
}

mu_usage="usage: collect-unix.sh [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]
       collect-unix.sh --redact-only FILE
       collect-unix.sh --list [--home DIR]... [--projects DIR]... [--os darwin|linux]"

case ${1:-} in
-h | --help)
	printf '%s\n' "$mu_usage"
	;;
--redact-only)
	[ $# -eq 2 ] || mu_die "$mu_usage"
	[ -f "$2" ] && [ -r "$2" ] || mu_die "cannot read $2"
	mu_init_key
	mu_any=$(mu_shapes | cut -f3 | awk '{ printf "%s(%s)", (NR > 1 ? "|" : ""), $0 }')
	mu_redact_file "$2" || mu_die "not copied: $2: $mu_why" 3
	printf '%s' "$mu_t"
	;;
--list)
	shift
	mu_os_name
	mu_homes=
	mu_projects=
	while [ $# -gt 0 ]; do
		[ $# -ge 2 ] || mu_die "$mu_usage"
		case $1 in
		--home) mu_homes=$mu_homes$2$mu_nl ;;
		--projects) mu_projects=$mu_projects$2$mu_nl ;;
		--os)
			case $2 in
			darwin | linux) mu_os=$2 ;;
			*) mu_die "$mu_usage" ;;
			esac
			;;
		*) mu_die "$mu_usage" ;;
		esac
		shift 2
	done
	mu_root=0
	[ "$(id -u)" = 0 ] && mu_root=1
	if [ -z "$mu_homes" ]; then
		if [ "$mu_root" = 1 ]; then
			mu_homes=$(mu_homes_all)$mu_nl
		else
			mu_homes=$HOME$mu_nl
		fi
	fi
	printf '%s' "$mu_homes" | while IFS= read -r mu_h; do
		[ -n "$mu_h" ] && mu_list_root home "$mu_h"
	done
	printf '%s' "$mu_projects" | while IFS= read -r mu_h; do
		[ -n "$mu_h" ] && mu_list_root project "$mu_h"
	done
	[ "$mu_root" = 1 ] && mu_list_root fixed ""
	exit 0
	;;
*)
	mb_bundle "$@"
	;;
esac
