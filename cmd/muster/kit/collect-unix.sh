#!/bin/sh
# collect-unix.sh: Muster's collection script for macOS, Linux and BSD.
#
# It reads agent configuration files and redacts secrets before anything is
# written. The redaction here is a twin of the binary's textual pass: for the
# same file and key both produce the same bytes, which scripts/twin_test.go
# checks. Only POSIX sh, grep, awk, sort, od, tr, wc and a SHA-256 tool are
# used.
#
#   sh collect-unix.sh --redact-only FILE   print FILE redacted to stdout
#   sh collect-unix.sh --list [--home DIR]... [--projects DIR]... [--os darwin|linux]
#                                           print every path it would read; read nothing
#
# MUSTER_COLLECT_KEY names a file holding the collection key (32 raw bytes).
# Without it a random salt is drawn for this run, so fingerprints link only
# within one run.
#
# Exit status: 0 done, 2 usage or key error, 3 file not copied.

set -u
LC_ALL=C
export LC_ALL

mu_nl='
'
mu_cr=$(printf '\r')
mu_tab=$(printf '\t')
mu_bom=$(printf '\357\273\277')

# BEGIN GENERATED: redaction data (go generate ./scripts)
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
(^|[ 	"'{,?&;])([A-Za-z0-9_.-]*([._-][Kk][Ee][Yy]|[._-][Tt][Oo][Kk][Ee][Nn]|[._-][Ss][Ee][Cc][Rr][Ee][Tt]|[._-][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[._-][Pp][Aa][Ss][Ss][Ww][Dd]|[._-][Pp][Aa][Tt]|[._-][Aa][Pp][Ii][Kk][Ee][Yy]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[._-][Dd][Ss][Nn]|[._-][Ww][Ee][Bb][Hh][Oo][Oo][Kk])|[Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg]|[Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll]|[Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee]|[Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk]|[Aa][Pp][Ii][Kk][Ee][Yy]|[Kk][Ee][Yy][._-][Ii][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Bb][Ee][Aa][Rr][Ee][Rr]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh]|[Kk][Ee][Yy]|[Pp][Ww][Dd]|[Dd][Ss][Nn])["']?[ 	]*(:|=)[ 	]*["']?[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]{4,}
MUSTER_KV
}

# mu_secret_key succeeds when key name $1 holds a secret.
mu_secret_key() {
	case $1 in
	[Pp][Uu][Bb][Ll][Ii][Cc][._-][Kk][Ee][Yy] | [Ss][Oo][Rr][Tt][._-][Kk][Ee][Yy] | [Pp][Rr][Ii][Mm][Aa][Rr][Yy][._-][Kk][Ee][Yy] | [Ff][Oo][Rr][Ee][Ii][Gg][Nn][._-][Kk][Ee][Yy] | [Kk][Ee][Yy][Bb][Ii][Nn][Dd][Ii][Nn][Gg][Ss] | [Mm][Aa][Xx][._-][Tt][Oo][Kk][Ee][Nn][Ss] | [Tt][Oo][Kk][Ee][Nn][._-][Ll][Ii][Mm][Ii][Tt] | [Tt][Oo][Kk][Ee][Nn][Ss][._-][Pp][Ee][Rr][._-][Mm][Ii][Nn][Uu][Tt][Ee] | [Kk][Ee][Yy][Cc][Hh][Aa][Ii][Nn] | [Kk][Ee][Yy][Ss]) return 1 ;;
	[Aa][Pp][Ii][Kk][Ee][Yy] | [Aa][Pp][Ii][._-][Kk][Ee][Yy] | [Aa][Uu][Tt][Hh] | [Kk][Ee][Yy] | [Kk][Ee][Yy][._-][Ii][Dd] | [Ss][Ee][Cc][Rr][Ee][Tt] | [Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt] | [Tt][Oo][Kk][Ee][Nn] | [Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn] | [Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn] | [Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn] | [Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn] | [Bb][Ee][Aa][Rr][Ee][Rr] | [Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd] | [Pp][Aa][Ss][Ss][Ww][Dd] | [Pp][Ww][Dd] | [Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee] | [Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy] | [Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn] | [Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy] | [Cc][Oo][Oo][Kk][Ii][Ee] | [Ss][Ee][Ss][Ss][Ii][Oo][Nn] | [Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss] | [Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg] | [Dd][Ss][Nn] | [Ww][Ee][Bb][Hh][Oo][Oo][Kk] | [Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll]) return 0 ;;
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
darwin,linux,windows	home	.claude/CLAUDE.md	claude-code/instructions	user	text	instructions	content
darwin,linux,windows	project	CLAUDE.md	claude-code/instructions	project	text	instructions	content
darwin,linux,windows	project	.claude/CLAUDE.md	claude-code/instructions	project	text	instructions	content
darwin,linux,windows	home	.claude/.credentials.json	claude-code/credentials	user	json	config	metadata
darwin	home	Library/Application Support/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
windows	home	AppData/Roaming/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
linux	home	.config/Claude/claude_desktop_config.json	claude-desktop/config	user	json	config	content
darwin,linux,windows	home	.cursor/mcp.json	cursor/mcp	user	json	config	content
darwin,linux,windows	project	.cursor/mcp.json	cursor/mcp	project	json	config	content
darwin,linux,windows	project	.cursor/rules/*	cursor/rules	project	text	instructions	content
darwin,linux,windows	project	.cursorrules	cursor/rules	project	text	instructions	content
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

mu_init_key() {
	mu_sha_tool=
	for mu_t in sha256sum shasum openssl; do
		if command -v "$mu_t" >/dev/null 2>&1; then
			mu_sha_tool=$mu_t
			break
		fi
	done
	mu_salted=0
	if [ -n "${MUSTER_COLLECT_KEY:-}" ]; then
		[ -f "$MUSTER_COLLECT_KEY" ] && [ -r "$MUSTER_COLLECT_KEY" ] ||
			mu_die "cannot read the collection key file named by MUSTER_COLLECT_KEY"
		mu_khex=$(od -An -tx1 -v "$MUSTER_COLLECT_KEY" | tr -d ' \n')
	else
		mu_khex=$(od -An -tx1 -v -N32 /dev/urandom | tr -d ' \n')
		mu_salted=1
	fi
	mu_klen=$((${#mu_khex} / 2))
	if [ "$mu_klen" -lt 1 ] || [ "$mu_klen" -gt 64 ]; then
		mu_die "a collection key is 1 to 64 bytes"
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
	for mu_d in /Users/* /home/*; do
		[ -d "$mu_d" ] && [ ! -h "$mu_d" ] || continue
		case ${mu_d##*/} in
		Shared | Guest | .localized | lost+found) continue ;;
		esac
		printf '%s\n' "$mu_d"
	done
}

mu_usage="usage: collect-unix.sh --redact-only FILE | --list [--home DIR]... [--projects DIR]... [--os darwin|linux]"

case ${1:-} in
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
	mu_die "$mu_usage"
	;;
esac
