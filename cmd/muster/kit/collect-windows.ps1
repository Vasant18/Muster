# collect-windows.ps1: Muster's collection script for Windows.
#
# It reads agent configuration files, redacts secrets before anything is
# written and writes a bundle for muster import. The redaction here is a twin of
# the binary's textual pass: for the same file and key both produce the same
# bytes, which scripts/twin_test.go checks. Written for Windows PowerShell 5.1
# and PowerShell 7; elsewhere than Windows a bundle needs 7.3 or newer.
#
#   collect-windows.ps1 [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]
#                                            write a bundle and its SHA-256
#   collect-windows.ps1 --redact-only FILE   print FILE redacted to stdout
#   collect-windows.ps1 --list [--home DIR]... [--projects DIR]...
#                                            print every path it would read; read nothing
#
# MUSTER_COLLECT_KEY names a file holding the collection key (32 raw bytes);
# without it, collect.key next to this script is used. Without either a random
# salt is drawn for this run, so fingerprints link only within one run.
#
# Exit status: 0 done, 1 the bundle was not written, 2 usage or key error,
# 3 file not copied.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# BEGIN GENERATED: redaction data (go generate ./scripts)
$MuCatalogVersion = '1'
$MuRulesVersion = '1'
$MuSchema = 'muster.bundle/1.1'
$MuInstructionBytes = 65536
$MuShapes = @(
    @{ Name = 'anthropic'; Kind = 'whole'; Pattern = 'sk-ant-[A-Za-z0-9_-]{20,}' }
    @{ Name = 'openrouter'; Kind = 'whole'; Pattern = 'sk-or-v1-[a-f0-9]{64}' }
    @{ Name = 'openai-project'; Kind = 'whole'; Pattern = 'sk-(proj|svcacct|admin)-[A-Za-z0-9_-]{20,}' }
    @{ Name = 'openai-legacy'; Kind = 'whole'; Pattern = 'sk-[A-Za-z0-9]{32,}' }
    @{ Name = 'github-classic'; Kind = 'whole'; Pattern = 'gh[pousr]_[A-Za-z0-9]{36,}' }
    @{ Name = 'github-fine'; Kind = 'whole'; Pattern = 'github_pat_[A-Za-z0-9_]{22,}' }
    @{ Name = 'gitlab'; Kind = 'whole'; Pattern = 'glpat-[A-Za-z0-9_-]{20,}' }
    @{ Name = 'aws-key-id'; Kind = 'whole'; Pattern = '(AKIA|ASIA)[A-Z0-9]{16}' }
    @{ Name = 'google-api'; Kind = 'whole'; Pattern = 'AIza[A-Za-z0-9_-]{35}' }
    @{ Name = 'google-access'; Kind = 'whole'; Pattern = 'ya29[.][A-Za-z0-9_-]{20,}' }
    @{ Name = 'google-refresh'; Kind = 'whole'; Pattern = '1//[A-Za-z0-9_-]{30,}' }
    @{ Name = 'slack-token'; Kind = 'whole'; Pattern = 'xox[abposr]-[A-Za-z0-9-]{10,}' }
    @{ Name = 'slack-webhook'; Kind = 'whole'; Pattern = 'https://hooks[.]slack[.]com/services/[A-Za-z0-9/]{20,}' }
    @{ Name = 'stripe'; Kind = 'whole'; Pattern = '(sk|rk)_(live|test)_[A-Za-z0-9]{16,}' }
    @{ Name = 'huggingface'; Kind = 'whole'; Pattern = 'hf_[A-Za-z0-9]{30,}' }
    @{ Name = 'npm'; Kind = 'whole'; Pattern = 'npm_[A-Za-z0-9]{36}' }
    @{ Name = 'groq'; Kind = 'whole'; Pattern = 'gsk_[A-Za-z0-9]{40,}' }
    @{ Name = 'xai'; Kind = 'whole'; Pattern = 'xai-[A-Za-z0-9]{40,}' }
    @{ Name = 'jwt'; Kind = 'whole'; Pattern = 'eyJ[A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}[.][A-Za-z0-9_-]{10,}' }
    @{ Name = 'bearer'; Kind = 'after-space'; Pattern = '[Bb]earer [A-Za-z0-9._~+/=-]{16,}' }
    @{ Name = 'url-userinfo'; Kind = 'userinfo'; Pattern = '://[A-Za-z0-9._~%!$&*+;=-]{1,64}:[A-Za-z0-9._~%!$&*+;=-]{1,255}@' }
    @{ Name = 'query-secret'; Kind = 'after-eq'; Pattern = '[?&]([Kk][Ee][Yy]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii]_?[Kk][Ee][Yy]|[Aa][Cc][Cc][Ee][Ss][Ss]_[Tt][Oo][Kk][Ee][Nn]|[Ss][Ii][Gg]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd])=[A-Za-z0-9._~%+/=-]{4,}' }
)
$MuKV = '(^|[ 	"''{,?&;])([A-Za-z0-9_.-]*([._-][Kk][Ee][Yy]|[._-][Tt][Oo][Kk][Ee][Nn]|[._-][Ss][Ee][Cc][Rr][Ee][Tt]|[._-][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[._-][Pp][Aa][Ss][Ss][Ww][Dd]|[._-][Pp][Aa][Tt]|[._-][Aa][Pp][Ii][Kk][Ee][Yy]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[._-][Dd][Ss][Nn]|[._-][Ww][Ee][Bb][Hh][Oo][Oo][Kk])|[Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg]|[Oo][Aa][Uu][Tt][Hh][Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt]|[Ss][Ee][Cc][Rr][Ee][Tt][Aa][Cc][Cc][Ee][Ss][Ss][Kk][Ee][Yy]|[Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Ss][Ii][Gg][Nn][Ii][Nn][Gg][Ss][Ee][Cc][Rr][Ee][Tt]|[Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][Tt][Oo][Kk][Ee][Nn]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn][Tt][Oo][Kk][Ee][Nn]|[Cc][Ll][Ii][Ee][Nn][Tt][Ss][Ee][Cc][Rr][Ee][Tt]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll]|[Aa][Cc][Cc][Ee][Ss][Ss][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][Kk][Ee][Yy]|[Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Aa][Uu][Tt][Hh][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Pp][Ss][Ee][Cc][Rr][Ee][Tt]|[Ss][Ee][Cc][Rr][Ee][Tt][Kk][Ee][Yy]|[Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Bb][Oo][Tt][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Pp][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk]|[Ii][Dd][Tt][Oo][Kk][Ee][Nn]|[Aa][Pp][Ii][Kk][Ee][Yy]|[Kk][Ee][Yy][._-][Ii][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Bb][Ee][Aa][Rr][Ee][Rr]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh]|[Kk][Ee][Yy]|[Pp][Ww][Dd]|[Dd][Ss][Nn])["'']?[ 	]*(:|=)[ 	]*["'']?[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]{4,}'
$MuKeyExact = @('apikey', 'api_key', 'auth', 'key', 'key_id', 'secret', 'client_secret', 'token', 'access_token', 'refresh_token', 'auth_token', 'id_token', 'bearer', 'password', 'passwd', 'pwd', 'passphrase', 'private_key', 'authorization', 'x_api_key', 'cookie', 'session', 'credentials', 'connection_string', 'dsn', 'webhook', 'webhook_url', 'bottoken', 'apptoken', 'accesstoken', 'refreshtoken', 'authtoken', 'idtoken', 'apitoken', 'sessiontoken', 'clientsecret', 'oauthclientsecret', 'signingsecret', 'appsecret', 'privatekey', 'secretkey', 'secretaccesskey')
$MuKeySuffix = @('_key', '_token', '_secret', '_password', '_passwd', '_pat', '_apikey', '_credential', '_credentials', '_dsn', '_webhook')
$MuKeyNever = @('public_key', 'sort_key', 'primary_key', 'foreign_key', 'keybindings', 'max_tokens', 'token_limit', 'tokens_per_minute', 'keychain', 'keys')
$MuKeepPrefixes = @('${', 'env:', '{env:', '{{', 'op://', 'keychain:', 'vault:', 'MUSTER-REDACTED-')
$MuKeepDollarLetter = $true
$MuKeepExact = @('true', 'false', 'null', 'none', 'Bearer', 'bearer', 'Basic', 'basic', 'Token', 'token')
$MuKeepOnlyChars = '*x'
# END GENERATED: redaction data

# BEGIN GENERATED: allowlist (go generate ./scripts)
# Columns: OS list, root, path, kind, scope, format, size, read.
$MuAllow = @(
    ,@('darwin,linux,windows', 'home', '.claude/settings.json', 'claude-code/settings', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/settings.json', 'claude-code/settings', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/settings.local.json', 'claude-code/settings', 'local', 'json', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/ClaudeCode/managed-settings.json', 'claude-code/settings', 'managed', 'json', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/ClaudeCode/managed-mcp.json', 'claude-code/managed-mcp', 'managed', 'json', 'config', 'content')
    ,@('linux', 'fixed', '/etc/claude-code/managed-settings.json', 'claude-code/settings', 'managed', 'json', 'config', 'content')
    ,@('linux', 'fixed', '/etc/claude-code/managed-mcp.json', 'claude-code/managed-mcp', 'managed', 'json', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/ClaudeCode/managed-settings.json', 'claude-code/settings', 'managed', 'json', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/ClaudeCode/managed-mcp.json', 'claude-code/managed-mcp', 'managed', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude.json', 'claude-code/state', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.mcp.json', 'claude-code/mcp', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/SKILL.md', 'claude-code/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/SKILL.md', 'claude-code/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/agents/*.md', 'claude-code/agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/agents/*.md', 'claude-code/agent', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/*/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/*/*/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/.claude-plugin/plugin.json', 'claude-code/plugin', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/.mcp.json', 'claude-code/plugin-mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/hooks/hooks.json', 'claude-code/plugin-hooks', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/.lsp.json', 'claude-code/plugin-lsp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/monitors/monitors.json', 'claude-code/plugin-monitors', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/commands/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/commands/*/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/agents/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/agents/*/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/skills/*/SKILL.md', 'claude-code/plugin-skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/cache/*/*/*/SKILL.md', 'claude-code/plugin-skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/.mcp.json', 'claude-code/plugin-mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/hooks/hooks.json', 'claude-code/plugin-hooks', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/.lsp.json', 'claude-code/plugin-lsp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/monitors/monitors.json', 'claude-code/plugin-monitors', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/commands/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/commands/*/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/agents/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/agents/*/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/skills/*/SKILL.md', 'claude-code/plugin-skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/plugins/synced/*/SKILL.md', 'claude-code/plugin-skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/.mcp.json', 'claude-code/plugin-mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/hooks/hooks.json', 'claude-code/plugin-hooks', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/.lsp.json', 'claude-code/plugin-lsp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/monitors/monitors.json', 'claude-code/plugin-monitors', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/commands/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/commands/*/*.md', 'claude-code/plugin-command', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/agents/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/agents/*/*.md', 'claude-code/plugin-agent', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/skills/*/skills/*/SKILL.md', 'claude-code/plugin-skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/.mcp.json', 'claude-code/plugin-mcp', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/hooks/hooks.json', 'claude-code/plugin-hooks', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/.lsp.json', 'claude-code/plugin-lsp', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/monitors/monitors.json', 'claude-code/plugin-monitors', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/commands/*.md', 'claude-code/plugin-command', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/commands/*/*.md', 'claude-code/plugin-command', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/agents/*.md', 'claude-code/plugin-agent', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/agents/*/*.md', 'claude-code/plugin-agent', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/skills/*/skills/*/SKILL.md', 'claude-code/plugin-skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/CLAUDE.md', 'claude-code/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'CLAUDE.md', 'claude-code/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/CLAUDE.md', 'claude-code/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/.credentials.json', 'claude-code/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin', 'home', 'Library/Application Support/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('linux', 'home', '.config/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.cursor/mcp.json', 'cursor/mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/mcp.json', 'cursor/mcp', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.cursorrules', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/rules/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/rules/*/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/rules/*/*/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '*/.cursor/rules/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '*/*/.cursor/rules/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.vscode/mcp.json', 'vscode/mcp', 'project', 'json', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/Code/User/mcp.json', 'vscode/mcp', 'user', 'json', 'config', 'content')
    ,@('linux', 'home', '.config/Code/User/mcp.json', 'vscode/mcp', 'user', 'json', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Code/User/mcp.json', 'vscode/mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.vscode/settings.json', 'vscode/settings', 'project', 'json', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/Code/User/settings.json', 'vscode/settings', 'user', 'json', 'config', 'content')
    ,@('linux', 'home', '.config/Code/User/settings.json', 'vscode/settings', 'user', 'json', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Code/User/settings.json', 'vscode/settings', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.copilot/mcp-config.json', 'copilot/mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.copilot/config.json', 'copilot/config', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.config/github-copilot/hosts.json', 'copilot/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.config/github-copilot/apps.json', 'copilot/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'project', '.github/copilot-instructions.md', 'copilot/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.github/instructions/*.instructions.md', 'copilot/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.github/agents/*.md', 'copilot/instructions', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.codex/config.toml', 'codex/config', 'user', 'toml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.codex/config.toml', 'codex/config', 'project', 'toml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.codex/AGENTS.md', 'codex/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.codex/AGENTS.override.md', 'codex/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'AGENTS.md', 'codex/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'AGENTS.override.md', 'codex/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.codex/skills/*/SKILL.md', 'codex/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.codex/auth.json', 'codex/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.gemini/settings.json', 'gemini/settings', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.gemini/settings.json', 'gemini/settings', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.gemini/GEMINI.md', 'gemini/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'GEMINI.md', 'gemini/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.gemini/oauth_creds.json', 'gemini/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.gemini/gemini-credentials.json', 'gemini/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.gemini/.env', 'gemini/credentials', 'user', 'env', 'config', 'metadata')
    ,@('darwin,linux,windows', 'project', '.gemini/.env', 'gemini/credentials', 'project', 'env', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.openclaw/openclaw.json', 'openclaw/config', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.openclaw/skills/*/SKILL.md', 'openclaw/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'skills/*/SKILL.md', 'openclaw/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/systemd/system/*.service', 'services/systemd', 'system', 'systemd', 'config', 'content')
    ,@('linux', 'home', '.config/systemd/user/*.service', 'services/systemd', 'user', 'systemd', 'config', 'content')
    ,@('darwin', 'home', 'Library/LaunchAgents/*.plist', 'services/launchd', 'user', 'plist', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/LaunchDaemons/*.plist', 'services/launchd', 'system', 'plist', 'config', 'content')
    ,@('darwin,linux,windows', 'project', 'docker-compose*.yml', 'services/compose', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', 'docker-compose*.yaml', 'services/compose', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', 'compose*.yml', 'services/compose', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', 'compose*.yaml', 'services/compose', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/devin/mcp_config.json', 'windsurf/mcp', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/devin/mcp_config.json', 'windsurf/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.codeium/windsurf/mcp_config.json', 'windsurf/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.codeium/windsurf-next/mcp_config.json', 'windsurf/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/mcp_config.json', 'windsurf/mcp', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/mcp_config.local.json', 'windsurf/mcp', 'local', 'json5', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/devin/config.json', 'windsurf/config', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/devin/config.json', 'windsurf/config', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/config.json', 'windsurf/config', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/config.local.json', 'windsurf/config', 'local', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/hooks.v1.json', 'windsurf/hooks', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.windsurf/hooks.json', 'windsurf/hooks', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.codeium/windsurf/hooks.json', 'windsurf/hooks', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/global_rules.md', 'windsurf/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.windsurf/global_rules.md', 'windsurf/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'AGENTS.local.md', 'windsurf/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/rules/*.md', 'windsurf/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.windsurf/rules/*.md', 'windsurf/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.devin/global_rules.md', 'windsurf/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux', 'home', '.config/devin/AGENTS.md', 'windsurf/rules', 'user', 'text', 'instructions', 'content')
    ,@('windows', 'home', 'AppData/Roaming/devin/AGENTS.md', 'windsurf/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.codeium/windsurf/memories/global_rules.md', 'windsurf/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.devin/rules/*.md', 'windsurf/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.devin/skills/*/SKILL.md', 'windsurf/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.windsurf/skills/*/SKILL.md', 'windsurf/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux', 'home', '.config/devin/skills/*/SKILL.md', 'windsurf/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Devin/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Devin/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Devin/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Devin/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Devin/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Windsurf/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Windsurf/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Windsurf/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Windsurf/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'fixed', '/Library/Application Support/Windsurf/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('linux', 'fixed', '/etc/devin/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('linux', 'fixed', '/etc/devin/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/devin/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/devin/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/devin/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('linux', 'fixed', '/etc/windsurf/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('linux', 'fixed', '/etc/windsurf/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/windsurf/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/windsurf/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('linux', 'fixed', '/etc/windsurf/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Devin/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Devin/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Devin/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Devin/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Devin/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Windsurf/system.json', 'windsurf/policy', 'managed', 'json', 'config', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Windsurf/rules/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Windsurf/workflows/*.md', 'windsurf/rules', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Windsurf/skills/*/SKILL.md', 'windsurf/skill', 'managed', 'front-matter', 'instructions', 'content')
    ,@('windows', 'fixed', 'C:/ProgramData/Windsurf/hooks.json', 'windsurf/hooks', 'managed', 'json5', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/Windsurf/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/Devin/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('linux', 'home', '.config/Windsurf/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('linux', 'home', '.config/Devin/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Windsurf/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Devin/User/settings.json', 'windsurf/settings', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/data/settings/cline_mcp_settings.json', 'cline/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json', 'cline/mcp', 'user', 'json5', 'config', 'content')
    ,@('linux', 'home', '.config/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json', 'cline/mcp', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/*/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json', 'cline/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/data/settings/providers.json', 'cline/providers', 'user', 'json', 'config', 'metadata')
    ,@('darwin,linux,windows', 'home', '.cline/data/settings/global-settings.json', 'cline/settings', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.agents/AGENTS.md', 'cline/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/rules/*.md', 'cline/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/rules/*.txt', 'cline/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Documents/Cline/Rules/*.md', 'cline/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Documents/Cline/Rules/*.txt', 'cline/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Cline/Rules/*.md', 'cline/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules', 'cline/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/rules/*.md', 'cline/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/rules/*.txt', 'cline/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules/*.md', 'cline/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules/*.txt', 'cline/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/workflows/*.md', 'cline/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules/workflows/*.md', 'cline/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/skills/*/SKILL.md', 'cline/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules/skills/*/SKILL.md', 'cline/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/skills/*/SKILL.md', 'cline/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/hooks/*', 'cline/hook', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.clinerules/hooks/*', 'cline/hook', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/hooks/*', 'cline/hook', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Documents/Cline/Hooks/*', 'cline/hook', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/plugins/*.js', 'cline/plugin', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/plugins/*.js', 'cline/plugin', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Documents/Cline/Plugins/*.js', 'cline/plugin', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cline/plugins/*.ts', 'cline/plugin', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.cline/plugins/*.ts', 'cline/plugin', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', 'Documents/Cline/Plugins/*.ts', 'cline/plugin', 'user', 'text', 'instructions', 'content')
    ,@('darwin', 'home', 'Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json', 'roo/mcp', 'user', 'json5', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('darwin', 'home', 'Library/Application Support/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('linux', 'home', '.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json', 'roo/mcp', 'user', 'json5', 'config', 'content')
    ,@('linux', 'home', '.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('linux', 'home', '.config/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json', 'roo/mcp', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.yaml', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/*/User/globalStorage/rooveterinaryinc.roo-cline/settings/custom_modes.json', 'roo/modes', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.roo/mcp.json', 'roo/mcp', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.roomodes', 'roo/modes', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.roorules', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.roorules-*', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.roo/rules/*.md', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.roo/rules/*.txt', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.roo/rules-*/*.md', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.roo/rules-*/*.txt', 'roo/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.roo/rules/*.md', 'roo/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.roo/rules/*.txt', 'roo/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.roo/rules-*/*.md', 'roo/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.roo/rules-*/*.txt', 'roo/rules', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/config.yaml', 'continue/config', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/config.yml', 'continue/config', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/config.json', 'continue/config', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continuerc.json', 'continue/config', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/config.ts', 'continue/script', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/mcpServers/*.yaml', 'continue/block', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/mcpServers/*.yml', 'continue/block', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/mcpServers/*.json', 'continue/block', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/models/*.yaml', 'continue/block', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/agents/*.yaml', 'continue/block', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/rules/*.yaml', 'continue/block', 'project', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.continue/rules/*.md', 'continue/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/mcpServers/*.yaml', 'continue/block', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/mcpServers/*.yml', 'continue/block', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/mcpServers/*.json', 'continue/block', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/models/*.yaml', 'continue/block', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/agents/*.yaml', 'continue/block', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/rules/*.yaml', 'continue/block', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/rules/*.md', 'continue/rules', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.continue/.env', 'continue/credentials', 'user', 'env', 'config', 'metadata')
    ,@('darwin,linux,windows', 'project', '.env', 'continue/credentials', 'project', 'env', 'config', 'metadata')
    ,@('darwin,linux,windows', 'project', '.continue/.env', 'continue/credentials', 'project', 'env', 'config', 'metadata')
    ,@('darwin,linux', 'home', '.config/goose/config.yaml', 'goose/config', 'user', 'yaml', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Block/goose/config/config.yaml', 'goose/config', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/goose/permission.yaml', 'goose/permission', 'user', 'yaml', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Block/goose/config/permission.yaml', 'goose/permission', 'user', 'yaml', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/goose/secrets.yaml', 'goose/secrets', 'user', 'yaml', 'config', 'metadata')
    ,@('windows', 'home', 'AppData/Roaming/Block/goose/config/secrets.yaml', 'goose/secrets', 'user', 'yaml', 'config', 'metadata')
    ,@('darwin,linux', 'home', '.config/goose/.goosehints', 'goose/hints', 'user', 'text', 'instructions', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Block/goose/config/.goosehints', 'goose/hints', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.goosehints', 'goose/hints', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.agents/skills/*/SKILL.md', 'goose/skill', 'user', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.agents/plugins/*/plugin.json', 'goose/plugin', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.agents/plugins/*/hooks/hooks.json', 'goose/plugin', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.agents/skills/*/SKILL.md', 'goose/skill', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.agents/plugins/*/plugin.json', 'goose/plugin', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.agents/plugins/*/hooks/hooks.json', 'goose/plugin', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/zed/settings.json', 'zed/settings', 'user', 'json5', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Zed/settings.json', 'zed/settings', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.zed/settings.json', 'zed/settings', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '*/.zed/settings.json', 'zed/settings', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '*/*/.zed/settings.json', 'zed/settings', 'project', 'json5', 'config', 'content')
    ,@('darwin,linux', 'home', '.config/zed/AGENTS.md', 'zed/instructions', 'user', 'text', 'instructions', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Zed/AGENTS.md', 'zed/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.rules', 'zed/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.jetbrains/acp.json', 'jetbrains/acp', 'user', 'json5', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.junie/guidelines.md', 'jetbrains/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.aiassistant/rules/*.md', 'jetbrains/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.aiassistant/rules/*/*.md', 'jetbrains/rules', 'project', 'front-matter', 'instructions', 'content')
    ,@('darwin', 'home', 'Library/Application Support/JetBrains/*/options/llm.mcpServers.xml', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
    ,@('darwin', 'home', 'Library/Application Support/JetBrains/*/plugins/ml-llm/lib/ml-llm.jar', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
    ,@('linux', 'home', '.config/JetBrains/*/options/llm.mcpServers.xml', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
    ,@('linux', 'home', '.local/share/JetBrains/*/ml-llm/lib/ml-llm.jar', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
    ,@('windows', 'home', 'AppData/Roaming/JetBrains/*/options/llm.mcpServers.xml', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
    ,@('windows', 'home', 'AppData/Roaming/JetBrains/*/plugins/ml-llm/lib/ml-llm.jar', 'jetbrains/product', 'user', 'text', 'config', 'metadata')
)
# END GENERATED: allowlist

$Ordinal = [StringComparison]::Ordinal
$Utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$Label = [byte[]](0x6d, 0x75, 0x73, 0x74, 0x65, 0x72, 0x2d, 0x66, 0x70, 0x2d, 0x76, 0x31, 0x00) # muster-fp-v1 NUL

$Loose = New-Object System.Text.UTF8Encoding($false, $false)

$Usage = @(
    'usage: collect-windows.ps1 [--home DIR]... [--projects DIR]... [--tenant SLUG] [--out DIR]'
    '       collect-windows.ps1 --redact-only FILE'
    '       collect-windows.ps1 --list [--home DIR]... [--projects DIR]...'
) -join "`n"

$MuMaxFile = 8388608
$MuMaxFiles = 5000
$MuMaxMatches = 500
$MuMaxSiblingBytes = 4194304
$MuMaxProjects = 200
$MuMaxNamedProjects = 100
$MuMaxRuleFiles = 200
$MuMaxCut = 5000
$MuMaxNamed = 5000
$MuMaxNamedBytes = 1572864
$MuMaxNamedPath = 1024
$MuMaxNotes = 7340032
# What a bundle holds, each under the limit import sets on it.
$MuMaxContent = 419430400
$MuMaxFileBytes = 4194304
$MuMaxSkippedBytes = 2097152
$MuMaxMember = 8388608
$MuMaxPath = 4096
$MuMaxKeys = 128
$MuMaxEntries = 5000

function Stop-Muster([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("muster: $Message")
    exit $Code
}

function Initialize-Platform {
    if ($PSVersionTable.PSEdition -ceq 'Desktop' -or $IsWindows) { $script:OS = 'windows' }
    elseif ($IsMacOS) { $script:OS = 'darwin' }
    else { $script:OS = 'linux' }
    $script:LStat = $null
    $script:MyUid = -1
    $script:FStat = $null
    if ($script:OS -ceq 'windows') { return }
    # .NET has no public lstat or user id; PowerShell and the runtime carry both.
    $type = [psobject].Assembly.GetType('System.Management.Automation.Platform+Unix')
    if ($type) { $script:LStat = $type.GetMethod('GetLStat', [type[]]@([string])) }
    $sys = [object].Assembly.GetType('Interop+Sys')
    $euid = $null
    if ($sys) {
        $all = [Reflection.BindingFlags]'Static,NonPublic,Public'
        $euid = $sys.GetMethod('GetEUid', $all)
        $script:FStat = $sys.GetMethods($all) | Where-Object { $_.Name -ceq 'FStat' -and $_.GetParameters().Count -eq 2 } | Select-Object -First 1
    }
    if (-not $script:LStat -or -not $euid -or -not $script:FStat) { Stop-Muster 'this PowerShell cannot read file owners here: use collect-unix.sh' }
    $script:MyUid = [int64]$euid.Invoke($null, $null)
}

function Get-FullPath([string]$Path) {
    if ($script:OS -ceq 'windows') {
        # IsPathRooted throws in Windows PowerShell on a name Windows forbids.
        if ($Path -cmatch '\A(?:[\\/]|[\s\S]:)') { return $Path }
    } elseif ($Path.StartsWith('/', $Ordinal)) { return $Path }
    return (Get-Location).ProviderPath.TrimEnd('/') + '/' + $Path
}

function Join-Name([string]$Dir, [string]$Name) {
    if ($Dir.EndsWith('/', $Ordinal)) { return $Dir + $Name }
    return $Dir + '/' + $Name
}

# Get-Stat looks at a path without following a link; null when it cannot be seen.
function Get-Stat([string]$Path) {
    if ($script:OS -ceq 'windows') {
        try { $a = [IO.File]::GetAttributes($Path) } catch { return $null }
        $size = [int64]0
        $mode = 438
        if ($a -band [IO.FileAttributes]::ReadOnly) { $mode = 292 }
        if ($a -band [IO.FileAttributes]::ReparsePoint) {
            $item = Get-Item -LiteralPath $Path -Force
            $kind = if ($item.LinkType) { 'link' } else { 'other' }
        } elseif ($a -band [IO.FileAttributes]::Directory) { $kind = 'dir' }
        else { $kind = 'file'; $size = (New-Object IO.FileInfo $Path).Length }
        return [pscustomobject]@{ Kind = $kind; Dev = [int64]0; Ino = [int64]0; Perm = $mode; Uid = [int64]-1; Size = $size }
    }
    try { $u = $script:LStat.Invoke($null, [object[]]@($Path)) } catch { return $null }
    switch -CaseSensitive ([string]$u.ItemType) {
        'File' { $kind = 'file' }
        'Directory' { $kind = 'dir' }
        'SymbolicLink' { $kind = 'link' }
        default { $kind = 'other' }
    }
    return [pscustomobject]@{ Kind = $kind; Dev = [int64]$u.DeviceId; Ino = [int64]$u.Inode; Perm = ([int]$u.Mode -band 511); Uid = [int64]$u.UserId; Size = [int64]$u.Size }
}

function Test-Searchable([string]$Dir) {
    if ($script:OS -ceq 'windows') { return $true }
    return $null -ne (Get-Stat (Join-Name $Dir '.'))
}

function Test-Readable([string]$Dir) {
    try {
        $e = [IO.Directory]::EnumerateFileSystemEntries($Dir).GetEnumerator()
        [void]$e.MoveNext()
        $e.Dispose()
        return $true
    } catch { return $false }
}

function Get-MTime([string]$Path) {
    return [IO.File]::GetLastWriteTimeUtc($Path).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture)
}

function Get-Clean([string]$Path) {
    $rooted = $Path.StartsWith('/', $Ordinal)
    $out = New-Object 'Collections.Generic.List[string]'
    foreach ($seg in $Path.Split([char]'/')) {
        if ($seg.Length -eq 0 -or $seg.Equals('.', $Ordinal)) { continue }
        if ($seg.Equals('..', $Ordinal)) {
            if ($out.Count -gt 0 -and -not $out[$out.Count - 1].Equals('..', $Ordinal)) { $out.RemoveAt($out.Count - 1) }
            elseif (-not $rooted) { $out.Add('..') }
            continue
        }
        $out.Add($seg)
    }
    $c = [string]::Join('/', $out)
    if ($rooted) { return '/' + $c }
    return $c
}

# ConvertTo-Visible writes every byte outside printable ASCII as \xNN.
function ConvertTo-Visible([string]$Text) {
    if ($Text -cnotmatch '[^ -~]') { return $Text }
    $b = New-Object Text.StringBuilder
    foreach ($c in $Loose.GetBytes($Text)) {
        if ($c -lt 32 -or $c -gt 126) { [void]$b.Append('\x' + $c.ToString('x2')) } else { [void]$b.Append([char]$c) }
    }
    return $b.ToString()
}

function Write-Say([string]$Text) {
    [Console]::Error.Write('muster: ' + (ConvertTo-Visible $Text) + "`n")
}

function ConvertTo-Json1([string]$Text) {
    if ($Text -cnotmatch '[\x00-\x1f"\\]') { return '"' + $Text + '"' }
    $b = New-Object Text.StringBuilder
    [void]$b.Append('"')
    foreach ($c in $Text.ToCharArray()) {
        $n = [int]$c
        if ($n -eq 34 -or $n -eq 92) { [void]$b.Append('\').Append($c) }
        elseif ($n -eq 10) { [void]$b.Append('\n') }
        elseif ($n -eq 13) { [void]$b.Append('\r') }
        elseif ($n -eq 9) { [void]$b.Append('\t') }
        elseif ($n -eq 8) { [void]$b.Append('\b') }
        elseif ($n -eq 12) { [void]$b.Append('\f') }
        elseif ($n -lt 32) { [void]$b.Append('\u' + $n.ToString('x4')) }
        else { [void]$b.Append($c) }
    }
    [void]$b.Append('"')
    return $b.ToString()
}

function Stop-Key([string]$From, [string]$Why) {
    Stop-Muster "the key file named by $From cannot be used: $Why"
}

function Initialize-Key {
    $script:Salted = $false
    $from = 'MUSTER_COLLECT_KEY'
    $script:KeyPath = [string]$env:MUSTER_COLLECT_KEY
    if (-not $script:KeyPath) {
        $next = Join-Path $PSScriptRoot 'collect.key'
        if ($script:OS -cne 'windows') { $next = Join-Name $PSScriptRoot 'collect.key' }
        if ($null -ne (Get-Stat $next)) { $from = 'collect.key next to the script'; $script:KeyPath = $next }
    }
    if ($script:KeyPath) {
        $full = Get-FullPath $script:KeyPath
        $st = Get-Stat $full
        if ($null -eq $st) { Stop-Key $from 'key-unreadable' }
        if ($st.Kind -cne 'file') { Stop-Key $from 'key-not-regular' }
        if ($script:OS -cne 'windows' -and ($st.Perm -band 63)) { Stop-Key $from 'key-readable-by-others' }
        $buf = New-Object byte[] 65
        $len = 0
        try {
            $f = [IO.File]::OpenRead($full)
            try { while ($len -lt 65 -and ($n = $f.Read($buf, $len, 65 - $len)) -gt 0) { $len += $n } }
            finally { $f.Dispose() }
        } catch { Stop-Key $from 'key-unreadable' }
        if ($len -lt 1 -or $len -gt 64) { Stop-Key $from 'key-length' }
        $k = New-Object byte[] $len
        [Array]::Copy($buf, 0, $k, 0, $len)
    } else {
        $k = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($k)
        $script:Salted = $true
    }
    $script:KeyId = 'none'
    if (-not $script:Salted) {
        $label = [Text.Encoding]::ASCII.GetBytes("muster key id`0")
        $msg = New-Object byte[] ($label.Length + $k.Length)
        [Array]::Copy($label, 0, $msg, 0, $label.Length)
        [Array]::Copy($k, 0, $msg, $label.Length, $k.Length)
        $script:KeyId = (Get-Sha256 $msg).Substring(0, 16)
    }
    $script:Hmac = New-Object Security.Cryptography.HMACSHA256 (, $k)
}

function Get-Sha256([byte[]]$Bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($h.ComputeHash($Bytes)).Replace('-', '').ToLowerInvariant() }
    finally { $h.Dispose() }
}

function Get-Fingerprint([string]$Secret) {
    $s = $Utf8.GetBytes($Secret)
    $msg = New-Object byte[] ($Label.Length + $s.Length)
    [Array]::Copy($Label, 0, $msg, 0, $Label.Length)
    [Array]::Copy($s, 0, $msg, $Label.Length, $s.Length)
    $h = -join ($script:Hmac.ComputeHash($msg) | ForEach-Object { $_.ToString('x2') })
    if ($script:Salted) { return 'b' + $h.Substring(0, 11) }
    return $h.Substring(0, 12)
}

function Get-Placeholder([string]$Secret) {
    $n = $Utf8.GetByteCount($Secret)
    $c = if ($n -le 8) { 'l8' } elseif ($n -le 16) { 'l16' } elseif ($n -le 32) { 'l32' } elseif ($n -le 64) { 'l64' } elseif ($n -le 128) { 'l128' } else { 'lx' }
    return "MUSTER-REDACTED-$c-" + (Get-Fingerprint $Secret)
}

function Test-SecretKey([string]$Name) {
    $n = $Name.ToLowerInvariant().Replace('-', '_').Replace('.', '_')
    if ($MuKeyNever -ccontains $n) { return $false }
    if ($MuKeyExact -ccontains $n) { return $true }
    foreach ($s in $MuKeySuffix) { if ($n.EndsWith($s, $Ordinal)) { return $true } }
    return $false
}

function Test-KeepValue([string]$Value) {
    if ($Utf8.GetByteCount($Value) -lt 4) { return $true }
    foreach ($p in $MuKeepPrefixes) { if ($Value.StartsWith($p, $Ordinal)) { return $true } }
    if ($MuKeepDollarLetter -and $Value -cmatch '^\$[A-Za-z]') { return $true }
    if ($MuKeepExact -ccontains $Value) { return $true }
    if ($MuKeepOnlyChars -ne '' -and $Value.Trim($MuKeepOnlyChars.ToCharArray()) -ceq '') { return $true }
    return $false
}

function Get-Count([string]$Text, [string]$Find) {
    $n = 0; $i = 0
    while (($i = $Text.IndexOf($Find, $i, $Ordinal)) -ge 0) { $n++; $i += $Find.Length }
    return $n
}

# Get-Matches finds every match line by line, keeps the first of each and
# orders them longest first.
function Get-Matches([string]$Text, [string]$Pattern) {
    $re = New-Object Text.RegularExpressions.Regex($Pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $list = New-Object 'Collections.Generic.List[object]'
    foreach ($line in $Text.Split("`n")) {
        foreach ($m in $re.Matches($line)) {
            if ($seen.Add($m.Value)) {
                $list.Add([pscustomobject]@{ Len = $Utf8.GetByteCount($m.Value); Seq = $list.Count; Value = $m.Value })
            }
        }
    }
    return @($list | Sort-Object -Property @{ Expression = 'Len'; Descending = $true }, @{ Expression = 'Seq'; Descending = $false } | ForEach-Object { $_.Value })
}

function Invoke-Shape([string]$Text, $Shape) {
    foreach ($m in (Get-Matches $Text $Shape.Pattern)) {
        $pre = ''; $post = ''; $part = $null
        switch ($Shape.Kind) {
            'whole' { $part = $m }
            'after-eq' { $i = $m.IndexOf([char]'='); $pre = $m.Substring(0, $i + 1); $part = $m.Substring($i + 1) }
            'after-space' { $i = $m.IndexOf([char]' '); $pre = $m.Substring(0, $i + 1); $part = $m.Substring($i + 1) }
            'userinfo' {
                $i = $m.IndexOf([char]':', 3)
                $pre = $m.Substring(0, $i + 1); $part = $m.Substring($i + 1, $m.Length - $i - 2); $post = '@'
            }
        }
        if ($null -eq $part -or $part.StartsWith('MUSTER-REDACTED-', $Ordinal)) { continue }
        $script:Changes += Get-Count $Text $m
        $Text = $Text.Replace($m, $pre + (Get-Placeholder $part) + $post)
    }
    return $Text
}

function Invoke-KeyValue([string]$Text) {
    $src = $Text
    if ($src.StartsWith([string][char]0xFEFF, $Ordinal)) { $src = $src.Substring(1) }
    foreach ($m in (Get-Matches $src $MuKV)) {
        $j = 0
        if (" `t`"'{,?&;".IndexOf($m[0]) -ge 0) { $j = 1 }
        $k = $j
        while ($k -lt $m.Length -and $m[$k] -cmatch '[A-Za-z0-9_.-]') { $k++ }
        $key = $m.Substring($j, $k - $j)
        if ($k -lt $m.Length -and ($m[$k] -eq '"' -or $m[$k] -eq "'")) { $k++ }
        while ($k -lt $m.Length -and ($m[$k] -eq ' ' -or $m[$k] -eq "`t")) { $k++ }
        if ($k -ge $m.Length -or ($m[$k] -ne ':' -and $m[$k] -ne '=')) { continue }
        $k++
        while ($k -lt $m.Length -and ($m[$k] -eq ' ' -or $m[$k] -eq "`t")) { $k++ }
        if ($k -lt $m.Length -and ($m[$k] -eq '"' -or $m[$k] -eq "'")) { $k++ }
        $value = $m.Substring($k)
        if (-not (Test-SecretKey $key) -or (Test-KeepValue $value)) { continue }
        $script:Changes += Get-Count $Text $m
        $Text = $Text.Replace($m, $m.Substring(0, $k) + (Get-Placeholder $value))
    }
    return $Text
}

function Get-Opening([string]$Line) {
    $s = $Line.IndexOf('-----BEGIN ', $Ordinal)
    if ($s -lt 0 -or $Line.IndexOf('PRIVATE KEY-----', $s + 11, $Ordinal) -lt 0) { return -1 }
    return $s
}

function Split-CR([string]$Line) {
    if ($Line.EndsWith("`r", $Ordinal)) { return @($Line.Substring(0, $Line.Length - 1), "`r") }
    return @($Line, '')
}

function Invoke-Pem([string]$Text) {
    if ($Text.IndexOf('-----BEGIN ', $Ordinal) -lt 0) { return $Text }
    $lines = $Text.Split("`n")
    $out = New-Object 'Collections.Generic.List[string]'
    $inBlock = $false; $ph = ''
    for ($i = 0; $i -lt $lines.Length; $i++) {
        $cur, $cr = Split-CR $lines[$i]
        $acc = ''
        if ($inBlock) {
            $j = $cur.IndexOf('-----END ', $Ordinal)
            if ($j -lt 0) { $out.Add($ph + $cr); continue }
            $after = $cur.Substring($j + 9)
            $q = $after.IndexOf('-----', $Ordinal)
            $cur = if ($q -ge 0) { $after.Substring($q + 5) } else { '' }
            $acc = $ph; $inBlock = $false
        }
        while ($true) {
            $s = Get-Opening $cur
            if ($s -lt 0) { $acc += $cur; break }
            $rest = $cur.Substring($s)
            $a = $rest.IndexOf('-----END ', $Ordinal)
            if ($a -ge 0) {
                $b = $rest.Substring($a + 9)
                $c = $b.IndexOf('-----', $Ordinal)
                if ($c -ge 0) {
                    $acc += $cur.Substring(0, $s) + (Get-Placeholder $rest.Substring(0, $a + 9 + $c + 5))
                    $script:Changes++
                    $cur = $b.Substring($c + 5)
                    continue
                }
            }
            $part = $rest
            if ($i + 1 -lt $lines.Length) { $part = (Split-CR $lines[$i + 1])[0] }
            $ph = Get-Placeholder $part
            $script:Changes++
            $acc += $cur.Substring(0, $s) + $ph
            $inBlock = $true
            break
        }
        $out.Add($acc + $cr)
    }
    return [string]::Join("`n", $out)
}

function Invoke-Round([string]$Text) {
    $Text = Invoke-Pem $Text
    foreach ($shape in $MuShapes) { $Text = Invoke-Shape $Text $shape }
    return Invoke-KeyValue $Text
}

function Test-Utf8([byte[]]$Bytes) {
    if ([Array]::IndexOf($Bytes, [byte]0) -ge 0) { return $false }
    try { [void]$Utf8.GetString($Bytes); return $true } catch { return $false }
}

# Get-Redacted gives nothing when the passes do not settle.
function Get-Redacted([string]$Text) {
    for ($r = 0; $r -lt 4; $r++) {
        $script:Changes = 0
        $next = Invoke-Round $Text
        if ($script:Changes -eq 0) { return $Text }
        $Text = $next
    }
    return $null
}

function Write-ListRoot([string]$Root, [string]$Dir) {
    foreach ($a in $MuAllow) {
        if (-not (',' + $a[0] + ',').Contains(',windows,') -or $a[1] -ne $Root) { continue }
        $p = $a[2]
        if ($Root -ne 'fixed') {
            if ($Dir.EndsWith('/')) { $Dir = $Dir.Substring(0, $Dir.Length - 1) }
            $p = $Dir + '/' + $a[2]
        }
        [Console]::Out.Write($a[3] + "`t" + $a[4] + "`t" + $a[7] + "`t" + $p + "`n")
    }
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Names read from a file are compared ordinally: -ceq skips invisible characters.
$MuSpace = '\t\n\v\f\r \u00A0\uFEFF\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000'
$MuTail = '(?:\\(?:u[0-9A-Fa-f]{4}|x[0-9A-Fa-f]{2}|\r\n|[^ux1-9])'
$MuToken = New-Object Text.RegularExpressions.Regex (
    '\G(?:(?<ws>[' + $MuSpace + ']+|//[^\r\n]*|/\*(?s:.*?)\*/)' +
    '|(?<p>[{}\[\]:,])' +
    '|(?<q>"[^"\\\r\n]*' + $MuTail + '[^"\\\r\n]*)*"|''[^''\\\r\n]*' + $MuTail + '[^''\\\r\n]*)*'')' +
    '|(?<w>[^\x00-\x23\x25-\x2A\x2C\x2F\x3A-\x40\x5B-\x5E\x60\x7B-\x7F' + $MuSpace + ']+))')
$MuValue = New-Object Text.RegularExpressions.Regex '^(?:true|false|null|[+-]?(?:Infinity|NaN)|[+-]?0[xX][0-9a-fA-F]+|[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)\z'
$MuEscape = New-Object Text.RegularExpressions.Regex '\\(?:u([0-9A-Fa-f]{4})|x([0-9A-Fa-f]{2})|(\r\n|[\s\S]))'
$MuLone = New-Object Text.RegularExpressions.Regex '[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]'

function Expand-String([string]$Body) {
    if ($Body.IndexOf([char]'\') -lt 0) { return $Body }
    $b = New-Object Text.StringBuilder
    $at = 0
    foreach ($m in $MuEscape.Matches($Body)) {
        [void]$b.Append($Body, $at, $m.Index - $at)
        $at = $m.Index + $m.Length
        $hex = $m.Groups[1].Value + $m.Groups[2].Value
        if ($hex) { [void]$b.Append([char][Convert]::ToInt32($hex, 16)); continue }
        $g = $m.Groups[3].Value
        if ($g.Length -eq 2) { continue }
        $c = [int]$g[0]
        switch ($c) {
            10 { $c = -1 }
            13 { $c = -1 }
            110 { $c = 10 }
            116 { $c = 9 }
            114 { $c = 13 }
            98 { $c = 8 }
            102 { $c = 12 }
            118 { $c = 11 }
            48 { $c = 0 }
        }
        if ($c -ge 0) { [void]$b.Append([char]$c) }
    }
    [void]$b.Append($Body, $at, $Body.Length - $at)
    return $MuLone.Replace($b.ToString(), [string][char]0xFFFD)
}

# Read-Json5 gives nothing unless the whole document is good. Mode keys lists
# the top object's keys; mode projects those of the last "projects" object.
function Read-Json5([string]$Text, [string]$Mode) {
    $state = 'V'
    $depth = 0
    $values = 0
    $at = 0
    $under = $false
    $isProjects = $false
    $stack = New-Object int[] 66
    $keys = New-Object 'Collections.Generic.List[string]'
    $grants = New-Object 'Collections.Generic.HashSet[int]'
    $grantKey = $false
    $allKey = $false
    $current = -1
    for ($m = $MuToken.Match($Text); $m.Success; $m = $m.NextMatch()) {
        $at = $m.Index + $m.Length
        if ($m.Groups['ws'].Success) { continue }
        if ($m.Groups['p'].Success) {
            $c = [int]$Text[$m.Index]
            if ($c -eq 123 -or $c -eq 91) {
                if ($state -cne 'V' -and $state -cne 'E') { return $null }
                if ($Mode -ceq 'projects' -and $depth -eq 1 -and $isProjects -and $c -eq 123) { $under = $true }
                $values++
                if ($grantKey -and $under -and $current -ge 0 -and $depth -ge 4) { [void]$grants.Add($current) }
                $depth++
                if ($depth -gt 64 -or $values -gt 200000) { return $null }
                $stack[$depth] = $c
                if ($c -eq 123) { $state = 'K' } else { $state = 'E' }
            } elseif ($c -eq 125 -or $c -eq 93) {
                $open = 123
                $empty = 'K'
                if ($c -eq 93) { $open = 91; $empty = 'E' }
                if ($depth -lt 1 -or $stack[$depth] -ne $open -or ($state -cne $empty -and $state -cne 'N')) { return $null }
                $depth--
                if ($depth -lt 2) { $under = $false }
                if ($depth) { $state = 'N' } else { $state = 'END' }
            } elseif ($c -eq 58) {
                if ($state -cne 'C') { return $null }
                $state = 'V'
            } else {
                if ($state -cne 'N') { return $null }
                if ($stack[$depth] -eq 123) { $state = 'K' } else { $state = 'E' }
            }
            continue
        }
        $word = $m.Groups['w'].Success
        if ($state -ceq 'K') {
            if ($word -and $m.Value -cmatch '^[0-9+.-]') { return $null }
            if ($depth -eq 1 -or (($depth -eq 2 -or $depth -eq 3) -and $under)) {
                if ($word) { $name = $m.Value } else { $name = Expand-String $m.Value.Substring(1, $m.Length - 2) }
                if ($depth -eq 1) {
                    $isProjects = $name.Equals('projects', $Ordinal)
                    if ($Mode -ceq 'projects' -and $isProjects) { $keys.Clear(); $grants.Clear(); $current = -1 }
                    if ($Mode -ceq 'keys' -and $Loose.GetByteCount($name) -le 128) { $keys.Add($name) }
                } elseif ($Mode -ceq 'projects' -and $depth -eq 2) {
                    $keys.Add($name)
                    $current = $keys.Count - 1
                    $grantKey = $false
                    $allKey = $false
                } elseif ($Mode -ceq 'projects') {
                    $grantKey = $name.Equals('mcpServers', $Ordinal) -or $name.Equals('allowedTools', $Ordinal) -or $name.Equals('enabledMcpjsonServers', $Ordinal)
                    # This one grants only when it reads as true.
                    $allKey = $name.Equals('enableAllProjectMcpServers', $Ordinal)
                }
            }
            $state = 'C'
        } elseif ($state -ceq 'V' -or $state -ceq 'E') {
            if ($word -and -not $MuValue.IsMatch($m.Value)) { return $null }
            # A project entry grants something when one of those holds anything.
            if ($grantKey -and $under -and $current -ge 0 -and ($depth -ge 4 -or ($depth -eq 3 -and -not ($word -and $m.Value -ceq 'null')))) { [void]$grants.Add($current) }
            if ($allKey -and $under -and $current -ge 0 -and $depth -eq 3) {
                if ($word) { $on = $m.Value -ceq 'true' } else { $on = (Expand-String $m.Value.Substring(1, $m.Length - 2)).Trim() -match '^(true|1|yes|on)$' }
                if ($on) { [void]$grants.Add($current) }
            }
            $values++
            if ($values -gt 200000) { return $null }
            if ($depth) { $state = 'N' } else { $state = 'END' }
        } else { return $null }
    }
    if ($at -ne $Text.Length -or $state -cne 'END') { return $null }
    if ($Mode -ceq 'projects') {
        $ordered = New-Object 'Collections.Generic.List[string]'
        for ($i = 0; $i -lt $keys.Count; $i++) { if ($grants.Contains($i)) { $ordered.Add($keys[$i]) } }
        for ($i = 0; $i -lt $keys.Count; $i++) { if (-not $grants.Contains($i)) { $ordered.Add($keys[$i]) } }
        return , $ordered
    }
    return , $keys
}

# Read-DotEnv lists the names a .env file sets, reading it as the binary does.
function Read-DotEnv([string]$Text) {
    $keys = New-Object 'Collections.Generic.List[string]'
    $blank = [char[]]" `t"
    $lines = $Text.Split([char]"`n")
    for ($n = 0; $n -lt $lines.Length; $n++) {
        $s = $lines[$n]
        if ($s.EndsWith("`r", $Ordinal)) { $s = $s.Substring(0, $s.Length - 1) }
        if ($n -eq 0 -and $s.Length -and [int]$s[0] -eq 0xFEFF) { $s = $s.Substring(1) }
        $s = $s.TrimStart($blank)
        if ($s.StartsWith('export ', $Ordinal)) { $s = $s.Substring(7).TrimStart($blank) }
        if (-not $s.Length -or [int]$s[0] -eq 35) { continue }
        $e = $s.IndexOf([char]'=')
        if ($e -lt 1) { continue }
        $k = $s.Substring(0, $e).TrimEnd($blank)
        if ($k -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]*\z') { continue }
        $v = $s.Substring($e + 1).TrimStart($blank)
        if ($v.Length -and [int]$v[0] -eq 39) {
            if ($v.IndexOf([char]39, 1) -lt 0) { continue }
        } elseif ($v.Length -and [int]$v[0] -eq 34) {
            $t = $v.Substring(1) -replace '\\.', ''
            for ($m = $n; $t.IndexOf([char]34) -lt 0; ) {
                if (++$m -ge $lines.Length) { break }
                $t = $lines[$m] -replace '\\.', ''
            }
            if ($m -ge $lines.Length) { continue }
            $n = $m
        }
        if ($k.Length -le 128) { $keys.Add($k) }
    }
    return , $keys
}

# Read-YamlKeys lists the top-level names of a YAML map, such as a secrets file.
# A value that runs over several lines is passed over.
function Get-YamlDepth([string]$Line) {
    $t = $Line -replace '"([^"\\]|\\.)*"', '' -replace "'[^']*'", '' -replace '(^|[ \t])#.*\z', ''
    return ($t -replace '[^\[{]', '').Length - ($t -replace '[^\]}]', '').Length
}

function Get-YamlUnquoted([string]$Text, [char]$Quote) {
    if ([int]$Quote -eq 34) { return $Text -replace '\\.', '' }
    return $Text.Replace("''", '')
}

function Read-YamlKeys([string]$Text) {
    $keys = New-Object 'Collections.Generic.List[string]'
    $blank = [char[]]" `t"
    $lines = $Text.Split([char]"`n")
    for ($n = 0; $n -lt $lines.Length; $n++) {
        $s = $lines[$n]
        if ($s.EndsWith("`r", $Ordinal)) { $s = $s.Substring(0, $s.Length - 1) }
        if ($n -eq 0 -and $s.Length -and [int]$s[0] -eq 0xFEFF) { $s = $s.Substring(1) }
        if (-not $s.Length) { continue }
        $q = [int]$s[0]
        if ($q -eq 34 -or $q -eq 39) {
            $e = $s.IndexOf($s[0], 1)
            if ($e -lt 0) { continue }
            $k = $s.Substring(1, $e - 1)
            $rest = $s.Substring($e + 1)
        } else {
            $e = $s.IndexOf([char]':')
            if ($e -lt 1) { continue }
            $k = $s.Substring(0, $e).TrimEnd($blank)
            $rest = $s.Substring($e)
        }
        if ($k -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]*\z') { continue }
        $rest = $rest.TrimStart($blank)
        if (-not $rest.Length -or [int]$rest[0] -ne 58) { continue }
        $v = $rest.Substring(1)
        if ($v.Length -and [int]$v[0] -ne 32 -and [int]$v[0] -ne 9) { continue }
        $v = $v.TrimStart($blank)
        while ($v.Length -and ([int]$v[0] -eq 33 -or [int]$v[0] -eq 38)) { $v = $v -replace '^[^ \t]*[ \t]*', '' }
        if ($v.Length -and ([int]$v[0] -eq 34 -or [int]$v[0] -eq 39)) {
            $c = $v[0]
            $t = Get-YamlUnquoted $v.Substring(1) $c
            while ($t.IndexOf($c) -lt 0 -and $n -lt $lines.Length - 1) { $t = Get-YamlUnquoted $lines[++$n] $c }
        } elseif ($v.Length -and ([int]$v[0] -eq 91 -or [int]$v[0] -eq 123)) {
            $d = Get-YamlDepth $v
            while ($d -gt 0 -and $n -lt $lines.Length - 1) { $d += Get-YamlDepth $lines[++$n] }
        }
        if ($k.Length -le 128) { $keys.Add($k) }
    }
    return , $keys
}

function Add-Skip([string]$Shown, [string]$Reason) {
    $entry = '{"path":' + (ConvertTo-Json1 $Shown) + ',"reason":' + (ConvertTo-Json1 $Reason) + '}'
    # The rule files left out have a budget of their own.
    if (-not $Reason.Equals('rule-file-limit', $Ordinal)) {
        $n = $Loose.GetByteCount($entry) + 1
        if ($script:Unlisted -or $script:SkippedBytes + $n -gt $MuMaxSkippedBytes) { $script:Unlisted++; return }
        $script:SkippedBytes += $n
    }
    $script:Skipped.Add($entry)
    $line = "skipped ${Shown}: $Reason"
    $script:SkipText.Add($line)
    if (-not $Reason.Equals('credential-file: metadata only', $Ordinal)) { $script:Later.Add($line) }
}

function Add-WalkNote([string]$Note) { $script:PNotes.Add($Note) }

function Save-Notes {
    $script:Notes.AddRange($script:PNotes)
    $script:PNotes.Clear()
}

function Add-Refusal([string]$Shown, [string]$Why) {
    Add-Skip $Shown $Why
    Add-WalkNote "${Why}: $Shown"
}

# Find-Entry looks at a path of the place without following a link anywhere
# below its root. It gives nothing when nothing is there, and Why when refused.
function Find-Entry($Place, [string]$Rel) {
    $d = $Place.Base
    $segs = $Rel.Split([char]'/')
    for ($i = 0; $i -lt $segs.Length - 1; $i++) {
        if (-not (Test-Searchable $d)) { return @{ Why = 'unreadable' } }
        $d = Join-Name $d $segs[$i]
        $st = Get-Stat $d
        if ($null -eq $st) { return $null }
        if ($st.Kind -ceq 'link') { return @{ Why = 'link' } }
        if ($st.Kind -cne 'dir') { return @{ Why = 'not-regular' } }
    }
    if (-not (Test-Searchable $d)) { return @{ Why = 'unreadable' } }
    $path = Join-Name $d $segs[$segs.Length - 1]
    $st = Get-Stat $path
    if ($null -eq $st) { return $null }
    return @{ Why = $null; Path = $path; Kind = $st.Kind; Stat = $st }
}

# Read-Checked reads at most Max bytes of a file and makes sure that what was
# opened is what was looked at.
function Read-Checked($Place, [string]$Path, [string]$Rel, [long]$Max) {
    $st = Get-Stat $Path
    if ($null -eq $st) { return @{ Why = 'unreadable' } }
    if ($st.Kind -cne 'file') { return @{ Why = 'not-regular' } }
    if ($Place.Uid -ge 0 -and $script:OS -cne 'windows' -and $st.Uid -ne $Place.Uid) { return @{ Why = 'foreign-owner' } }
    # With Owners, the owner is known only from the open file, and comes first.
    if ($null -eq $Place.Owners -and $st.Size -gt $Max) { return @{ Why = 'too-large' } }
    $f = $null
    try {
        $f = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite,Delete')
        if ($script:OS -cne 'windows') {
            $out = [object[]]@($f.SafeFileHandle, $null)
            if ($script:FStat.Invoke($null, $out) -ne 0) { return @{ Why = 'unreadable' } }
            $type = $out[1].GetType()
            $all = [Reflection.BindingFlags]'Instance,NonPublic,Public'
            if (([int]$type.GetField('Mode', $all).GetValue($out[1]) -band 0xF000) -ne 0x8000) { return @{ Why = 'not-regular' } }
            if ([int64]$type.GetField('Ino', $all).GetValue($out[1]) -ne $st.Ino) { return @{ Why = 'changed' } }
            if ($Place.Uid -ge 0 -and [int64]$type.GetField('Uid', $all).GetValue($out[1]) -ne $Place.Uid) { return @{ Why = 'foreign-owner' } }
        }
        if ($null -ne $Place.Owners) {
            if ($PSVersionTable.PSEdition -ceq 'Desktop') { $acl = $f.GetAccessControl() }
            else { $acl = [IO.FileSystemAclExtensions]::GetAccessControl($f) }
            if ($Place.Owners -cnotcontains $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value) { return @{ Why = 'foreign-owner' } }
        }
        $read = New-Object IO.MemoryStream
        $chunk = New-Object byte[] 65536
        while ($read.Length -le $Max -and ($n = $f.Read($chunk, 0, $chunk.Length)) -gt 0) { $read.Write($chunk, 0, $n) }
        if ($read.Length -gt $Max) { return @{ Why = 'too-large' } }
        $now = Find-Entry $Place $Rel
        if ($null -eq $now -or $now.Why -or $now.Kind -cne 'file' -or $now.Stat.Ino -ne $st.Ino) { return @{ Why = 'changed' } }
        return @{ Why = $null; Bytes = $read.ToArray(); Stat = $st }
    } catch {
        return @{ Why = 'unreadable' }
    } finally {
        if ($f) { $f.Dispose() }
    }
}

function Get-Mode([int]$Perm) { return '0' + [Convert]::ToString($Perm, 8).PadLeft(3, [char]'0') }

function Get-LinkTarget([string]$Path) {
    $target = $null
    try { $target = (New-Object IO.FileInfo $Path).LinkTarget } catch { $target = $null }
    if ($null -eq $target) {
        try { $target = [string](@((Get-Item -LiteralPath $Path -Force).Target)[0]) } catch { $target = '' }
    }
    return $target
}

function Add-Link([string]$Path, [string]$Shown) {
    $target = Get-LinkTarget $Path
    $entry = '{"path":' + (ConvertTo-Json1 $Shown) + ',"target":' + (ConvertTo-Json1 $target) + '}'
    Add-Skip $Shown 'link: not followed'
    if ($script:Unlisted) { return }
    $script:SkippedBytes += $Loose.GetByteCount($entry) + 1
    $script:Links.Add($entry)
}

# Add-Credential records a credential file: its metadata and the names of its
# keys, never a value.
function Add-Credential($Place, $Rule, $Entry, [string]$Shown, [string]$Rel) {
    $st = Get-Stat $Entry.Path
    if ($null -eq $st) { Add-Refusal $Shown 'unreadable'; return }
    $meta = '"mode":"' + (Get-Mode $st.Perm) + '",'
    if ($st.Uid -ge 0) { $meta += '"uid":' + $st.Uid + ',' }
    $meta += '"size":' + $st.Size + ',"mtime":"' + (Get-MTime $Entry.Path) + '"'
    $jkeys = ''
    $format = $Rule[5]
    if ($format -ceq 'json' -or $format -ceq 'json5' -or $format -ceq 'env' -or $format -ceq 'yaml') {
        $r = Read-Checked $Place $Entry.Path $Rel ([Math]::Min(1048576, $MuMaxFile))
        if ($r.Why) { Add-WalkNote "$($r.Why): $Shown" }
        elseif (Test-Utf8 $r.Bytes) {
            $text = $Utf8.GetString($r.Bytes)
            if ($format -ceq 'env') { $names = Read-DotEnv $text }
            elseif ($format -ceq 'yaml') { $names = Read-YamlKeys $text }
            else { $names = Read-Json5 $text 'keys' }
            if ($null -ne $names) {
                $listed = New-Object 'Collections.Generic.List[string]'
                foreach ($name in $names) {
                    if ($script:AnyShape.IsMatch(($name -replace '[\x00\r\n]', ' '))) { continue }
                    if ($listed.Count -ge $MuMaxKeys) {
                        $script:Notes.Add("too-many keys in ${Shown}: only the first $MuMaxKeys are listed")
                        break
                    }
                    $listed.Add((ConvertTo-Json1 $name))
                }
                if ($listed.Count) { $jkeys = ',"json_keys":[' + [string]::Join(',', $listed) + ']' }
            }
        }
    }
    $entry = '{"path":' + (ConvertTo-Json1 $Shown) + ',' + $meta + $jkeys + '}'
    $n = $Loose.GetByteCount($entry) + 1
    if ($script:FileBytes + $n -le $MuMaxFileBytes) {
        $script:FileBytes += $n
        $script:Creds.Add($entry)
    } else {
        $script:Notes.Add("the bundle holds at most $MuMaxFileBytes bytes of file entries; not every credential file is listed")
    }
    Add-Skip $Shown 'credential-file: metadata only'
}

# Add-LeftProjects names the listed projects that were left out.
function Add-LeftProjects {
    $named = 0
    foreach ($p in $script:LeftProjects) {
        if ($named -ge $MuMaxNamedProjects) { break }
        $clean = Get-Clean $p
        if ($script:Seen.Contains($clean)) { continue }
        if ($Loose.GetByteCount((ConvertTo-Json1 $p)) -gt $MuMaxNamedPath) { continue }
        [void]$script:Seen.Add($clean)
        $named++
        Add-Skip $p 'project-left-out'
    }
}

# Add-StateProjects adds the projects named in a state file.
function Add-StateProjects([string]$Text, [string]$Shown) {
    $names = Read-Json5 $Text 'projects'
    if ($null -eq $names) { return }
    $uniq = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $least = ''
    $leftOut = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($name in $names) {
        if ($name.IndexOfAny([char[]]@(10, 13)) -ge 0) {
            $script:Notes.Add("bad-path: a project name with a line break in $Shown")
            continue
        }
        if ($name.IndexOf([char]0) -ge 0 -or $Loose.GetByteCount($name) -ge 4096) { continue }
        if ($script:OS -ceq 'windows') {
            if ($name -cnotmatch '^[\x00-\x7F]:[/\\][\s\S]') { continue }
            $name = $name.Replace('\', '/')
        } elseif (-not $name.StartsWith('/', $Ordinal) -or -not (Get-Clean $name).Equals($name, $Ordinal)) { continue }
        if ($uniq.Contains($name)) { continue }
        if ($uniq.Count -ge $MuMaxProjects) {
            if ($leftOut.Add($name)) { $script:LeftProjects.Add($name) }
            if ($leftOut.Count -lt $MuMaxCut) { continue }
            $least = 'at least '
            break
        }
        [void]$uniq.Add($name)
        $script:Projects.Add($name)
    }
    if ($leftOut.Count) {
        $script:Notes.Add("too-many projects in ${Shown}: only the first $($uniq.Count) were read; left out: $least$($leftOut.Count)")
    }
}

# Add-File takes the file at a path of the place, if it may be copied.
function Add-File($Place, $Rule, [string]$Rel) {
    $shown = $Place.Disp + $Rel
    $e = Find-Entry $Place $Rel
    if ($null -eq $e) { return }
    if ($e.Why) { Add-Refusal $shown $e.Why; return }
    # A folder that is a project of its own is reached from the one above too.
    if (-not $script:Taken.Add($shown)) { return }
    if ($Loose.GetByteCount($shown) -gt $MuMaxPath) { Add-Skip $shown 'path-too-long'; return }
    if ($e.Kind -ceq 'link') { Add-Link $e.Path $shown; return }
    if ($Rule[7] -ceq 'metadata') { Add-Credential $Place $Rule $e $shown $Rel; return }
    # Rule and instruction files are counted by tool and place. A file that can
    # declare servers is not counted.
    $count = $null
    $tool = Get-RuleTool $Rule[3] $shown
    if ($tool -and $e.Kind -ceq 'file') {
        $key = $Rule[1] + "`t" + $tool + "`t" + $Place.Disp
        if (-not $script:RuleFiles.TryGetValue($key, [ref]$count)) {
            $where = $Place.Disp
            if ($where.EndsWith('/', $Ordinal)) { $where = $where.Substring(0, $where.Length - 1) }
            if (-not $where) { $where = '/' }
            $count = @{ Tool = $tool; Where = $where; Kept = 0; Left = 0; Stopped = $false }
            $script:RuleFiles.Add($key, $count)
        }
        if ($count.Kept -ge $MuMaxRuleFiles) {
            if (-not $count.Left) { $script:CutRules.Add($count) }
            $count.Left++
            $script:Cut++
            $count.Stopped = $script:Cut -ge $MuMaxCut
            Add-CutName $shown
            return
        }
    }
    if ($script:Files.Count -ge $MuMaxFiles) {
        $script:Full = $true
        $script:Notes.Add("the bundle holds at most $MuMaxFiles files; the rest were not read")
        return
    }
    Write-Say "reading $shown"
    $r = Read-Checked $Place $e.Path $Rel $MuMaxFile
    if ($r.Why) { Add-Refusal $shown $r.Why; return }
    if (-not (Test-Utf8 $r.Bytes)) { Add-Skip $shown 'not-text'; return }
    $text = $Utf8.GetString($r.Bytes)
    if ($Rule[3] -ceq 'claude-code/state' -and $Rel.Equals('.claude.json', $Ordinal)) { Add-StateProjects $text $shown }
    $text = Get-Redacted $text
    if ($null -eq $text) { Add-Skip $shown 'redaction-unstable'; return }
    [byte[]]$content = $Loose.GetBytes($text)
    $truncated = ''
    if ($Rule[6] -ceq 'instructions' -and $content.Length -gt $MuInstructionBytes) {
        $n = $MuInstructionBytes
        $last = [Array]::LastIndexOf($content, [byte]10, $n - 1)
        if ($last -ge 0) { $n = $last + 1 }
        $cut = New-Object byte[] $n
        [Array]::Copy($content, 0, $cut, 0, $n)
        $content = $cut
        $truncated = ',"truncated":true'
    }
    # A placeholder can be longer than the secret it stands for.
    if ($content.Length -gt $MuMaxMember) { Add-Skip $shown 'too-large'; return }
    $siblings = ''
    if ($Rule[3].EndsWith('skill', $Ordinal) -and ($Rel.Equals('SKILL.md', $Ordinal) -or $Rel.EndsWith('/SKILL.md', $Ordinal))) {
        $dir = ''
        if ($Rel.Contains('/')) { $dir = $Rel.Substring(0, $Rel.LastIndexOf([char]'/')) }
        $siblings = Get-SkillNames $Place $dir
    }
    $who = ''
    if ($Place.User) { $who = '"user":' + (ConvertTo-Json1 $Place.User) + ',' }
    if ($Place.Project) { $who += '"project":' + (ConvertTo-Json1 $Place.Project) + ',' }
    $uid = ''
    if ($r.Stat.Uid -ge 0) { $uid = '"uid":' + $r.Stat.Uid + ',' }
    $entry = '{"n":' + ($script:Contents.Count + 1) + ',"path":' + (ConvertTo-Json1 $shown) +
        ',"kind":"' + $Rule[3] + '","scope":"' + $Rule[4] + '",' + $who +
        '"sha256":"' + (Get-Sha256 $content) + '","size":' + $content.Length + ',"orig_size":' + $r.Stat.Size +
        ',"mode":"' + (Get-Mode $r.Stat.Perm) + '",' + $uid + '"mtime":"' + (Get-MTime $e.Path) + '"' + $truncated
    if (-not (Test-Room $content.Length ($Loose.GetByteCount($entry) + 2))) { return }
    $script:Contents.Add($content)
    $script:Files.Add($entry + $siblings + '}')
    if ($null -ne $count) { $count.Kept++ }
}

# Test-Room spends the bundle's budgets on a file and its entry, and stops the
# reading when one is spent.
function Test-Room([long]$Size, [long]$Entry) {
    if ($script:ContentBytes + $Size -gt $MuMaxContent) {
        $script:Notes.Add("the bundle holds at most $MuMaxContent bytes of files; the rest were not read")
    } elseif ($script:FileBytes + $Entry -gt $MuMaxFileBytes) {
        $script:Notes.Add("the bundle holds at most $MuMaxFileBytes bytes of file entries; the rest were not read")
    } else {
        $script:ContentBytes += $Size
        $script:FileBytes += $Entry
        return $true
    }
    $script:Full = $true
    return $false
}

# Get-RuleTool is the tool a rule or instruction file counts for, or ''.
function Get-RuleTool([string]$Kind, [string]$Shown) {
    if ($Kind -ceq 'copilot/instructions' -and $Shown.IndexOf('/.github/agents/', [StringComparison]::OrdinalIgnoreCase) -ge 0) { return '' }
    if (@('claude-code/instructions', 'cursor/rules', 'copilot/instructions', 'codex/instructions', 'gemini/instructions',
            'windsurf/rules', 'cline/rules', 'roo/rules', 'continue/rules', 'goose/hints', 'zed/instructions',
            'jetbrains/rules') -ccontains $Kind) {
        return $Kind.Substring(0, $Kind.IndexOf([char]'/'))
    }
    return ''
}

# Add-CutName names a rule file left out while there is room; after that the
# rest are only counted, as is a path too long to repeat.
function Add-CutName([string]$Shown) {
    if ($script:NamesFull) { return }
    $bytes = $Loose.GetByteCount((ConvertTo-Json1 $Shown))
    if ($bytes -gt $MuMaxNamedPath) { return }
    if ($script:Named -ge $MuMaxNamed -or $script:NamedBytes + $bytes + 1 -gt $MuMaxNamedBytes) {
        $script:NamesFull = $true
        return
    }
    $script:Named++
    $script:NamedBytes += $bytes + 1
    Add-Skip $Shown 'rule-file-limit'
}

# Add-RuleNotes counts the rule files left out, ahead of the other notes.
function Add-RuleNotes {
    $at = 0
    $left = 0
    foreach ($c in $script:CutRules) {
        $left += $c.Left
        $least = ''
        if ($c.Stopped) { $least = 'at least ' }
        $script:Notes.Insert($at, "too-many rule or instruction files of $($c.Tool) under $($c.Where): only the first $MuMaxRuleFiles were read; left out: $least$($c.Left)")
        $at++
    }
    if ($left -gt $script:Named) {
        $script:Notes.Insert($at, "too-many rule or instruction files were left out to name: only $($script:Named) of them are named")
        $at++
    }
    if ($script:Unlisted) {
        $script:Notes.Insert($at, "too-many skipped paths to list: $($script:Unlisted) more are counted here and not listed")
    }
}

# Get-FlagProjects is the first distinct --projects, in the order given.
function Get-FlagProjects($Paths) {
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $left = 0
    foreach ($p in $Paths) {
        if (-not $p) { continue }
        if ($p.IndexOf([char]13) -ge 0) { $script:Notes.Add('bad-path: a project name with a line break in --projects'); continue }
        $name = $p
        if ($script:OS -ceq 'windows') { $name = $p.Replace('\', '/') }
        if (-not $seen.Add((Get-Clean $name))) { continue }
        if ($seen.Count -gt $MuMaxProjects) { $left++ } else { $p }
    }
    if ($left) { $script:Notes.Add("too-many projects in --projects: only the first $MuMaxProjects were read; left out: $left") }
}

# Get-SkillNames gives the manifest members that name the files beside a
# SKILL.md in Dir, level by level. Nothing is opened.
function Get-SkillNames($Place, [string]$Dir) {
    $root = $Place.Base
    if ($Dir) {
        $e = Find-Entry $Place $Dir
        if ($null -eq $e -or $e.Why -or $e.Kind -cne 'dir') { return ',"siblings_cut":true' }
        $root = $e.Path
    }
    $listed = New-Object 'Collections.Generic.List[string]'
    $cut = $false
    $full = $false
    $level = New-Object 'Collections.Generic.List[string]'
    $level.Add('')
    for ($depth = 0; $level.Count -and -not $full; $depth++) {
        $next = New-Object 'Collections.Generic.List[string]'
        foreach ($sub in $level) {
            if ($full) { break }
            $folder = $root
            if ($sub) { foreach ($seg in $sub.Split([char]'/')) { $folder = Join-Name $folder $seg } }
            if (-not (Test-Readable $folder) -or -not (Test-Searchable $folder)) { $cut = $true; continue }
            $names = New-Object 'Collections.Generic.List[string]'
            $order = New-Object 'Collections.Generic.List[string]'
            try {
                foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($folder)) {
                    $name = [IO.Path]::GetFileName($path)
                    $lost = $name.IndexOf([char]0xFFFD) -ge 0 -and $null -eq (Get-Stat (Join-Name $folder $name))
                    if ($lost -or $name.IndexOf([char]10) -ge 0) { $cut = $true; continue }
                    $names.Add($name)
                    $order.Add([BitConverter]::ToString($Loose.GetBytes($name)))
                }
            } catch {
                $cut = $true
                continue
            }
            [string[]]$keys = $order.ToArray()
            [string[]]$sorted = $names.ToArray()
            [Array]::Sort($keys, $sorted, [StringComparer]::Ordinal)
            $count = $sorted.Length
            if ($count -gt $MuMaxEntries) { $cut = $true; $count = $MuMaxEntries }
            for ($i = 0; $i -lt $count; $i++) {
                $name = $sorted[$i]
                $rel = $name
                if ($sub) { $rel = "$sub/$name" }
                if ($rel.Equals('SKILL.md', $Ordinal)) { continue }
                $st = Get-Stat (Join-Name $folder $name)
                if ($null -eq $st) { $cut = $true; continue }
                if ($st.Kind -cne 'file') {
                    if ($st.Kind -ceq 'dir' -and $depth -lt 2) { $next.Add($rel); continue }
                    $rel += '/'
                }
                # A name that looks like a secret, or is too long, is left out.
                if ($Loose.GetByteCount($rel) -gt 255 -or $script:AnyShape.IsMatch($rel)) { $cut = $true; continue }
                $quoted = ConvertTo-Json1 $rel
                $cost = $Loose.GetByteCount($quoted) + 1
                if ($listed.Count -ge 100 -or $script:SiblingBytes + $cost -gt $MuMaxSiblingBytes) { $cut = $true; $full = $true; break }
                $script:SiblingBytes += $cost
                $listed.Add($quoted)
            }
        }
        $level = $next
    }
    $members = ''
    if ($listed.Count) { $members = ',"siblings":[' + [string]::Join(',', $listed) + ']' }
    if ($cut) { $members += ',"siblings_cut":true' }
    return $members
}

# Find-Names lists, in byte order, the paths under Dir whose last name matches
# Segment; More means further segments follow, so only directories do.
function Find-Names($Place, [string]$Dir, [string]$Segment, [bool]$More, [bool]$Lead) {
    $found = New-Object 'Collections.Generic.List[string]'
    $where = $Dir
    if (-not $where) { $where = '.' }
    $full = $Place.Base
    if ($Dir) {
        $e = Find-Entry $Place $Dir
        if ($null -eq $e) { return , $found }
        if ($e.Why) { Add-WalkNote "$($e.Why): $($Place.Disp)$Dir"; return , $found }
        if ($e.Kind -cne 'dir') { Add-WalkNote "not-regular: $($Place.Disp)$Dir"; return , $found }
        $full = $e.Path
    }
    $names = New-Object 'Collections.Generic.List[string]'
    $order = New-Object 'Collections.Generic.List[string]'
    $have = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    try {
        foreach ($path in [IO.Directory]::EnumerateFileSystemEntries($full)) {
            $name = [IO.Path]::GetFileName($path)
            # A name that is not UTF-8 cannot be written back, so it cannot be opened.
            $lost = $name.IndexOf([char]0xFFFD) -ge 0 -and $null -eq (Get-Stat (Join-Name $full $name))
            if ($lost -or $name.IndexOf([char]10) -ge 0 -or -not $have.Add($name)) { Add-WalkNote "bad-path: $($Place.Disp)$where"; continue }
            $names.Add($name)
            $order.Add([BitConverter]::ToString($Loose.GetBytes($name)))
        }
    } catch {
        Add-WalkNote "unreadable: $($Place.Disp)$where"
        return , $found
    }
    [string[]]$keys = $order.ToArray()
    [string[]]$sorted = $names.ToArray()
    [Array]::Sort($keys, $sorted, [StringComparer]::Ordinal)
    $count = $sorted.Length
    if ($count -gt $MuMaxEntries) {
        Add-WalkNote "too-many: $($Place.Disp)$where"
        $count = $MuMaxEntries
    }
    $searchable = Test-Searchable $full
    $like = New-Object Text.RegularExpressions.Regex(('^' + [regex]::Escape($Segment).Replace('\*', '.*') + '\z'), [Text.RegularExpressions.RegexOptions]'Singleline,CultureInvariant')
    for ($i = 0; $i -lt $count; $i++) {
        $name = $sorted[$i]
        $rel = $name
        if ($Dir) { $rel = "$Dir/$name" }
        if (-not $searchable) { Add-WalkNote "unreadable: $($Place.Disp)$rel"; continue }
        if (-not $like.IsMatch($name)) { continue }
        $st = Get-Stat (Join-Name $full $name)
        if ($null -eq $st -or (($st.Kind -ceq 'dir') -ne $More)) { continue }
        # A leading "*" passes over node_modules and homes.
        if ($Lead -and ($name -ceq 'node_modules' -or (Test-Home (Join-Name $full $name)))) { continue }
        $found.Add($rel)
    }
    return , $found
}

# Test-Stopped says that the rule files of an entry are no longer looked for:
# its tool and place are past their limit, and enough files were left out.
function Test-Stopped($Place, $Rule, [string]$Pattern) {
    $tool = Get-RuleTool $Rule[3] ($Place.Disp + $Pattern)
    $count = $null
    return $tool -and $script:RuleFiles.TryGetValue($Rule[1] + "`t" + $tool + "`t" + $Place.Disp, [ref]$count) -and $count.Stopped
}

# Read-Entry reads the paths that one allowlist path names in the place.
function Read-Entry($Place, $Rule, [string]$Pattern) {
    # A leading "*" marks an entry that looks for nested folders.
    if ($Pattern.StartsWith('*/', $Ordinal) -ne $script:InNested) { return }
    if (Test-Stopped $Place $Rule $Pattern) { return }
    $segs = $Pattern.Split([char]'/')
    $current = New-Object 'Collections.Generic.List[string]'
    $current.Add('')
    $capped = $false
    $lead = $true
    for ($i = 0; $i -lt $segs.Length; $i++) {
        if ($segs[$i] -cne '*') { $lead = $false }
        $next = New-Object 'Collections.Generic.List[string]'
        foreach ($base in $current) {
            if ($segs[$i].IndexOf([char]'*') -lt 0) {
                if ($base) { $next.Add($base + '/' + $segs[$i]) } else { $next.Add($segs[$i]) }
                continue
            }
            foreach ($p in (Find-Names $Place $base $segs[$i] ($i -lt $segs.Length - 1) $lead)) { $next.Add($p) }
        }
        if ($next.Count -gt $MuMaxMatches) {
            $next.RemoveRange($MuMaxMatches, $next.Count - $MuMaxMatches)
            $capped = $true
        }
        $current = $next
    }
    if ($capped) {
        $under = $Place.Disp
        if ($under.EndsWith('/', $Ordinal)) { $under = $under.Substring(0, $under.Length - 1) }
        if (-not $under) { $under = '/' }
        $script:Notes.Add("too-many matches of ${Pattern}: only the first $MuMaxMatches under $under were read")
    }
    foreach ($rel in $current) {
        if ($script:Full -or (Test-Stopped $Place $Rule $Pattern)) { return }
        Add-File $Place $Rule $rel
    }
}

function Read-Place($Place, [string]$Root) {
    $script:PNotes.Clear()
    foreach ($rule in $MuAllow) {
        if (-not (',' + $rule[0] + ',').Contains(",$($script:OS),") -or $rule[1] -cne $Root) { continue }
        $pattern = $rule[2]
        if ($Root -ceq 'fixed') { $pattern = $pattern.Substring($pattern.IndexOf([char]'/') + 1) }
        Read-Entry $Place $rule $pattern
        if ($Root -ceq 'fixed') { Save-Notes }
    }
}

function Get-Base([string]$Full) {
    $b = $Full.TrimEnd([char]'/')
    if (-not $b -or $b.EndsWith(':', $Ordinal)) { return $b + '/' }
    return $b
}

# A drive, a share or the Unix root: no user's home.
$MuVolume = '\A(?://[^/]+/[^/]+|[A-Za-z]:)'

# Resolve-Links follows every link in a full path; null when it cannot.
function Resolve-Links([string]$Path) {
    $vol = ''
    if ($script:OS -ceq 'windows') {
        try { $Path = [IO.Path]::GetFullPath($Path).Replace('\', '/') } catch { return $null }
        if ($Path -match $MuVolume) { $vol = $Matches[0] }
    }
    $done = $vol
    $hops = 0
    $rest = New-Object 'Collections.Generic.List[string]'
    $rest.AddRange([string[]]$Path.Substring($vol.Length).Split([char]'/'))
    while ($rest.Count -gt 0) {
        $seg = $rest[0]
        $rest.RemoveAt(0)
        if ($seg.Length -eq 0 -or $seg.Equals('.', $Ordinal)) { continue }
        if ($seg.Equals('..', $Ordinal)) {
            $i = $done.LastIndexOf([char]'/')
            if ($i -ge $vol.Length) { $done = $done.Substring(0, $i) }
            continue
        }
        $next = "$done/$seg"
        $st = Get-Stat $next
        if ($null -eq $st) { return $null }
        if ($st.Kind -cne 'link') { $done = $next; continue }
        $to = Get-LinkTarget $next
        if (-not $to -or ++$hops -gt 255) { return $null }
        if ($script:OS -ceq 'windows') { $to = $to.Replace('\', '/') }
        if ($script:OS -ceq 'windows' -and $to -match $MuVolume) {
            $vol = $Matches[0]
            $done = $vol
            $to = $to.Substring($vol.Length)
        } elseif ($to.StartsWith('/', $Ordinal)) { $done = $vol }
        $rest.InsertRange(0, [string[]]$to.Split([char]'/'))
    }
    if ($done.Equals($vol, $Ordinal)) { return "$vol/" }
    return $done
}

# Get-DirId names the folder a path leads to, the same however it is reached.
function Get-DirId([string]$Path) {
    $p = Resolve-Links $Path
    if ($null -eq $p) { return $null }
    if ($script:OS -ceq 'windows') {
        if (-not [IO.Directory]::Exists($p)) { return $null }
        return $p.TrimEnd([char]'/')
    }
    $st = Get-Stat $p
    if ($null -eq $st -or $st.Kind -cne 'dir') { return $null }
    return "$($st.Dev):$($st.Ino)"
}

# Test-Home reports whether a folder is some user's home, however it is reached.
function Test-Home([string]$Full) {
    $id = Get-DirId $Full
    return ($null -ne $id -and $script:Known.Contains($id))
}

# Test-Elsewhere reports whether a folder, its links resolved, lies in a user's
# home other than Own. A folder that cannot be resolved counts as one.
function Test-Elsewhere([string]$Dir, [string]$Own) {
    # On Windows a colon names a stream, another spelling of the same folder.
    if ($script:OS -ceq 'windows' -and $Dir.Substring(2).Contains(':')) { return $true }
    # Only a folder that would be read is judged; the rest are reported as unreadable.
    $st = Get-Stat $Dir
    if ($null -eq $st -or $st.Kind -cne 'dir' -or -not (Test-Readable $Dir)) { return $false }
    $a = Resolve-Links $Dir
    $mine = Get-DirId $Own
    if ($null -eq $a -or $null -eq $mine) { return $true }
    while (($i = $a.LastIndexOf([char]'/')) -ge 0 -and $a -notmatch ($MuVolume + '?/?\z')) {
        $id = Get-DirId $a
        if ($null -eq $id) { return $true }
        if ($id.Equals($mine, [StringComparison]::OrdinalIgnoreCase)) { return $false }
        if ($script:Known.Contains($id)) { return $true }
        $a = $a.Substring(0, $i)
    }
    return $false
}

# Get-Profiles reads the Windows profile list: whose a home folder is.
function Get-Profiles {
    if ($script:OS -cne 'windows') { return }
    $list = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
    foreach ($key in @(Get-ChildItem -LiteralPath $list -ErrorAction SilentlyContinue)) {
        if ($key.PSChildName -cnotmatch '\AS-1-[0-9-]+\z') { continue }
        $path = $key.GetValue('ProfileImagePath')
        if ($path -is [string] -and $path) { [pscustomobject]@{ Sid = $key.PSChildName; Path = $path } }
    }
}

# Get-HomeOwners is who may own the files of a home: the accounts the profile
# list gives it to, or else whoever owns the folder.
function Get-HomeOwners([string]$Full) {
    $mine = Get-DirId $Full
    if ($null -eq $mine) { throw 'home cannot be resolved' }
    $sids = @(foreach ($p in @(Get-Profiles)) {
        $id = Get-DirId $p.Path
        if ($null -ne $id -and $id.Equals($mine, [StringComparison]::OrdinalIgnoreCase)) { $p.Sid }
    })
    if ($sids.Count -gt 0) { return $sids }
    return (Get-Acl -LiteralPath $Full -ErrorAction Stop).GetOwner([Security.Principal.SecurityIdentifier]).Value
}

# Add-Project reads a project once, however often it is named. Own is the home
# whose state file named it, if one did.
function Add-Project([string]$Path, [string]$User, [long]$Uid, $Owners, [string]$Own) {
    if (-not $Path) { return }
    if ($script:OS -ceq 'windows') { $Path = $Path.Replace('\', '/') }
    $full = Get-FullPath $Path
    # Refused before it counts as read: the home it lies in may name it too.
    if ($Own -and (Test-Elsewhere $full $Own)) { Add-Skip $Path 'other-home'; return }
    if (-not $script:Seen.Add((Get-Clean $Path))) { return }
    $st = Get-Stat $full
    if ($null -eq $st -and $script:OS -ceq 'windows') {
        # Only a name that nothing is at is silent.
        try { [void][IO.File]::GetAttributes($full) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { }
        catch { Add-Skip $Path 'project-unreadable' }
        return
    }
    if ($null -eq $st) {
        # Nothing there is silent; a way there that is closed is not.
        for ($a = $full; ($i = $a.LastIndexOf([char]'/')) -gt 0; ) {
            $a = $a.Substring(0, $i)
            $up = Get-Stat $a
            if ($null -eq $up) { continue }
            if ($up.Kind -ceq 'link') {
                if (Test-Searchable $a) { return }
                continue
            }
            if ($up.Kind -cne 'dir' -or -not (Test-Searchable $a)) { Add-Skip $Path 'project-unreadable' }
            return
        }
        return
    }
    if ($st.Kind -cne 'dir' -or -not (Test-Readable $full)) { Add-Skip $Path 'project-unreadable'; return }
    $project = $Path
    if ($project.EndsWith('/', $Ordinal)) { $project = $project.Substring(0, $project.Length - 1) }
    $place = @{ Base = (Get-Base $full); Disp = "$project/"; User = $User; Project = $project; Uid = $Uid; Owners = $Owners }
    Read-Place $place 'project'
    Save-Notes
    # Nested folders are searched for later, and never in a home.
    if (-not (Test-Home $full)) { $script:Nested.Add($place) }
}

# Add-Home reads a home and queues the projects its state file names.
function Add-Home([string]$Path) {
    if ($script:OS -ceq 'windows') { $Path = $Path.Replace('\', '/') }
    $h = $Path
    while ($h.Length -gt 1 -and $h.EndsWith('/', $Ordinal)) { $h = $h.Substring(0, $h.Length - 1) }
    if (-not $h) { $user = '.' }
    elseif ($h.Equals('/', $Ordinal)) { $user = '/' }
    else { $user = $h.Substring($h.LastIndexOf([char]'/') + 1) }
    $full = $null
    $st = $null
    if ($Path) { $full = Get-FullPath $Path; $st = Get-Stat $full }
    if ($null -eq $st -or $st.Kind -cne 'dir' -or -not (Test-Readable $full)) {
        Add-Skip "~$user" 'home-unreadable'
        return
    }
    $uid = $script:MyUid
    if ($script:Privileged -and $script:OS -cne 'windows') {
        $own = Get-Stat (Join-Name $full '.')
        if ($null -eq $own) { Add-Skip "~$user" 'home-unreadable'; return }
        $uid = $own.Uid
    }
    $owners = $null
    if ($script:Privileged -and $script:OS -ceq 'windows') {
        try { $owners = @(Get-HomeOwners $full) } catch { Add-Skip "~$user" 'home-unreadable'; return }
    }
    $script:Users.Add((ConvertTo-Json1 $user))
    $script:Projects.Clear()
    Read-Place @{ Base = (Get-Base $full); Disp = "~$user/"; User = $user; Project = ''; Uid = $uid; Owners = $owners } 'home'
    Save-Notes
    foreach ($p in @($script:Projects.ToArray())) {
        $script:Queued.Add(@{ Path = $p; User = $user; Uid = $uid; Owners = $owners; Own = $full })
    }
}

# Folders beside the user homes that belong to no one user.
$MuNotHomes = @('Shared', 'Guest', '.localized', 'lost+found', 'Public', 'Default', 'Default User', 'All Users')

# Get-AllHomes lists every user home, for a run as root or Administrator.
# Linked also lists links to folders, to know whose a folder is.
function Get-AllHomes([switch]$Linked) {
    $bases = @('/Users', '/home')
    if ($script:OS -ceq 'windows') { $bases = @('C:/Users') }
    foreach ($base in $bases) {
        try { [string[]]$paths = @([IO.Directory]::EnumerateDirectories($base)) } catch { continue }
        [Array]::Sort($paths, [StringComparer]::Ordinal)
        foreach ($path in $paths) {
            $name = [IO.Path]::GetFileName($path)
            $skipped = $false
            foreach ($s in $MuNotHomes) { if ($s.Equals($name, $Ordinal)) { $skipped = $true } }
            if ($skipped) { continue }
            $st = Get-Stat "$base/$name"
            # A name that cannot be looked at is kept, so that it is reported.
            if ($Linked -or $null -eq $st -or $st.Kind -ceq 'dir') { "$base/$name" }
        }
    }
}

function Get-Arch {
    if ($script:OS -ceq 'windows') {
        $a = [string]$env:PROCESSOR_ARCHITEW6432
        if (-not $a) { $a = [string]$env:PROCESSOR_ARCHITECTURE }
    } else {
        $a = [string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    }
    $a = $a.ToLowerInvariant()
    if ($a -ceq 'x64') { return 'amd64' }
    if ($a -ceq 'x86') { return '386' }
    return $a
}

function Get-MachineId {
    if ($script:OS -cne 'linux') { return '' }
    $st = Get-Stat '/etc/machine-id'
    if ($null -eq $st -or $st.Kind -cne 'file' -or $st.Size -gt 256) { return '' }
    try { $id = [IO.File]::ReadAllText('/etc/machine-id') } catch { return '' }
    $id = $id.Replace([string][char]0, '').TrimEnd([char]10)
    if ($id -cnotmatch '\A[0-9a-f]{32}\z') { return '' }
    return $id
}

function Get-RanAs {
    if ($script:Privileged) { return 'root' }
    if ($script:OS -ceq 'windows') { $h = ([string]$env:USERPROFILE).Replace('\', '/') } else { $h = [string]$env:HOME }
    if (-not $h) { return '' }
    $h = Get-Clean $h
    return $h.Substring($h.LastIndexOf([char]'/') + 1)
}

function Get-Manifest([string]$Tenant, [string]$At, [string]$HostName) {
    $machine = Get-MachineId
    $m = New-Object Text.StringBuilder
    [void]$m.Append('{"schema":"' + $MuSchema + '","tenant":"' + $Tenant + '","bundle_kind":"host",')
    [void]$m.Append('"collector":{"kind":"script-ps1","version":"' + $MuCatalogVersion + '","catalog":"' + $MuCatalogVersion + '","redaction":"textual/' + $MuRulesVersion + '"},')
    [void]$m.Append('"collection_key_id":"' + $script:KeyId + '","collected_at":"' + $At + '","host":{"hostname":' + (ConvertTo-Json1 $HostName) + ',')
    if ($machine) { [void]$m.Append('"machine_id":"' + $machine + '","machine_id_present":true,') }
    else { [void]$m.Append('"machine_id_present":false,') }
    [void]$m.Append('"os":"' + $script:OS + '","arch":' + (ConvertTo-Json1 (Get-Arch)))
    if ($script:Users.Count) { [void]$m.Append(',"users":[' + [string]::Join(',', $script:Users) + ']') }
    $ranas = Get-RanAs
    if ($ranas) { [void]$m.Append(',"ran_as":' + (ConvertTo-Json1 $ranas)) }
    [void]$m.Append('},"limits":{"max_file":' + $MuMaxFile + ',"max_files":' + $MuMaxFiles + ',"max_depth":12},"files":[' + [string]::Join(',', $script:Files) + ']')
    if ($script:Links.Count) { [void]$m.Append(',"links":[' + [string]::Join(',', $script:Links) + ']') }
    [void]$m.Append(',"skipped":[' + [string]::Join(',', $script:Skipped) + ']')
    if ($script:Creds.Count) { [void]$m.Append(',"credential_files":[' + [string]::Join(',', $script:Creds) + ']') }
    [void]$m.Append("}`n")
    return $m.ToString()
}

# Select-Lines keeps the lines, in order, until one does not fit in the room
# left for notes.txt.
function Select-Lines($Lines) {
    $full = $false
    foreach ($line in $Lines) {
        $n = $Loose.GetByteCount($line)
        if (-not $full -and $n -le $script:Room) { $script:Room -= $n; $line }
        else { $full = $true; $script:Dropped++ }
    }
}

# Get-NotesText is notes.txt: what was skipped, then the notes, each on a line
# of its own. Too long for a bundle, the list of skipped files is cut first.
function Get-NotesText {
    $head = "Collected by muster $MuCatalogVersion`n"
    # A line break in a name must not start a line of its own.
    $skipped = @(foreach ($line in $script:SkipText) { $line.Replace([char]13, [char]63).Replace([char]10, [char]63) + "`n" })
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $notes = @(foreach ($note in $script:Notes) {
            if ($seen.Add($note)) { 'note ' + $note.Replace([char]13, [char]63).Replace([char]10, [char]63) + "`n" }
        })
    $size = $Loose.GetByteCount($head)
    foreach ($line in $skipped + $notes) { $size += $Loose.GetByteCount($line) }
    $script:Dropped = 0
    if ($size -gt $MuMaxNotes) {
        $script:Room = $MuMaxNotes - $Loose.GetByteCount($head) - 100
        $notes = @(Select-Lines $notes)
        $skipped = @(Select-Lines $skipped)
    }
    $out = $head + [string]::Join('', [string[]]$skipped) + [string]::Join('', [string[]]$notes)
    if ($script:Dropped) { $out += "note too-many lines for notes.txt: $($script:Dropped) are not listed`n" }
    return $out
}

function Set-Ascii([byte[]]$Header, [int]$At, [string]$Text) {
    [void][Text.Encoding]::ASCII.GetBytes($Text, 0, $Text.Length, $Header, $At)
}

function Add-TarMember($Tar, [string]$Name, [byte[]]$Data, [long]$Epoch) {
    $h = New-Object byte[] 512
    Set-Ascii $h 0 $Name
    Set-Ascii $h 100 "0000400`0"
    Set-Ascii $h 108 "0000000`0"
    Set-Ascii $h 116 "0000000`0"
    Set-Ascii $h 124 ([Convert]::ToString([long]$Data.Length, 8).PadLeft(11, [char]'0') + "`0")
    Set-Ascii $h 136 ([Convert]::ToString($Epoch, 8).PadLeft(11, [char]'0') + "`0")
    Set-Ascii $h 148 '        '
    Set-Ascii $h 156 '0'
    Set-Ascii $h 257 "ustar`000"
    Set-Ascii $h 329 "0000000`0"
    Set-Ascii $h 337 "0000000`0"
    $sum = 0
    foreach ($byte in $h) { $sum += $byte }
    Set-Ascii $h 148 ([Convert]::ToString($sum, 8).PadLeft(6, [char]'0') + "`0 ")
    $Tar.Write($h, 0, 512)
    $Tar.Write($Data, 0, $Data.Length)
    $pad = (512 - $Data.Length % 512) % 512
    if ($pad) { $Tar.Write((New-Object byte[] $pad), 0, $pad) }
}

function Get-Archive([string]$Manifest, [string]$Notes, [long]$Epoch) {
    $tar = New-Object IO.MemoryStream
    Add-TarMember $tar 'bundle.json' $Loose.GetBytes($Manifest) $Epoch
    Add-TarMember $tar 'notes.txt' $Loose.GetBytes($Notes) $Epoch
    for ($i = 0; $i -lt $script:Contents.Count; $i++) {
        Add-TarMember $tar ('files/{0:d6}' -f ($i + 1)) $script:Contents[$i] $Epoch
    }
    $tar.Write((New-Object byte[] 1024), 0, 1024)
    $all = $tar.ToArray()
    $packed = Compress-Bytes $all $all.Length ([IO.Compression.CompressionLevel]::Optimal)
    # Import refuses a bundle that packs too well: then it is not packed.
    if (Test-PacksTooWell $all) {
        $packed = Compress-Bytes $all $all.Length ([IO.Compression.CompressionLevel]::NoCompression)
        if ($all.Length -gt 4 * $packed.Length) { Stop-Muster 'cannot write the bundle: import would refuse how well it packs' 1 }
    }
    return , $packed
}

# Compress-Bytes is the gzip of the first Count bytes.
function Compress-Bytes([byte[]]$Bytes, [int]$Count, $Level) {
    $gz = New-Object IO.MemoryStream
    $z = New-Object IO.Compression.GZipStream($gz, $Level, $true)
    $z.Write($Bytes, 0, $Count)
    $z.Dispose()
    return , $gz.ToArray()
}

# Test-PacksTooWell says whether import would refuse the gzip of the bytes: past
# 1 MiB it takes at most 100 bytes for each byte read, at every point, so
# growing lengths are tried, with a margin.
function Test-PacksTooWell([byte[]]$Bytes) {
    if ($Bytes.Length -le 1048576) { return $false }
    $at = 1048576
    while ($true) {
        $packed = (Compress-Bytes $Bytes $at ([IO.Compression.CompressionLevel]::Optimal)).Length
        $next = [Math]::Min($Bytes.Length, $at + [int][Math]::Floor($at / 4))
        if ($next -gt 80 * $packed) { return $true }
        if ($at -ge $Bytes.Length) { return $false }
        $at = $next
    }
}

# Get-BundleName is tenant, host and time, with the host cut down to a safe name.
function Get-BundleName([string]$Tenant, [string]$HostName, [string]$Stamp) {
    $b = New-Object Text.StringBuilder
    foreach ($c in $HostName.ToCharArray()) {
        $n = [int]$c
        if ($n -ge 65 -and $n -le 90) { $n += 32 }
        if (($n -ge 97 -and $n -le 122) -or ($n -ge 48 -and $n -le 57)) { [void]$b.Append([char]$n) }
        elseif ($b.Length -and $b[$b.Length - 1] -ne [char]'-') { [void]$b.Append('-') }
    }
    $part = $b.ToString()
    if ($part.Length -gt 40) { $part = $part.Substring(0, 40) }
    $part = $part.TrimEnd([char]'-')
    if (-not $part) { $part = 'host' }
    return "$Tenant-$part-$Stamp.muster.tgz"
}

# New-PrivateDirectory makes a directory and its missing parents, each owner only.
function New-PrivateDirectory([string]$Dir) {
    if ($script:OS -ceq 'windows') { [void][IO.Directory]::CreateDirectory($Dir); return }
    $mode = [Enum]::ToObject(('System.IO.UnixFileMode' -as [type]), 448)
    $at = ''
    foreach ($seg in $Dir.Split([char]'/')) {
        if (-not $seg) { continue }
        $at += "/$seg"
        if (-not [IO.Directory]::Exists($at)) { [void][IO.Directory]::CreateDirectory($at, $mode) }
    }
}

# Write-Private makes a new file that only its owner can read.
function Write-Private([string]$Path, [byte[]]$Data) {
    if ($script:OS -ceq 'windows') {
        $f = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write)
    } else {
        $o = New-Object IO.FileStreamOptions
        $o.Mode = [IO.FileMode]::CreateNew
        $o.Access = [IO.FileAccess]::Write
        $o.UnixCreateMode = [Enum]::ToObject(('System.IO.UnixFileMode' -as [type]), 384)
        $f = New-Object IO.FileStream($Path, $o)
    }
    try { $f.Write($Data, 0, $Data.Length) } finally { $f.Dispose() }
}

function Save-Bundle([string]$Dir, [string]$Name, [byte[]]$Data) {
    $dest = Join-Name $Dir $Name
    foreach ($t in @($dest, "$dest.sha256")) {
        if ($null -ne (Get-Stat $t)) { Stop-Muster "cannot write ${Name}: the file exists" 1 }
    }
    try { Write-Private $dest $Data } catch { Stop-Muster "cannot write $Name" 1 }
    $sum = Get-Sha256 $Data
    try { Write-Private "$dest.sha256" $Loose.GetBytes("$sum  $Name`n") } catch { Stop-Muster "cannot write $Name.sha256" 1 }
    return $sum
}

# Get-Tenant takes --tenant, MUSTER_TENANT or the kit's folder name, in that order.
function Get-Tenant([string]$Given) {
    $t = $Given
    if (-not $t) { $t = [string]$env:MUSTER_TENANT }
    if (-not $t -and $script:KeyPath) {
        $path = $script:KeyPath
        if ($script:OS -ceq 'windows') { $path = $path.Replace('\', '/') }
        $parts = (Get-Clean $path).Split([char]'/')
        if ($parts.Length -gt 1 -and $parts[$parts.Length - 2] -cmatch '\Akit-([a-z0-9-]{1,40})-[0-9]{8}T[0-9]{6}Z\z') { $t = $Matches[1] }
    }
    if (-not $t) { $t = 'local' }
    if ($t -cnotmatch '\A[a-z0-9-]{1,40}\z') { Stop-Muster 'a tenant slug is 1 to 40 of a-z, 0-9 and -' }
    return $t
}

function New-Bundle($Arguments) {
    $homeList = @()
    $projectList = @()
    $tenantArg = ''
    $out = '.'
    for ($i = 0; $i -lt $Arguments.Count; $i += 2) {
        $flag = [string]$Arguments[$i]
        if (@('--home', '--projects', '--tenant', '--out') -cnotcontains $flag -or $i + 1 -ge $Arguments.Count) { Stop-Muster $Usage }
        $value = [string]$Arguments[$i + 1]
        if ($value.IndexOf([char]10) -ge 0) { Stop-Muster "a line break in the value of $flag" }
        if ($flag -ceq '--home') { $homeList += $value }
        elseif ($flag -ceq '--projects') { $projectList += $value }
        elseif ($flag -ceq '--tenant') { $tenantArg = $value }
        else { $out = $value }
    }
    Initialize-Platform
    if ($script:OS -cne 'windows') {
        $options = 'System.IO.FileStreamOptions' -as [type]
        if (-not $options -or -not $options.GetProperty('UnixCreateMode')) {
            Stop-Muster 'this PowerShell cannot make a private file here: use PowerShell 7.3 or newer, or collect-unix.sh'
        }
        $script:Privileged = $script:MyUid -eq 0
    } else {
        $script:Privileged = Test-Admin
    }
    if ($homeList.Count -eq 0) {
        if ($script:Privileged) { $homeList = @(Get-AllHomes) }
        else {
            if ($script:OS -ceq 'windows') { $mine = [string]$env:USERPROFILE } else { $mine = [string]$env:HOME }
            if (-not $mine) { Stop-Muster 'HOME is not set: give --home' }
            $homeList = @($mine)
        }
    }
    Initialize-Key
    if ($script:Salted) { Write-Say 'no collection key: fingerprints in this bundle link only with each other' }
    else { Write-Say "collection key $($script:KeyId)" }
    $tenant = Get-Tenant $tenantArg

    if (-not $out) { Stop-Muster $Usage }
    if ($script:OS -ceq 'windows') { $out = $out.Replace('\', '/') }
    $dir = Get-FullPath $out
    try { New-PrivateDirectory $dir } catch { Stop-Muster 'cannot make the directory named by --out' 1 }

    foreach ($list in 'Files', 'Links', 'Skipped', 'Creds', 'Users', 'Notes', 'PNotes', 'SkipText', 'Later', 'Projects') {
        Set-Variable -Scope Script -Name $list -Value (New-Object 'Collections.Generic.List[string]')
    }
    $script:Contents = New-Object 'Collections.Generic.List[byte[]]'
    $script:Queued = New-Object 'Collections.Generic.List[object]'
    $script:LeftProjects = New-Object 'Collections.Generic.List[string]'
    $script:RuleFiles = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $script:CutRules = New-Object 'Collections.Generic.List[object]'
    $script:Cut = 0
    $script:Named = 0
    $script:NamedBytes = 0
    $script:NamesFull = $false
    $script:ContentBytes = 0
    $script:FileBytes = 0
    $script:SkippedBytes = 0
    $script:Unlisted = 0
    $script:Seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $script:Taken = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $script:SiblingBytes = 0
    $script:Nested = New-Object 'Collections.Generic.List[object]'
    $script:InNested = $false
    $script:Full = $false
    # Every folder that is some user's home: the homes of this run, and the machine's.
    $script:Known = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $every = @($homeList) + @(Get-AllHomes -Linked) + @(Get-Profiles | ForEach-Object { $_.Path })
    if ($script:OS -cne 'windows') { $every += '/root', '/var/root' }
    foreach ($h in $every) {
        if (-not $h) { continue }
        $id = Get-DirId (Get-FullPath $h)
        if ($null -ne $id) { [void]$script:Known.Add($id) }
    }
    $patterns = @($MuShapes | ForEach-Object { $_.Pattern })
    $script:AnyShape = New-Object Text.RegularExpressions.Regex(('(' + ($patterns -join ')|(') + ')'), [Text.RegularExpressions.RegexOptions]::CultureInvariant)

    $now = [DateTime]::UtcNow
    $now = $now.AddTicks(-($now.Ticks % [TimeSpan]::TicksPerSecond))
    $culture = [Globalization.CultureInfo]::InvariantCulture
    foreach ($h in $homeList) { if ($h) { Add-Home $h } }
    # Every user's and the system's own files come before any project's.
    if ($script:Privileged) {
        $root = '/'
        if ($script:OS -ceq 'windows') { $root = 'C:/' }
        $script:PNotes.Clear()
        Read-Place @{ Base = $root; Disp = $root; User = ''; Project = ''; Uid = -1; Owners = $null } 'fixed'
    }
    foreach ($q in $script:Queued) { Add-Project $q.Path $q.User $q.Uid $q.Owners $q.Own }
    $uid = $script:MyUid
    if ($script:Privileged) { $uid = -1 }
    foreach ($p in @(Get-FlagProjects $projectList)) { Add-Project $p '' $uid }
    Add-LeftProjects
    # Every project has had its own files read, so a sub-project keeps its rules.
    $script:InNested = $true
    foreach ($place in $script:Nested) {
        $st = Get-Stat $place.Base
        if ($null -eq $st -or $st.Kind -cne 'dir' -or -not (Test-Readable $place.Base)) { Add-Skip $place.Project 'project-unreadable'; continue }
        Read-Place $place 'project'
        Save-Notes
    }
    $script:InNested = $false
    Add-RuleNotes

    $hostName = [Net.Dns]::GetHostName()
    $manifest = Get-Manifest $tenant $now.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", $culture) $hostName
    if ($Loose.GetByteCount($manifest) -gt 16777216) { Stop-Muster 'the manifest is over the size a bundle may have' 1 }
    $epoch = [long]($now - (New-Object DateTime(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc))).TotalSeconds
    $data = Get-Archive $manifest (Get-NotesText) $epoch
    $name = Get-BundleName $tenant $hostName $now.ToString("yyyyMMdd'T'HHmmss'Z'", $culture)
    $sum = Save-Bundle $dir $name $data
    foreach ($line in $script:Later) { Write-Say $line }
    Write-Say "$($script:Files.Count) files, $($script:Skipped.Count) skipped, $($script:Creds.Count) credential files (metadata only)"
    [Console]::Out.Write((ConvertTo-Visible (Get-Clean "$out/$name")) + "`nsha256 $sum`n")
}

if ($args.Count -ge 1 -and ($args[0] -ceq '-h' -or $args[0] -ceq '--help')) {
    [Console]::Out.Write($Usage + "`n")
    exit 0
}

if ($args.Count -ge 1 -and $args[0] -eq '--list') {
    $homes = @()
    $projects = @()
    for ($i = 1; $i -lt $args.Count; $i += 2) {
        if ($i + 1 -ge $args.Count) { Stop-Muster $Usage }
        switch -CaseSensitive ($args[$i]) {
            '--home' { $homes += $args[$i + 1].Replace('\', '/') }
            '--projects' { $projects += $args[$i + 1].Replace('\', '/') }
            default { Stop-Muster $Usage }
        }
    }
    $admin = Test-Admin
    if ($homes.Count -eq 0) {
        if ($admin) {
            foreach ($d in (Get-ChildItem -LiteralPath 'C:\Users' -Directory -Force -ErrorAction SilentlyContinue)) {
                if ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
                if (@('Public', 'Default', 'Default User', 'All Users') -contains $d.Name) { continue }
                $homes += $d.FullName.Replace('\', '/')
            }
        } else {
            $homes = @($env:USERPROFILE.Replace('\', '/'))
        }
    }
    foreach ($h in $homes) { Write-ListRoot 'home' $h }
    foreach ($p in $projects) { Write-ListRoot 'project' $p }
    if ($admin) { Write-ListRoot 'fixed' '' }
    exit 0
}

if ($args.Count -ge 1 -and $args[0] -eq '--redact-only') {
    if ($args.Count -ne 2) { Stop-Muster $Usage }
    try { $bytes = [IO.File]::ReadAllBytes($args[1]) } catch { Stop-Muster "cannot read $($args[1])" }
    Initialize-Platform
    Initialize-Key
    if (-not (Test-Utf8 $bytes)) { Stop-Muster "not copied: $($args[1]): not UTF-8 text" 3 }
    $text = Get-Redacted $Utf8.GetString($bytes)
    if ($null -eq $text) { Stop-Muster "not copied: $($args[1]): redaction did not settle" 3 }
    $o = $Utf8.GetBytes($text)
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($o, 0, $o.Length)
    $stdout.Flush()
    exit 0
}

New-Bundle $args
