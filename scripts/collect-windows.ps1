# collect-windows.ps1: Muster's collection script for Windows.
#
# It reads agent configuration files and redacts secrets before anything is
# written. The redaction here is a twin of the binary's textual pass: for the
# same file and key both produce the same bytes, which scripts/twin_test.go
# checks. Runs on Windows PowerShell 5.1 and PowerShell 7.
#
#   collect-windows.ps1 --redact-only FILE   print FILE redacted to stdout
#   collect-windows.ps1 --list [--home DIR]... [--projects DIR]...
#                                            print every path it would read; read nothing
#
# MUSTER_COLLECT_KEY names a file holding the collection key (32 raw bytes).
# Without it a random salt is drawn for this run, so fingerprints link only
# within one run.
#
# Exit status: 0 done, 2 usage or key error, 3 file not copied.

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# BEGIN GENERATED: redaction data (go generate ./scripts)
$MuCatalogVersion = '1'
$MuRulesVersion = '1'
$MuSchema = 'muster.bundle/1.0'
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
$MuKV = '(^|[ 	"''{,?&;])([A-Za-z0-9_.-]*([._-][Kk][Ee][Yy]|[._-][Tt][Oo][Kk][Ee][Nn]|[._-][Ss][Ee][Cc][Rr][Ee][Tt]|[._-][Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[._-][Pp][Aa][Ss][Ss][Ww][Dd]|[._-][Pp][Aa][Tt]|[._-][Aa][Pp][Ii][Kk][Ee][Yy]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll]|[._-][Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[._-][Dd][Ss][Nn]|[._-][Ww][Ee][Bb][Hh][Oo][Oo][Kk])|[Cc][Oo][Nn][Nn][Ee][Cc][Tt][Ii][Oo][Nn][._-][Ss][Tt][Rr][Ii][Nn][Gg]|[Cc][Ll][Ii][Ee][Nn][Tt][._-][Ss][Ee][Cc][Rr][Ee][Tt]|[Rr][Ee][Ff][Rr][Ee][Ss][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]|[Aa][Cc][Cc][Ee][Ss][Ss][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Rr][Ii][Vv][Aa][Tt][Ee][._-][Kk][Ee][Yy]|[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk][._-][Uu][Rr][Ll]|[Aa][Uu][Tt][Hh][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Pp][Hh][Rr][Aa][Ss][Ee]|[Xx][._-][Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ii][Dd][._-][Tt][Oo][Kk][Ee][Nn]|[Pp][Aa][Ss][Ss][Ww][Oo][Rr][Dd]|[Aa][Pp][Ii][._-][Kk][Ee][Yy]|[Ss][Ee][Ss][Ss][Ii][Oo][Nn]|[Ww][Ee][Bb][Hh][Oo][Oo][Kk]|[Aa][Pp][Ii][Kk][Ee][Yy]|[Kk][Ee][Yy][._-][Ii][Dd]|[Ss][Ee][Cc][Rr][Ee][Tt]|[Bb][Ee][Aa][Rr][Ee][Rr]|[Pp][Aa][Ss][Ss][Ww][Dd]|[Cc][Oo][Oo][Kk][Ii][Ee]|[Tt][Oo][Kk][Ee][Nn]|[Aa][Uu][Tt][Hh]|[Kk][Ee][Yy]|[Pp][Ww][Dd]|[Dd][Ss][Nn])["'']?[ 	]*(:|=)[ 	]*["'']?[!#$%&()*+./0-9:;<=>?@A-Z^_a-z|~-]{4,}'
$MuKeyExact = @('apikey', 'api_key', 'auth', 'key', 'key_id', 'secret', 'client_secret', 'token', 'access_token', 'refresh_token', 'auth_token', 'id_token', 'bearer', 'password', 'passwd', 'pwd', 'passphrase', 'private_key', 'authorization', 'x_api_key', 'cookie', 'session', 'credentials', 'connection_string', 'dsn', 'webhook', 'webhook_url')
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
    ,@('darwin,linux,windows', 'home', '.claude/CLAUDE.md', 'claude-code/instructions', 'user', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', 'CLAUDE.md', 'claude-code/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.claude/CLAUDE.md', 'claude-code/instructions', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'home', '.claude/.credentials.json', 'claude-code/credentials', 'user', 'json', 'config', 'metadata')
    ,@('darwin', 'home', 'Library/Application Support/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('windows', 'home', 'AppData/Roaming/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('linux', 'home', '.config/Claude/claude_desktop_config.json', 'claude-desktop/config', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'home', '.cursor/mcp.json', 'cursor/mcp', 'user', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/mcp.json', 'cursor/mcp', 'project', 'json', 'config', 'content')
    ,@('darwin,linux,windows', 'project', '.cursor/rules/*', 'cursor/rules', 'project', 'text', 'instructions', 'content')
    ,@('darwin,linux,windows', 'project', '.cursorrules', 'cursor/rules', 'project', 'text', 'instructions', 'content')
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
)
# END GENERATED: allowlist

$Ordinal = [StringComparison]::Ordinal
$Utf8 = New-Object System.Text.UTF8Encoding($false, $true)
$Label = [byte[]](0x6d, 0x75, 0x73, 0x74, 0x65, 0x72, 0x2d, 0x66, 0x70, 0x2d, 0x76, 0x31, 0x00) # muster-fp-v1 NUL

$Usage = 'usage: collect-windows.ps1 --redact-only FILE | --list [--home DIR]... [--projects DIR]...'

function Stop-Muster([string]$Message, [int]$Code = 2) {
    [Console]::Error.WriteLine("muster: $Message")
    exit $Code
}

function Initialize-Key {
    $script:Salted = $false
    if ($env:MUSTER_COLLECT_KEY) {
        try { $k = [IO.File]::ReadAllBytes($env:MUSTER_COLLECT_KEY) }
        catch { Stop-Muster 'cannot read the collection key file named by MUSTER_COLLECT_KEY' }
    } else {
        $k = New-Object byte[] 32
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        $rng.GetBytes($k)
        $script:Salted = $true
    }
    if ($k.Length -lt 1 -or $k.Length -gt 64) { Stop-Muster 'a collection key is 1 to 64 bytes' }
    $script:Hmac = New-Object Security.Cryptography.HMACSHA256 (, $k)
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
    Initialize-Key
    if (-not (Test-Utf8 $bytes)) { Stop-Muster "not copied: $($args[1]): not UTF-8 text" 3 }
    $text = $Utf8.GetString($bytes)
    $settled = $false
    for ($r = 0; $r -lt 4; $r++) {
        $script:Changes = 0
        $next = Invoke-Round $text
        if ($script:Changes -eq 0) { $settled = $true; break }
        $text = $next
    }
    if (-not $settled) { Stop-Muster "not copied: $($args[1]): redaction did not settle" 3 }
    $o = $Utf8.GetBytes($text)
    $stdout = [Console]::OpenStandardOutput()
    $stdout.Write($o, 0, $o.Length)
    $stdout.Flush()
    exit 0
}
Stop-Muster $Usage
