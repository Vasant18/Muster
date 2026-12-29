package model

// Agent.Modes holds the settings that change what an agent may do. A key is
// "<scope>.<name>", optionally followed by "@<context id>" when the setting
// applies to one context only; a key without a scope is user scope. List
// values hold one item per line.
//
//	"managed.disableBypassPermissionsMode" = "disable"
//	"project.permission_mode@ctx_0123456789ab" = "acceptEdits"
//	"ci_triggers" = "issue_comment\npush"
const (
	ModePermission                 = "permission_mode"              // claude-code defaultMode; gemini approval mode (default, auto_edit, yolo)
	ModeApproval                   = "approval_policy"              // codex: untrusted, on-request, on-failure, never
	ModeSandbox                    = "sandbox_mode"                 // codex: read-only, workspace-write, danger-full-access
	ModeNetwork                    = "network_access"               // codex workspace-write network: true or false
	ModeWebSearch                  = "web_search"                   // codex web search tool enabled: true or false
	ModeDisableBypass              = "disableBypassPermissionsMode" // "disable" or "true"
	ModeDisableAuto                = "disableAutoMode"              // claude-code: "disable" in managed settings turns auto mode off
	ModePermissionReadings         = "permission_mode_readings"     // the permission modes given when files differ, one per line
	ModeManagedRulesOnly           = "allowManagedPermissionRulesOnly"
	ModeDisableAllHooks            = "disableAllHooks"
	ModeManagedMcpOnly             = "allowManagedMcpServersOnly"
	ModeEnableAllProjectMcp        = "enableAllProjectMcpServers"
	ModeSubagentPermission         = "subagent_permission_mode"          // permissionMode of a claude-code subagent that can write or run code
	ModeSubagentPermissionReadOnly = "subagent_permission_mode_readonly" // permissionMode of a claude-code subagent limited to read-only tools
	ModeSubagentTools              = "subagent_tools"                    // claude-code subagent tools list, one "name: tools" line per definition
	ModeAdditionalDirs             = "additionalDirectories"             // claude-code permissions.additionalDirectories, one path per line
	ModeTerminalAutoApprove        = "terminal_auto_approve"             // vscode chat.tools.terminal.autoApprove: the patterns approved without asking, one per line (evidence)
	ModeEditsAutoApprove           = "edits_auto_approve"                // vscode chat.tools.edits.autoApprove: the file globs approved (evidence)
	ModeURLsAutoApprove            = "urls_auto_approve"                 // vscode chat.tools.urls.autoApprove: the URL patterns approved (evidence)
	ModeTrustLevel                 = "trust_level"                       // codex [projects."<path>"] trust_level: trusted or untrusted (evidence; decides whether a project's config file applies)
	ModeTrustedFolders             = "trusted_folders"                   // copilot config trusted_folders, one path per line (evidence)
	ModeMcpAccess                  = "mcp_access"                        // vscode chat.mcp.access: all, registry or none (evidence)
	ModeMcpState                   = "mcp_state"                         // "known" when the collector saw which servers are enabled; otherwise every declared server may be active
	ModeGatewayBind                = "gateway_bind"
	ModeGatewayAuth                = "gateway_auth"   // "present" or "absent"
	ModeCITriggers                 = "ci_triggers"    // event names, one per line
	ModeCISecrets                  = "ci_secrets"     // secret names referenced by the job, one per line
	ModeCIPermissions              = "ci_permissions" // "read-all", "write-all", "unset", or "scope: level" lines
	ModeCIUses                     = "ci_uses"        // every "uses:" value in the job, one per line
	ModeCIGuard                    = "ci_guard"       // the job's if: condition when it checks the author
	ModeCIInputPrefix              = "ci_input."      // ci_input.<name> = the agent action's input value

	// Claude Code settings that combine across scopes; analysis applies precedence.
	ModeSandboxEnabled      = "claude_sandbox_enabled"              // true, false or unknown (malformed)
	ModeSandboxAutoAllow    = "claude_sandbox_auto_allow"           // sandboxed Bash runs without asking
	ModeSandboxRetry        = "claude_sandbox_unsandboxed"          // allowUnsandboxedCommands
	ModeSandboxFailClosed   = "claude_sandbox_fail_if_unavailable"  // no commands run without the sandbox
	ModeSandboxStrict       = "claude_sandbox_strict_allowlist"     // hosts off the list are refused; user and managed only
	ModeSandboxManagedHosts = "claude_sandbox_managed_domains_only" // managed only
	ModeSandboxHosts        = "claude_sandbox_hosts"                // allowed domains and proxies, one per line
	ModeSandboxOpenings     = "claude_sandbox_openings"             // settings that let commands reach past the sandbox, one per line
	ModeAutoMode            = "claude_auto_mode"                    // what autoMode loosens in the auto mode classifier, one per line
	ModeSkillsOff           = "claude_skills_off"                   // skillOverrides "off", one name per line
	ModeSkillsOn            = "claude_skills_on"                    // skillOverrides of any other value, one name per line
	ModeUnattendedServers   = "unattended_servers"                  // IDs of servers a Copilot agent file declares, one per line
)

// AllSkills in claude_skills_on stands for an override map that could not be read.
const AllSkills = "*"

// AutoModeReplaces ends a claude_auto_mode line that drops built-in block rules.
const AutoModeReplaces = "replaces the built-in rules"
