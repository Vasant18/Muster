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
	ModeInstallPolicy              = "install_policy" // openclaw security.installPolicy, as written (evidence)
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

// Agent.Modes keys of the seven editors (docs/architecture/editors.md).
// permission_mode also takes Windsurf's normal, accept-edits, smart and
// dangerous, and Goose's auto, approve, smart_approve and chat.
const (
	ModeLocalToolsBypass      = "local_tools_bypass"      // Windsurf local_tools_bypass_permissions: true approves every local tool; user layer only
	ModeToolPermissionDefault = "tool_permission_default" // Zed agent.tool_permissions.default: confirm, allow or deny
	ModePermissionSource      = "permission_mode_source"  // "default" when permission_mode is the product's default and not written in a file (evidence)
	ModeReadConfigFrom        = "read_config_from"        // Windsurf: the other tools whose files it also reads, one per line (evidence)
	ModeExtensionGallery      = "extension_gallery"       // "<setting name> <host>" per extension gallery URL set (MS-064); the key's scope decides whether it counts
	ModeModelEndpoints        = "model_endpoints"         // hosts of language-model endpoints, one per line (evidence)
	ModeDataDestinations      = "data_destinations"       // hosts and paths of development-data destinations, one per line (evidence)
	ModeEditorSandbox         = "editor_sandbox"          // Zed agent.sandbox_permissions, Devin sandbox: on, off or unknown (evidence)
	ModeEditorSandboxOpening  = "editor_sandbox_openings" // one line per opening of an editor's sandbox (evidence)
	ModeTrustAllWorktrees     = "trust_all_worktrees"     // Zed session.trust_all_worktrees (evidence)
	ModeApprovalState         = "approval_state"          // not-in-files: the approval toggles live in app state, so autonomy is unknown
	ModeExtensions            = "extensions"              // Zed auto_install_extensions, one id per line (evidence)
	ModeAutoImportSettings    = "auto_import_settings"    // Roo roo-cline.autoImportSettingsPath: a platform reference, never opened (evidence)
	ModeTLSVerification       = "tls_verification"        // Continue requestOptions.verifySsl: false is noted (evidence)
	ModeACPCustomMCP          = "acp_custom_mcp"          // JetBrains default_mcp_settings.use_custom_mcp (evidence)
	ModeACPIdeaMCP            = "acp_idea_mcp"            // JetBrains use_idea_mcp: the IDE's own MCP server is handed to outside agents (evidence)
	ModeACPCommand            = "acp_command"             // the command line of an outside agent an editor starts, one "<agent> <command>" per line (evidence)
	ModeACPLaunch             = "acp_launch"              // the same command lines with their package and pin, one JSON object per line
	ModeACPType               = "acp_type"                // "<agent> <type>" of an outside agent, one per line (evidence)
	ModeAgentProfiles         = "agent_profiles"          // Zed agent.profiles: what each turns on, one line per profile and server (evidence)
	ModeToolPolicyState       = "tool_policy_state"       // not-in-files: Continue's tool policies
	ModeApprovalKeys          = "approval_keys"           // names of Cline's approval settings, one per line, values unread (evidence)
	ModeCustomModes           = "custom_modes"            // Roo: "<slug> (<name>): <capabilities>" per custom mode (evidence)
	ModeModeCapabilities      = "mode_capabilities"       // what Roo's custom modes can do, one per line
	ModeMergeBehavior         = "merge_behavior"          // Continue .continuerc.json mergeBehavior, one per line (evidence)
	ModeModelProvider         = "model_provider"          // Goose GOOSE_PROVIDER and GOOSE_MODEL, one per line (evidence)
	ModeRecipeRepository      = "recipe_repository"       // host of the repository Goose takes recipes from (evidence)
	ModeSecurityPrompt        = "security_prompt"         // "off" when Goose's prompt injection check is switched off (evidence)
)

// Agent.Modes keys of a SaaS agent (agent_kind saas-agent), set by the importers.
const (
	ModeSaaSAppID       = "saas_app_id"       // the vendor's stable ID of the app; the agent's ID is built from it
	ModeSaaSState       = "saas_state"        // enabled, disabled or unknown (unknown counts as enabled)
	ModeSaaSReach       = "saas_reach"        // tenant when the whole account granted access, else users
	ModeSaaSBroad       = "saas_broad"        // the broad permissions the agent holds, one per line
	ModeSaaSWhy         = "saas_why"          // why the app is an agent: vendor, name:<word> or broad
	ModeSaaSOwnerState  = "saas_owner_state"  // active, unchecked, disabled, departed or none
	ModeSaaSGranting    = "saas_granting"     // how many users granted the app access, when users did
	ModeSaaSCarried     = "saas_carried"      // true when a partial import lacks the agent and an earlier one had it
	ModeSaaSPublisher   = "saas_publisher"    // microsoft when the publisher directory is Microsoft's
	ModeSaaSInherited   = "saas_inherited"    // true when permissions came from the agent's blueprint
	ModeSaaSOwnerDetail = "saas_owner_detail" // how the owner state was reached, in words with counts
	ModeSaaSLinked      = "saas_linked_agent" // the Entra agent a Copilot Studio agent is the same as
	ModeSaaSQuarantined = "saas_quarantined"  // true when the vendor says the agent is quarantined
)

// Agent.Modes keys of a low-code agent (agent_kind workflow-agent), set by the importers.
const (
	ModeLowcodeID          = "lowcode_id"           // the platform's stable ID; the agent's ID is built from it
	ModeLowcodeAccount     = "lowcode_account"      // the account the import was filed under
	ModeLowcodeState       = "lowcode_state"        // enabled, disabled or unknown (unknown counts as enabled)
	ModeLowcodeWhy         = "lowcode_why"          // why the item is an agent: vendor, node:<type>, ai-step:<app> or host:<host>
	ModeLowcodeTrigger     = "lowcode_trigger"      // kind:authentication of the loosest enabled trigger
	ModeLowcodeExposure    = "lowcode_exposure"     // anonymous, url-secret, authenticated or internal
	ModeLowcodeStarts      = "lowcode_starts"       // unattended, person or unknown: whether a run starts without a person
	ModeLowcodeRunAs       = "lowcode_run_as"       // agent-user, invoking-user, owner, connection-owner or unknown
	ModeLowcodeRunAsUser   = "lowcode_run_as_user"  // the user name of the agent user, when the files name one
	ModeLowcodeAudience    = "lowcode_audience"     // external, internal or unknown
	ModeLowcodeSandbox     = "lowcode_sandbox"      // sandbox, production or unknown
	ModeLowcodeCalls       = "lowcode_calls"        // IDs of the workflows this one calls, one per line
	ModeLowcodeUnmapped    = "lowcode_unmapped"     // node types that the catalogue does not list, one per line
	ModeLowcodeDynamic     = "lowcode_dynamic"      // names of read fields that held an expression, one per line
	ModeLowcodeTopics      = "lowcode_topics"       // Agentforce: how many topics
	ModeLowcodeOwnerState  = "lowcode_owner_state"  // active, unchecked, disabled, departed or none
	ModeLowcodeOwnerDetail = "lowcode_owner_detail" // how the owner state was reached, in words with counts
	ModeLowcodeCarried     = "lowcode_carried"      // true when a partial import lacks the agent and an earlier one had it
)

// Agent.Modes keys of an observed client (agent_kind observed-client), set from network imports.
const (
	ModeNetProviders   = "user.net_providers"
	ModeNetEntries     = "user.net_entries" // one "<key> <category> <shared|-> <events> <nxdomain>" line per AI domain entry
	ModeNetFirstSeen   = "user.net_first_seen"
	ModeNetLastSeen    = "user.net_last_seen"
	ModeNetEvents      = "user.net_events"
	ModeNetBytesOut    = "user.net_bytes_out"
	ModeNetBytesIn     = "user.net_bytes_in"
	ModeNetVia         = "user.net_via"
	ModeNetSources     = "user.net_sources"
	ModeNetClient      = "user.net_client"       // address, name, shared or invalid
	ModeNetMatch       = "user.net_match"        // name, address, map, unattributed or conflict
	ModeNetMatchDetail = "user.net_match_detail" // why a client is unattributed, in words with counts
	ModeNetUsers       = "user.net_users"        // none, one or many
	ModeNetUser        = "user.net_user"         // the one user, when users is one
	ModeNetUA          = "user.net_ua"
	ModeNetGoverned    = "user.net_governed"
	ModeNetWindow      = "user.net_window"
	ModeNetCut         = "user.net_evidence_omitted" // usage rows not cited as evidence
)

// Agent.Modes keys of a cloud agent, set by the importers. Any agent that has
// cloud_provider is a cloud inventory record, whatever its agent_kind.
const (
	ModeCloudProvider     = "cloud_provider"      // aws, azure, gcp or kubernetes
	ModeCloudAccount      = "cloud_account"       // the account, subscription, project or cluster the import is of
	ModeCloudResource     = "cloud_resource"      // the resource the agent's ID is built from
	ModeCloudState        = "cloud_state"         // enabled, disabled or unknown (unknown counts as enabled)
	ModeCloudLocation     = "cloud_location"      // region, project, or namespace
	ModeCloudIdentity     = "cloud_identity"      // "<how> <identity>", one per line
	ModeCloudToken        = "cloud_token"         // kubernetes: mounted, not-mounted or unknown
	ModeCloudExposure     = "cloud_exposure"      // public, cluster or host-network, one per line
	ModeCloudEndpointAuth = "cloud_endpoint_auth" // none, when an endpoint accepts unauthenticated callers
	ModeCloudSecrets      = "cloud_secrets"       // names of referenced secrets, one per line
	ModeCloudShared       = "cloud_shared"        // true when the identity is shared with other agents
	ModeCloudConditions   = "cloud_conditions"    // how many grants carry a condition that was not evaluated
	ModeCloudUnmapped     = "cloud_unmapped"      // what the catalogue could not map, one per line
	ModeCloudWhy          = "cloud_why"           // why the resource is an agent
	ModeCloudRepo         = "cloud_repo"          // repository named by a tag, label or annotation
	ModeCloudOwner        = "cloud_owner"         // declared owner values in order of preference, one per line
	ModeCloudCreator      = "cloud_creator"       // who created the resource, from the audit events
	ModeCloudCarried      = "cloud_carried"       // true when a partial import lacks the agent and an earlier one had it
	ModeCloudLinked       = "cloud_linked"        // identities whose grants came from another import, one per line
	ModeCloudCode         = "cloud_code"          // repositories folded into this agent, one per line
	ModeCloudFramework    = "cloud_framework"     // frameworks found in the folded repositories, one per line
)

// AllSkills in claude_skills_on stands for an override map that could not be read.
const AllSkills = "*"

// AutoModeReplaces ends a claude_auto_mode line that drops built-in block rules.
const AutoModeReplaces = "replaces the built-in rules"
