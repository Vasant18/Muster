package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"slices"
	"strings"
)

// ID names a record. It comes from what the thing is, not from when it was
// seen: prefix "_" + the first 12 hex of SHA-256(tenant \0 kind \0 locator),
// where the locator's parts are joined with \0.
type ID string

// Kind is a record type.
type Kind string

const (
	KindOrg        Kind = "org"
	KindHost       Kind = "host"
	KindAgent      Kind = "agent"
	KindContext    Kind = "context"
	KindMcpServer  Kind = "mcp-server"
	KindSkill      Kind = "skill"
	KindHook       Kind = "hook"
	KindCredential Kind = "credential"
	KindPermission Kind = "permission"
	KindCapability Kind = "capability"
	KindOwner      Kind = "owner"
	KindLocation   Kind = "location"
	KindSource     Kind = "source"
	KindFinding    Kind = "finding"
)

// Kinds lists every record kind, in a fixed order.
var Kinds = []Kind{KindOrg, KindHost, KindAgent, KindContext, KindMcpServer, KindSkill, KindHook,
	KindCredential, KindPermission, KindCapability, KindOwner, KindLocation, KindSource, KindFinding}

var prefixes = map[Kind]string{
	KindOrg: "org", KindHost: "hst", KindAgent: "agt", KindContext: "ctx", KindMcpServer: "mcp",
	KindSkill: "skl", KindHook: "hok", KindCredential: "crd", KindPermission: "prm",
	KindCapability: "cap", KindOwner: "own", KindLocation: "loc", KindSource: "src", KindFinding: "fnd",
}

var kindsByPrefix = func() map[string]Kind {
	m := make(map[string]Kind, len(prefixes))
	for k, p := range prefixes {
		m[p] = k
	}
	return m
}()

// Prefix is the ID prefix of a kind ("agt" for agents), or "" for an unknown kind.
func (k Kind) Prefix() string { return prefixes[k] }

// Valid reports whether k is a known record kind.
func (k Kind) Valid() bool { _, ok := prefixes[k]; return ok }

// NewID builds the ID of a record of kind k in tenant from its locator parts.
// It panics on an unknown kind or a tenant that is not a valid slug: both are
// programming errors, never input errors.
func NewID(tenant string, k Kind, locator ...string) ID {
	p, ok := prefixes[k]
	if !ok {
		panic("model.NewID: unknown kind " + string(k))
	}
	if !ValidSlug(tenant) {
		panic("model.NewID: invalid tenant slug")
	}
	h := sha256.New()
	h.Write([]byte(tenant))
	h.Write([]byte{0})
	h.Write([]byte(k))
	h.Write([]byte{0})
	for i, part := range locator {
		if i > 0 {
			h.Write([]byte{0})
		}
		h.Write([]byte(escapePart(part)))
	}
	return ID(p + "_" + hex.EncodeToString(h.Sum(nil))[:12])
}

// escapePart keeps the \0-joined locator unambiguous when a part comes from a
// file and itself holds a NUL: ["a\0b"] and ["a", "b"] must not collide.
func escapePart(p string) string {
	if !strings.ContainsAny(p, "\x00\\") {
		return p
	}
	return strings.NewReplacer(`\`, `\\`, "\x00", `\0`).Replace(p)
}

var idPattern = regexp.MustCompile(`^(org|hst|agt|ctx|mcp|skl|hok|crd|prm|cap|own|loc|src|fnd)_[0-9a-f]{12}$`)

// Valid reports whether id has the form of a record ID.
func (id ID) Valid() bool { return idPattern.MatchString(string(id)) }

// Kind is the record kind named by the ID's prefix, or "" when the ID is not valid.
func (id ID) Kind() Kind {
	if !id.Valid() {
		return ""
	}
	p, _, _ := strings.Cut(string(id), "_")
	return kindsByPrefix[p]
}

var slugPattern = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// ValidSlug reports whether s is a tenant slug: 1 to 40 of a-z, 0-9 and "-".
func ValidSlug(s string) bool { return slugPattern.MatchString(s) }

// HostLocator is the keyed locator of a host: hex HMAC-SHA256 of the machine ID
// (or, when there is none, the lowercased hostname) under the tenant's
// collection key, with a domain label so it can never equal a secret's
// fingerprint made with the same key.
func HostLocator(collectionKey []byte, machineIDOrHostname string, isHostname bool) string {
	v := machineIDOrHostname
	if isHostname {
		v = strings.ToLower(v)
	}
	m := hmac.New(sha256.New, collectionKey)
	m.Write([]byte("muster-host-v1\x00"))
	m.Write([]byte(v))
	return hex.EncodeToString(m.Sum(nil))
}

// SourceID names a file by the SHA-256 (hex) of its redacted bytes.
func SourceID(tenant, sha256Hex string) ID { return NewID(tenant, KindSource, sha256Hex) }

// Typed constructors, one per row of the ID table in formats.md. Paths must
// already be canonical (CanonicalPath).

func OrgID(tenant string) ID { return NewID(tenant, KindOrg, tenant) }

// HostID takes the result of HostLocator.
func HostID(tenant, hostLocator string) ID { return NewID(tenant, KindHost, hostLocator) }

// AgentID: scopeRoot is "user", or the managed settings path for a managed install.
func AgentID(tenant string, host ID, tool, osUser, scopeRoot string) ID {
	return NewID(tenant, KindAgent, string(host), tool, osUser, scopeRoot)
}

// ContextID: project is "" for the user context.
func ContextID(tenant string, agent ID, project string) ID {
	return NewID(tenant, KindContext, string(agent), project)
}

// McpStdioID names a local server by its command line, placeholders kept as written.
func McpStdioID(tenant, command string, args ...string) ID {
	return NewID(tenant, KindMcpServer, append([]string{string(TransportStdio), command}, args...)...)
}

// McpRemoteID names a remote server by its URL without query, fragment or userinfo.
func McpRemoteID(tenant string, t Transport, scheme, host, port, path string) ID {
	return NewID(tenant, KindMcpServer, string(t), strings.ToLower(scheme), strings.ToLower(host), port, path)
}

func SkillID(tenant string, agent ID, dir, skillMDSHA256 string) ID {
	return NewID(tenant, KindSkill, string(agent), dir, skillMDSHA256)
}

func HookID(tenant string, context ID, event, matcher string, h Handler, handlerText string) ID {
	return NewID(tenant, KindHook, string(context), event, matcher, string(h), handlerText)
}

func CredentialID(tenant string, agent ID, p Place, path, keyName string) ID {
	return NewID(tenant, KindCredential, string(agent), string(p), path, keyName)
}

func PermissionID(tenant string, context ID, scopeFile string, d Decision, rule string) ID {
	return NewID(tenant, KindPermission, string(context), scopeFile, string(d), rule)
}

// CapabilityID: from is the record the capability was derived from.
func CapabilityID(tenant string, context ID, c Class, from ID) ID {
	return NewID(tenant, KindCapability, string(context), string(c), string(from))
}

func OwnerID(tenant, principal string) ID {
	return NewID(tenant, KindOwner, strings.ToLower(principal))
}

func LocationID(tenant string, host ID, path string) ID {
	return NewID(tenant, KindLocation, string(host), path)
}

// FindingID sorts a copy of the evidence IDs, so their order does not matter.
func FindingID(tenant, rule string, subject ID, evidence []ID) ID {
	parts := make([]string, 0, len(evidence)+2)
	parts = append(parts, rule, string(subject))
	ev := make([]string, len(evidence))
	for i, e := range evidence {
		ev[i] = string(e)
	}
	slices.Sort(ev)
	return NewID(tenant, KindFinding, append(parts, ev...)...)
}
