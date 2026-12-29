package lowcode

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
)

// ErrStored is returned for a stored import that does not follow its format.
var ErrStored = errors.New("lowcode: stored import is not valid")

// MaxStoredBytes bounds the uncompressed stored file, on write and on read.
const MaxStoredBytes = 512 << 20

var storedLimits = parse.Limits{MaxBytes: MaxStoredBytes, MaxNodes: 20_000_000, MaxString: MaxString}

// Encode writes the stored form: JSON that has been through both redaction
// passes, then gzip. The count is the number of values replaced. An import the
// passes cannot make safe is refused whole.
func Encode(imp *Import, eng *redact.Engine, key redact.Key) ([]byte, int, error) {
	js, err := json.Marshal(imp)
	if err != nil {
		return nil, 0, err
	}
	if len(js) > MaxStoredBytes {
		return nil, 0, &RefusedError{Reason: fmt.Sprintf("the import is %d bytes after reading; the limit is %d", len(js), MaxStoredBytes)}
	}
	out := scrub.File(eng, js, "json", key, storedLimits)
	if out.Drop != "" {
		return nil, 0, &RefusedError{Reason: "the redaction passes could not make the import safe to keep (" + out.Drop + ")"}
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(out.Text); err != nil {
		return nil, 0, err
	}
	if err := zw.Close(); err != nil {
		return nil, 0, err
	}
	return buf.Bytes(), out.Textual + out.Structural, nil
}

// Decode reads a stored import with the bounds it was written with and checks
// it against its format. The major version must be 1.
func Decode(gz []byte) (*Import, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("%w: not gzip", ErrStored)
	}
	raw, err := io.ReadAll(io.LimitReader(zr, MaxStoredBytes+1))
	if err != nil || len(raw) > MaxStoredBytes {
		return nil, fmt.Errorf("%w: too large or cut short", ErrStored)
	}
	var head struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return nil, fmt.Errorf("%w: not JSON", ErrStored)
	}
	if _, err := model.CheckSchema(head.Schema, "lowcode-import", 1); err != nil {
		return nil, err
	}
	var imp Import
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&imp); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: does not follow its format", ErrStored)
	}
	if err := imp.check(); err != nil {
		return nil, err
	}
	return &imp, nil
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrStored}, a...)...)
}

func tri(t Tristate) bool { return t == "" || t == Yes || t == No || t == Unknown }

var (
	agentKinds  = []string{KindN8nWorkflow, KindZap, KindZapierAgent, KindZapierMCP, KindAgentforce}
	nodeRoles   = []string{"agent", "tool", "trigger", "code", "mcp-client", "mcp-server", "sub-workflow", "model", "memory", "step", "other"}
	triggerKind = []string{"webhook", "chat", "form", "mcp-server", "schedule", "manual", "email", "app-event", "sub-workflow", "poll", "other"}
	triggerAuth = []string{"none", "basic", "header", "bearer", "jwt", "user", "url-secret", "not-applicable", "unknown"}
)

func (imp *Import) check() error {
	if !model.ValidSlug(imp.Tenant) {
		return bad("tenant")
	}
	if !oneOf(imp.Platform, N8n, Zapier, Agentforce) {
		return bad("platform")
	}
	if imp.Account == "" || len(imp.Account) > 253 {
		return bad("account")
	}
	if len(imp.Files) == 0 || len(imp.Files) > MaxFiles || len(imp.RulesNotEvaluated) > 10 || len(imp.LimitsReached) > 20 {
		return bad("files")
	}
	if imp.Complete && imp.Platform != Zapier {
		return bad("complete")
	}
	for _, in := range imp.Files {
		if p, ok := PlatformOf(in.Kind); !ok || p != imp.Platform || len(in.SHA256) != 64 || in.Rows < 0 || in.Rows > MaxRows ||
			len(in.UnknownFields) > MaxUnknown || in.Size < 0 {
			return bad("input file")
		}
	}
	for _, n := range imp.RulesNotEvaluated {
		if !oneOf(n.Rule, "MS-010", "MS-022", "MS-023", "MS-086", "MS-087", "MS-088", "MS-089") || n.Reason == "" || len(n.Reason) > 300 {
			return bad("rule not evaluated")
		}
	}
	for _, l := range imp.LimitsReached {
		if !oneOf(l.Limit, "nodes-per-workflow", "workflows", LimitCallDepth, "nesting", LimitStringLength, "metadata-files", "metadata-bytes", LimitLiteralsPerAgt) || l.Count < 0 {
			return bad("limit")
		}
	}
	n := len(imp.Files)
	w := func(x Where) bool {
		return x.File >= 0 && x.File < n && len(x.Unreadable) <= MaxUnreadable && x.Line >= 0
	}
	r := &imp.Rows
	if len(r.Agents) > 100_000 || len(r.Nodes) > MaxNodeRows || len(r.Triggers) > 200_000 || len(r.CredentialRefs) > MaxCredRows ||
		len(r.Literals) > MaxLiteralRows || len(r.OwnerLinks) > MaxOwnerRows || len(r.Users) > MaxRows || len(r.Connections) > MaxRows || len(r.Grants) > MaxGrantRows {
		return bad("too many rows")
	}
	for _, a := range r.Agents {
		if !w(a.Where) || !oneOf(a.Kind, agentKinds...) || !oneOf(a.State, "enabled", "disabled", "unknown") || len(a.Signals) > MaxSignals ||
			(a.Audience != "" && !oneOf(a.Audience, "external", "internal", "unknown")) ||
			(a.RunAs != nil && !oneOf(a.RunAs.Kind, "agent-user", "invoking-user", "owner", "connection-owner", "unknown")) {
			return bad("agent")
		}
	}
	for _, x := range r.Nodes {
		if !w(x.Where) || !oneOf(x.Role, nodeRoles...) || !tri(x.Disabled) || !tri(x.AsTool) || len(x.Dynamic) > MaxDynamic ||
			(x.EndpointAuth != "" && !oneOf(x.EndpointAuth, "none", "credential", "header-literal", "unknown")) ||
			(x.Approval != "" && !oneOf(x.Approval, "ask", "none", "unknown")) ||
			(x.RunMode != "" && !oneOf(x.RunMode, "user", "system-with-sharing", "system-without-sharing", "unknown")) {
			return bad("node")
		}
	}
	for _, t := range r.Triggers {
		if !w(t.Where) || !oneOf(t.Kind, triggerKind...) || !oneOf(t.Authentication, triggerAuth...) || !tri(t.IPAllowlist) || !tri(t.Enabled) || len(t.Methods) > 10 ||
			(t.PathShape != "" && !oneOf(t.PathShape, "generated", "custom", "empty", "dynamic", "unknown")) {
			return bad("trigger")
		}
	}
	for _, c := range r.CredentialRefs {
		if !w(c.Where) {
			return bad("credential reference")
		}
	}
	for _, l := range r.Literals {
		if !w(l.Where) || len(l.Location) > maxLocation || l.Fingerprint == "" {
			return bad("literal")
		}
	}
	for _, o := range r.OwnerLinks {
		if !w(o.Where) || !oneOf(o.Role, "owner", "creator", "maker", "project") || !oneOf(o.Via, "id", "email", "username", "name") {
			return bad("owner link")
		}
	}
	for _, u := range r.Users {
		if !w(u.Where) || !oneOf(u.State, "active", "disabled", "pending", "unknown") {
			return bad("user")
		}
	}
	for _, c := range r.Connections {
		if !w(c.Where) || !tri(c.Managed) || !tri(c.Shared) || (c.Status != "" && !oneOf(c.Status, "active", "expired", "unknown")) {
			return bad("connection")
		}
	}
	for _, g := range r.Grants {
		if !w(g.Where) || !oneOf(g.Via, "permission-set", "permission-set-group", "profile") || !tri(g.Resolved) || len(g.SystemPerms) > 1000 {
			return bad("grant")
		}
	}
	return nil
}

// FileName is the name an import is stored under:
// <UTC time>-<platform>-<digest>.json.gz. The digest covers the platform, the
// account and the digests of the input files, so the same set gives the same
// name.
func (imp *Import) FileName() string {
	var b strings.Builder
	b.WriteString(imp.Platform + "\x00" + imp.Account)
	for _, in := range imp.Files {
		b.WriteString("\x00" + string(in.Kind) + ":" + in.SHA256)
	}
	return imp.ImportedAt.UTC().Format("20060102T150405Z") + "-" + imp.Platform + "-" + digest([]byte(b.String()))[:12] + ".json.gz"
}
