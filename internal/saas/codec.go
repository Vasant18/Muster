package saas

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
var ErrStored = errors.New("saas: stored import is not valid")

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
	if _, err := model.CheckSchema(head.Schema, "saas-import", 1); err != nil {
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

func (imp *Import) check() error {
	if !model.ValidSlug(imp.Tenant) {
		return bad("tenant")
	}
	if !oneOf(imp.Vendor, Microsoft, Google, Slack, GitHub, Okta) {
		return bad("vendor")
	}
	if imp.Account == "" || len(imp.Account) > 253 {
		return bad("account")
	}
	if len(imp.Files) == 0 || len(imp.Files) > MaxFiles {
		return bad("files")
	}
	for _, in := range imp.Files {
		if v, ok := VendorOf(in.Kind); !ok || v != imp.Vendor || len(in.SHA256) != 64 || in.Rows < 0 || in.Rows > MaxRows ||
			len(in.UnknownFields) > MaxUnknown {
			return bad("input file")
		}
	}
	n := len(imp.Files)
	w := func(x Where) error {
		if x.File < 0 || x.File >= n || len(x.Unreadable) > MaxUnreadable {
			return bad("row")
		}
		return nil
	}
	r := &imp.Rows
	if len(r.Grants) > MaxRows || len(r.Apps) > MaxRows || len(r.AppRoleAssignments) > MaxRows || len(r.OwnerLinks) > MaxRows ||
		len(r.AgentIdentities) > MaxRows || len(r.Users) > MaxRows || len(r.GoogleApps) > MaxRows || len(r.Tokens) > MaxRows ||
		len(r.CopilotAgents) > MaxRows || len(r.SlackApps) > MaxRows || len(r.Installations) > MaxRows || len(r.AuditInstalls) > MaxRows ||
		len(r.OktaApps) > MaxRows || len(r.OktaGrants) > MaxRows || len(r.OktaOwners) > MaxRows || len(r.OktaAIAgents) > MaxRows {
		return bad("too many rows")
	}
	for _, g := range r.Grants {
		if err := w(g.Where); err != nil || !oneOf(g.ConsentType, "AllPrincipals", "Principal", "unknown") {
			return bad("grant")
		}
	}
	for _, a := range r.Apps {
		if err := w(a.Where); err != nil || !tri(string(a.Enabled)) {
			return bad("app")
		}
	}
	for _, a := range r.AppRoleAssignments {
		if err := w(a.Where); err != nil {
			return err
		}
	}
	for _, o := range r.OwnerLinks {
		if err := w(o.Where); err != nil || !oneOf(o.Role, "owner", "sponsor") {
			return bad("owner link")
		}
	}
	for _, a := range r.AgentIdentities {
		if err := w(a.Where); err != nil || !tri(string(a.Enabled)) {
			return bad("agent identity")
		}
	}
	for _, u := range r.Users {
		if err := w(u.Where); err != nil || !oneOf(u.State, "active", "disabled", "departed", "unknown") {
			return bad("user")
		}
	}
	for _, a := range r.GoogleApps {
		if err := w(a.Where); err != nil || !oneOf(a.List, "configured", "accessed") {
			return bad("google app")
		}
	}
	for _, t := range r.Tokens {
		if err := w(t.Where); err != nil || (t.NativeApp != "" && !tri(string(t.NativeApp))) || (t.Anonymous != "" && !tri(string(t.Anonymous))) {
			return bad("token")
		}
	}
	for _, a := range r.CopilotAgents {
		if err := w(a.Where); err != nil || !tri(string(a.SharedWithTenant)) || (a.WebSearch != "" && !tri(string(a.WebSearch))) ||
			(a.Quarantined != "" && !tri(string(a.Quarantined))) || len(a.Connectors) > MaxRows || (a.ConnectorsTotal != nil && *a.ConnectorsTotal < 0) {
			return bad("copilot agent")
		}
		for _, c := range a.Connectors {
			if !tri(string(c.Enabled)) || !tri(string(c.Consent)) || !oneOf(c.ConnectionProvider, "user", "maker", "unknown") {
				return bad("connector")
			}
		}
	}
	for _, a := range r.SlackApps {
		if err := w(a.Where); err != nil || !oneOf(a.State, "installed", "approved") || len(a.Scopes) > MaxRows {
			return bad("slack app")
		}
		for _, s := range a.Scopes {
			if !oneOf(s.TokenType, "bot", "user", "unknown") {
				return bad("slack scope")
			}
		}
	}
	for _, in := range r.Installations {
		if err := w(in.Where); err != nil || !oneOf(in.RepositorySelection, "all", "selected", "unknown") || len(in.Permissions) > maxInstallPermissions {
			return bad("installation")
		}
	}
	for _, e := range r.AuditInstalls {
		if err := w(e.Where); err != nil {
			return bad("audit event")
		}
	}
	for _, a := range r.OktaApps {
		if err := w(a.Where); err != nil || len(a.GrantTypes) > MaxRows {
			return bad("okta app")
		}
	}
	for _, g := range r.OktaGrants {
		if err := w(g.Where); err != nil {
			return bad("okta grant")
		}
	}
	for _, o := range r.OktaOwners {
		if err := w(o.Where); err != nil {
			return bad("okta owner")
		}
	}
	for _, a := range r.OktaAIAgents {
		if err := w(a.Where); err != nil {
			return bad("okta ai agent")
		}
	}
	return nil
}

func tri(s string) bool { return oneOf(s, "yes", "no", "unknown") }

func oneOf(s string, list ...string) bool {
	for _, l := range list {
		if s == l {
			return true
		}
	}
	return false
}

// FileName is the name an import is stored under:
// <UTC time>-<vendor>-<digest>.json.gz. The digest covers the vendor, the
// account and the digests of the input files, so the same set gives the same
// name.
func (imp *Import) FileName() string {
	var b strings.Builder
	b.WriteString(imp.Vendor + "\x00" + imp.Account)
	for _, in := range imp.Files {
		b.WriteString("\x00" + string(in.Kind) + ":" + in.SHA256)
	}
	return imp.ImportedAt.UTC().Format("20060102T150405Z") + "-" + imp.Vendor + "-" + digest([]byte(b.String()))[:12] + ".json.gz"
}
