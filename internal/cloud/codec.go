package cloud

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/redact/scrub"
)

// ErrStored is returned for a stored import that does not follow its format.
var ErrStored = errors.New("cloud: stored import is not valid")

// MaxStoredBytes bounds the uncompressed stored file, on write and on read.
const MaxStoredBytes = 512 << 20

var storedLimits = parse.Limits{MaxBytes: MaxStoredBytes, MaxNodes: 30_000_000, MaxString: MaxString}

// Encode writes the stored form: JSON that has been through both redaction
// passes, then gzip. The count is the number of values replaced. An import the
// passes cannot make safe is refused whole.
func Encode(imp *Import, eng *redact.Engine, key redact.Key) ([]byte, int, error) {
	js, err := json.Marshal(imp)
	if err != nil {
		return nil, 0, err
	}
	if len(js) > MaxStoredBytes {
		return nil, 0, &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("the import is %d bytes after reading; the limit is %d", len(js), MaxStoredBytes)}
	}
	out := scrub.File(eng, js, "json", key, storedLimits)
	if out.Drop != "" {
		return nil, 0, &RefusedError{Code: CodeSet, Reason: "the redaction passes could not make the import safe to keep (" + out.Drop + ")"}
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
	if _, err := model.CheckSchema(head.Schema, "cloud-import", 1); err != nil {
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

func oneOf(s string, list ...string) bool { return slices.Contains(list, s) }

func tri(s Tristate) bool { return s == "" || s == Yes || s == No || s == Unknown }

var allKinds = func() map[Kind]bool {
	m := map[Kind]bool{}
	for k := range kindProvider {
		m[k] = true
	}
	return m
}()

var ruleIDs = []string{"MS-022", "MS-023", "MS-083", "MS-084", "MS-085", "MS-090"}

func (imp *Import) check() error {
	if !model.ValidSlug(imp.Tenant) {
		return bad("tenant")
	}
	if !ValidProvider(string(imp.Provider)) {
		return bad("provider")
	}
	if imp.Account == "" || len(imp.Account) > 253 {
		return bad("account")
	}
	if len(imp.Locations) > MaxLocations {
		return bad("locations")
	}
	for _, l := range imp.Locations {
		if len(l) > 253 {
			return bad("location")
		}
	}
	if len(imp.Files) == 0 || len(imp.Files) > MaxFiles {
		return bad("files")
	}
	for _, in := range imp.Files {
		if p, ok := ProviderOf(in.Kind); !ok || p != imp.Provider || len(in.SHA256) != 64 || in.Rows < 0 || in.Rows > MaxRows ||
			len(in.UnknownFields) > MaxUnknown || in.Size < 0 || in.Size > MaxFileBytes {
			return bad("input file")
		}
	}
	if len(imp.RulesNotEvaluated) > len(ruleIDs) {
		return bad("rules")
	}
	for _, n := range imp.RulesNotEvaluated {
		if !oneOf(n.Rule, ruleIDs...) || n.Reason == "" || len(n.Reason) > 300 {
			return bad("rule not evaluated")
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
	if len(r.Agents) > MaxRows || len(r.Tools) > MaxRows || len(r.Grants) > MaxRows || len(r.Secrets) > MaxRows ||
		len(r.Endpoints) > MaxRows || len(r.Creators) > MaxRows {
		return bad("too many rows")
	}
	for _, a := range r.Agents {
		if err := w(a.Where); err != nil || a.Resource == "" || !oneOf(a.Type, TypeBedrockAgent, TypeAgentCoreRuntime, TypeAgentCoreGateway,
			TypeAzureFoundry, TypeVertexEngine, TypeWorkload, TypeCustomAgent) || !oneOf(a.State, "", StateEnabled, StateDisabled, StateUnknown) ||
			!tri(a.HostNetwork) || len(a.Identities) > 1000 || len(a.OwnerTags) > 100 || len(a.Signals) > 200 {
			return bad("agent")
		}
		for _, id := range a.Identities {
			if !oneOf(id.How, HowRole, HowTool, HowWorkload) || !tri(id.Resolved) || !tri(id.Mounted) {
				return bad("identity")
			}
		}
		for _, o := range a.OwnerTags {
			if !oneOf(o.Name, ownerKeys...) || !oneOf(o.From, "resource", "role", "namespace", "project", "account") {
				return bad("owner tag")
			}
		}
	}
	for _, t := range r.Tools {
		if err := w(t.Where); err != nil || !oneOf(t.Kind, ToolFunction, ToolMCP, ToolOpenAPI, ToolCode, ToolBrowser, ToolSearch, ToolKnowledge,
			ToolMemory, ToolAgent, ToolOther) || !oneOf(t.Auth, "", AuthNone, AuthKey, AuthOAuth, AuthIAM, AuthUnknown) ||
			!oneOf(t.Approval, "", ApprovalAsk, ApprovalNone, "unknown") || !tri(t.Enabled) {
			return bad("tool")
		}
	}
	for _, g := range r.Grants {
		if err := w(g.Where); err != nil {
			return err
		}
	}
	for _, s := range r.Secrets {
		if err := w(s.Where); err != nil {
			return err
		}
	}
	for _, e := range r.Endpoints {
		if err := w(e.Where); err != nil || !oneOf(e.Authentication, AuthNone, AuthKey, AuthOAuth, AuthIAM, AuthUnknown) ||
			!oneOf(e.Exposure, "public", "cluster", "unknown") {
			return bad("endpoint")
		}
	}
	for _, c := range r.Creators {
		if err := w(c.Where); err != nil {
			return err
		}
	}
	return nil
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// FileName is the name an import is stored under:
// <UTC time>-<provider>-<digest>.json.gz. The digest covers the provider, the
// account and the digests of the input files, so the same set gives the same
// name.
func (imp *Import) FileName() string {
	var b strings.Builder
	b.WriteString(string(imp.Provider) + "\x00" + imp.Account)
	for _, in := range imp.Files {
		b.WriteString("\x00" + string(in.Kind) + ":" + in.SHA256)
	}
	return imp.ImportedAt.UTC().Format("20060102T150405Z") + "-" + string(imp.Provider) + "-" + digest([]byte(b.String()))[:12] + ".json.gz"
}
