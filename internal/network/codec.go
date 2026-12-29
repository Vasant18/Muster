package network

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// ErrStored is returned for a stored import that does not follow its format.
var ErrStored = errors.New("network: stored import is not valid")

// Encode writes the stored form: the JSON, then gzip. Every string in it went
// through the secret check when it was read; the import is checked against its
// format once more here, so that what is written can always be read back.
func Encode(imp *Import) ([]byte, error) {
	if err := imp.check(); err != nil {
		return nil, &RefusedError{Code: CodeMalformed, Reason: "the import does not follow its format: " + strings.TrimPrefix(err.Error(), ErrStored.Error()+": ")}
	}
	js, err := json.Marshal(imp)
	if err != nil {
		return nil, err
	}
	if len(js) > MaxStoredBytes {
		return nil, refuse(CodeTooLarge, "", "the import is %d bytes after reading; the limit is %d", len(js), MaxStoredBytes)
	}
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(js); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Decode reads a stored import with the bounds it was written with and checks
// it against its format. The major version must be 1.
func Decode(gzipped []byte) (*Import, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gzipped))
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
	if _, err := model.CheckSchema(head.Schema, "network-import", 1); err != nil {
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

var (
	clientKeyRe  = regexp.MustCompile(`^(addr:[0-9a-f:.]{2,45}|name:[a-z0-9@_.\\-]{1,253}|plane:[A-Za-z0-9._-]{1,64}|invalid:[0-9a-f]{12})$`)
	identRe      = regexp.MustCompile(`^[a-z0-9@_.\\-]{1,253}$`)
	entryKeyRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	dayRe        = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
	productRe    = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}(/[A-Za-z0-9._-]{1,20})?$`)
	findingKindR = regexp.MustCompile(`^[a-z0-9_.-]{1,64}$`)
	versionRe    = regexp.MustCompile(`^[0-9]{4}\.(0[1-9]|1[0-2])\.[0-9]{1,4}$`)
	categories   = []string{catalog.CatModelAPI, catalog.CatAgentPlatform, catalog.CatCodingAssistant, catalog.CatMCPServer, catalog.CatModelHub, catalog.CatChatApp}
	partialSet   = []string{PartialUnterminatedTSV, PartialTruncatedGzip, PartialIncompleteLine, PartialEndsBefore, PartialStartsAfter, PartialVeilLimit, PartialVeilDropped}
)

func oneOf(s string, list ...string) bool { return slices.Contains(list, s) }

func (w Window) valid() bool { return !w.Start.IsZero() && !w.End.IsZero() && !w.Start.After(w.End) }

// check applies the key sets and bounds the schema states.
func (imp *Import) check() error {
	switch {
	case !model.ValidSlug(imp.Tenant):
		return bad("tenant")
	case !ValidSource(imp.Source):
		return bad("source")
	case len(imp.Kinds) < 1 || len(imp.Kinds) > 2:
		return bad("kinds")
	case imp.ImportedAt.IsZero():
		return bad("imported_at")
	case imp.Window != nil && !imp.Window.valid(), imp.Covers != nil && !imp.Covers.valid():
		return bad("window")
	case imp.AIDomainsVersion != "" && !versionRe.MatchString(imp.AIDomainsVersion):
		return bad("ai_domains_version")
	case len(imp.Files) < 1 || len(imp.Files) > MaxFiles:
		return bad("files")
	case len(imp.Clients) > MaxClients || len(imp.Usage) > MaxUsageRows || len(imp.Governed) > MaxGovernedRows:
		return bad("too many rows")
	case len(imp.PartialReasons) > 10 || imp.Partial != (len(imp.PartialReasons) > 0):
		return bad("partial")
	case len(imp.RulesNotEvaluated) > 5:
		return bad("rules_not_evaluated")
	}
	for i, k := range imp.Kinds {
		if !k.valid() || k.SourcePrefix() != strings.SplitN(imp.Source, ":", 2)[0] || slices.Contains(imp.Kinds[:i], k) {
			return bad("kind")
		}
	}
	for i, p := range imp.PartialReasons {
		if !slices.Contains(partialSet, p) || slices.Contains(imp.PartialReasons[:i], p) {
			return bad("partial reason")
		}
	}
	for _, n := range imp.RulesNotEvaluated {
		if n.Rule != "MS-040" || n.Reason == "" || len(n.Reason) > 300 {
			return bad("rule not evaluated")
		}
	}
	for _, in := range imp.Files {
		if !in.Kind.valid() || !slices.Contains(imp.Kinds, in.Kind) || len(in.SHA256) != 64 || in.Size < 0 || in.Size > MaxFileBytes ||
			in.ExpandedSize < 0 || in.ExpandedSize > MaxExpandedBytes || in.Lines < 0 || in.Lines > MaxLines || in.Rows < 0 || in.Rows > MaxLines ||
			len(in.UnreadFields) > MaxUnread || len(in.ColumnsUsed) > 40 || in.Dropped == nil {
			return bad("input file")
		}
		if err := checkDropped(in.Dropped); err != nil {
			return err
		}
		for _, f := range slices.Concat(in.UnreadFields, in.ColumnsUsed) {
			if len(f) > MaxUnreadLen {
				return bad("input file field name")
			}
		}
	}
	c := imp.Counts
	if c.RowsRead < 0 || c.RowsAI < 0 || c.NamesNotInList < 0 || c.UnscopedNames < 0 || c.SharedRows < 0 || c.BytesUnattributed < 0 ||
		c.BytesUnknown < 0 || c.AmbiguousLocalTime < 0 || c.Dropped == nil {
		return bad("counts")
	}
	if err := checkDropped(c.Dropped); err != nil {
		return err
	}
	return imp.checkRows()
}

func checkDropped(m map[string]int) error {
	for k, n := range m {
		if !slices.Contains(dropReasons, k) || n < 0 {
			return bad("dropped reasons")
		}
	}
	return nil
}

func (imp *Import) checkRows() error {
	seen := map[string]bool{}
	for _, c := range imp.Clients {
		switch {
		case !clientKeyRe.MatchString(c.Key) || seen[c.Key] || !oneOf(c.Kind, ClientAddress, ClientName, ClientPlane, ClientInvalid):
			return bad("client")
		case len(c.Label) > 253 || !strings.HasPrefix(c.Key, c.Kind[:min(len(c.Kind), 4)]) && c.Kind != ClientAddress,
			c.Kind == ClientInvalid && c.Label != "", c.Kind != ClientInvalid && c.Key != clientKeyOf(c.Kind, c.Label):
			return bad("client label")
		case !oneOf(c.Users.State, "none", "one", "many") || (c.Users.User != "") != (c.Users.State == "one" && c.Users.User != "") ||
			c.Users.User != "" && !identRe.MatchString(c.Users.User), len(c.UAProducts) > MaxUAProducts:
			return bad("client users")
		}
		seen[c.Key] = true
		for _, p := range c.UAProducts {
			if !productRe.MatchString(p.Product) || p.Count < 1 {
				return bad("user agent product")
			}
		}
	}
	n := len(imp.Clients)
	for _, u := range imp.Usage {
		switch {
		case u.Client < 0 || u.Client >= n || imp.Clients[u.Client].Kind == ClientPlane:
			return bad("usage client")
		case !entryKeyRe.MatchString(u.Entry) || u.Category != "" && !slices.Contains(categories, u.Category):
			return bad("usage entry")
		case !dayRe.MatchString(u.Day), !oneOf(u.Via, ViaDNS, ViaConn, ViaProxy):
			return bad("usage day or evidence")
		case u.Events < 0 || u.NXDomain < 0 || u.Blocked < 0 || u.BytesOut < 0 || u.BytesIn < 0, u.FirstSeen.After(u.LastSeen):
			return bad("usage counts")
		}
		if _, err := time.Parse("2006-01-02", u.Day); err != nil {
			return bad("usage day")
		}
	}
	for _, g := range imp.Governed {
		switch {
		case g.Client < 0 || g.Client >= n || imp.Clients[g.Client].Kind != ClientPlane:
			return bad("governed client")
		case g.Agent != "" && !identRe.MatchString(g.Agent), !dayRe.MatchString(g.Day):
			return bad("governed agent or day")
		case g.Calls < 0 || g.Refused < 0 || g.Redacted < 0 || g.MonitorOnly < 0:
			return bad("governed counts")
		case len(g.Formats) > 2 || len(g.Models) > MaxGovernedNames || len(g.Servers) > MaxGovernedNames || len(g.FindingKinds) > MaxFindingKinds:
			return bad("governed lists")
		}
		for _, f := range g.Formats {
			if !veilFormats[f] {
				return bad("governed format")
			}
		}
		for _, s := range slices.Concat(g.Models, g.Servers) {
			if len(s) == 0 || len(s) > 100 {
				return bad("governed name")
			}
		}
		for _, k := range g.FindingKinds {
			if !findingKindR.MatchString(k.Kind) || k.Count < 0 {
				return bad("finding kind")
			}
		}
	}
	return nil
}

func clientKeyOf(kind, label string) string {
	switch kind {
	case ClientAddress:
		return "addr:" + label
	case ClientName:
		return "name:" + label
	case ClientPlane:
		return "plane:" + label
	}
	return ""
}

// SetDigest names the set of files an import was made from, so that the same
// files given again are known.
func (imp *Import) SetDigest() string {
	parts := make([]string, 0, len(imp.Files))
	for _, f := range imp.Files {
		parts = append(parts, string(f.Kind)+":"+f.SHA256)
	}
	slices.Sort(parts)
	return digest([]byte(imp.Tenant + "\x00" + imp.Source + "\x00" + strings.Join(parts, "\x00")))
}

// FileName is the name an import is stored under: <UTC time>-<digest>.json.gz.
func (imp *Import) FileName() string {
	return imp.ImportedAt.UTC().Format("20060102T150405Z") + "-" + imp.SetDigest()[:12] + ".json.gz"
}

// Relation says how a new import stands to the ones already stored.
type Relation int

const (
	Fresh Relation = iota
	AlreadyImported
)

// spans are the periods an import says something about: the rows' own window
// and the one the operator stated.
func (imp *Import) spans() []Window {
	var out []Window
	if imp.Window != nil {
		out = append(out, *imp.Window)
	}
	if imp.Covers != nil {
		out = append(out, *imp.Covers)
	}
	return out
}

// CheckAgainst compares a new import with those already stored for the same
// source. The same files again are a no-op; a window that overlaps one already
// imported is refused, because every count in the overlap would be doubled.
func (imp *Import) CheckAgainst(stored []*Import) (Relation, error) {
	for _, o := range stored {
		if o.Tenant != imp.Tenant || o.Source != imp.Source {
			continue
		}
		if o.SetDigest() == imp.SetDigest() {
			return AlreadyImported, nil
		}
	}
	mine := imp.spans()
	for _, o := range stored {
		if o.Tenant != imp.Tenant || o.Source != imp.Source {
			continue
		}
		for _, w := range mine {
			for _, ow := range o.spans() {
				if w.Overlaps(ow) {
					return Fresh, refuse(CodeOverlap, "", "the window %s to %s overlaps an import of this source already stored (%s to %s); give a period that starts after it",
						w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339), ow.Start.Format(time.RFC3339), ow.End.Format(time.RFC3339))
				}
			}
		}
	}
	return Fresh, nil
}
