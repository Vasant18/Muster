package cloud

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/redact"
)

// reader is the state of one Read: the decoded files, the import being built
// and the statements for the operator.
type reader struct {
	opt     Options
	imp     *Import
	files   []*fileData
	by      map[Kind][]*fileData
	notices []string
	locs    map[string]bool
	skipped map[string]int
}

// Read turns the files of one import set into the stored form. It refuses the
// whole set at the first file it cannot trust. The notices are plain
// statements for the operator; none holds file content.
func Read(files []File, opt Options) (*Import, []string, error) {
	if err := checkSet(files, opt); err != nil {
		return nil, nil, err
	}
	exported := opt.ExportedAt
	if exported.IsZero() {
		for _, fl := range files {
			if exported.IsZero() || fl.ModTime.Before(exported) {
				exported = fl.ModTime
			}
		}
	}
	if exported.IsZero() {
		exported = opt.Now
	}
	if exported.After(opt.Now) {
		return nil, nil, &RefusedError{Code: CodeSet, Reason: "the export time is in the future"}
	}
	r := &reader{opt: opt, by: map[Kind][]*fileData{}, locs: map[string]bool{}, skipped: map[string]int{}}
	seen := map[string]bool{}
	for _, fl := range files {
		fd, err := decode(fl)
		if err != nil {
			return nil, nil, err
		}
		s := sha256.Sum256(fl.Data)
		fd.sum = hex.EncodeToString(s[:])
		if seen[string(fl.Kind)+fd.sum] {
			return nil, nil, refuse(fd, CodeSet, "the same file was given twice")
		}
		seen[string(fl.Kind)+fd.sum] = true
		r.files = append(r.files, fd)
	}
	slices.SortFunc(r.files, func(a, b *fileData) int {
		if c := strings.Compare(string(a.file.Kind), string(b.file.Kind)); c != 0 {
			return c
		}
		return strings.Compare(a.sum, b.sum)
	})
	for i, fd := range r.files {
		fd.idx = i
		r.by[fd.file.Kind] = append(r.by[fd.file.Kind], fd)
	}
	r.imp = &Import{Schema: Schema, Tenant: opt.Tenant, Provider: opt.Provider, Account: opt.Account,
		ExportedAt: exported.UTC().Truncate(time.Second), ImportedAt: opt.Now.UTC().Truncate(time.Second),
		RulesNotEvaluated: []NotEvaluated{}}
	if err := r.requireKinds(); err != nil {
		return nil, nil, err
	}
	var err error
	switch opt.Provider {
	case AWS:
		err = r.readAWS()
	case Azure:
		err = r.readAzure()
	case GCP:
		err = r.readGCP()
	case Kubernetes:
		err = r.readKubernetes()
	}
	if err != nil {
		return nil, nil, err
	}
	if err := r.finish(); err != nil {
		return nil, nil, err
	}
	return r.imp, r.notices, nil
}

func checkSet(files []File, opt Options) error {
	switch {
	case !ValidProvider(string(opt.Provider)):
		return &RefusedError{Code: CodeSet, Reason: "unknown provider " + quote(string(opt.Provider))}
	case opt.Account == "" || len(opt.Account) > 253 || strings.TrimSpace(opt.Account) != opt.Account:
		return &RefusedError{Code: CodeSet, Reason: "the account is empty, over 253 bytes or has spaces at an end"}
	case hasControl(opt.Account):
		return &RefusedError{Code: CodeSet, Reason: "the account holds a control character"}
	case len(files) == 0:
		return &RefusedError{Code: CodeSet, Reason: "no files"}
	case len(files) > MaxFiles:
		return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("%d files; the limit is %d", len(files), MaxFiles)}
	case len(opt.Locations) > MaxLocations:
		return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("%d --location values; the limit is %d", len(opt.Locations), MaxLocations)}
	}
	for _, l := range opt.Locations {
		if l == "" || len(l) > 253 || strings.TrimSpace(l) != l || hasControl(l) {
			return &RefusedError{Code: CodeSet, Reason: "a --location is empty, over 253 bytes, has spaces at an end or holds a control character"}
		}
	}
	total := 0
	for _, fl := range files {
		if p, ok := ProviderOf(fl.Kind); !ok || p != opt.Provider {
			return &RefusedError{File: fl.Name, Code: CodeSet, Reason: fmt.Sprintf("kind %s is not a %s export", quote(string(fl.Kind)), opt.Provider)}
		}
		total += len(fl.Data)
	}
	if total > MaxSetBytes {
		return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("the files are %d bytes in all; the limit is %d", total, MaxSetBytes)}
	}
	return nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return true
		}
	}
	return false
}

// requireKinds checks the kinds each provider cannot do without.
func (r *reader) requireKinds() error {
	has := func(ks ...Kind) bool {
		for _, k := range ks {
			if len(r.by[k]) > 0 {
				return true
			}
		}
		return false
	}
	missing := ""
	switch r.opt.Provider {
	case AWS:
		if !has(AWSAgents, AWSRuntimes, AWSGateways) {
			missing = "one of aws-agents, aws-runtimes, aws-gateways"
		}
	case Azure:
		if !has(AzureProjects) || !has(AzureAgents) {
			missing = "azure-projects and azure-agents"
		}
	case GCP:
		if !has(GCPProject) || !has(GCPAgents, GCPAssets) {
			missing = "gcp-project, and one of gcp-agents, gcp-assets"
		}
	case Kubernetes:
		if !has(K8sNamespaces) || !has(K8sWorkloads) {
			missing = "k8s-namespaces and k8s-workloads"
		}
	}
	if missing != "" {
		return &RefusedError{Code: CodeMissingField, Reason: "the set needs " + missing}
	}
	return nil
}

// finish builds the manifest, applies the partial rule and checks the row limits.
func (r *reader) finish() error {
	imp := r.imp
	var open []string
	for _, f := range r.files {
		if f.open() {
			open = append(open, string(f.file.Kind))
		}
	}
	if len(open) > 0 {
		imp.Partial = true
		if !r.opt.Partial {
			return &RefusedError{Code: CodePartial, Reason: "the export is partial (a page says more pages follow and none does in " +
				strings.Join(slices.Compact(open), ", ") + "); give the missing page, or --partial to import it as partial"}
		}
	}
	extra, cut, lost := 0, 0, 0
	for _, f := range r.files {
		in := InputFile{Kind: f.file.Kind, SHA256: f.sum, Size: len(f.file.Data), Rows: f.rows, Partial: f.open()}
		if len(f.docs) > 1 {
			in.Pages = len(f.docs)
		}
		names, more := f.unknown()
		in.UnknownFields = names
		extra += more
		cut += f.cut
		lost += f.lost
		if f.rows > MaxRows {
			return &RefusedError{File: f.name(), Code: CodeTooLarge, Reason: fmt.Sprintf("%d rows; the limit is %d", f.rows, MaxRows)}
		}
		imp.Files = append(imp.Files, in)
	}
	if extra > 0 {
		r.notices = append(r.notices, fmt.Sprintf("%d further unread field names are not listed (the list holds %d per file)", extra, MaxUnknown))
	}
	if cut > 0 {
		r.notices = append(r.notices, fmt.Sprintf("%d strings over %d bytes were dropped; their elements were kept", cut, MaxString))
	}
	if lost > 0 {
		r.notices = append(r.notices, fmt.Sprintf("%d further unreadable field names are not listed (the list holds %d per row)", lost, MaxUnreadable))
	}
	for _, kind := range slices.Sorted(mapKeys(r.skipped)) {
		r.notices = append(r.notices, fmt.Sprintf("%d %s elements had no identifier and were skipped", r.skipped[kind], kind))
	}
	rows := imp.Rows
	for name, n := range map[string]int{"agents": len(rows.Agents), "tools": len(rows.Tools), "grants": len(rows.Grants),
		"secrets": len(rows.Secrets), "endpoints": len(rows.Endpoints), "creators": len(rows.Creators)} {
		if n > MaxRows {
			return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("%d %s rows in the set; the limit is %d", n, name, MaxRows)}
		}
	}
	for _, l := range r.opt.Locations {
		r.locs[l] = true
	}
	if len(r.locs) > MaxLocations {
		return &RefusedError{Code: CodeTooLarge, Reason: fmt.Sprintf("%d locations; the limit is %d", len(r.locs), MaxLocations)}
	}
	imp.Locations = slices.Sorted(mapKeys(r.locs))
	if imp.Locations == nil {
		imp.Locations = []string{}
	}
	return nil
}

func mapKeys[K comparable, V any](m map[K]V) func(yield func(K) bool) {
	return func(yield func(K) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// skip counts an element that has no identifier to build a record from.
func (r *reader) skip(kind Kind) { r.skipped[string(kind)]++ }

// loc adds a place the set covers.
func (r *reader) loc(l string) {
	if l != "" && len(l) <= 253 && !hasControl(l) {
		r.locs[l] = true
	}
}

// notice adds a statement for the operator, once.
func (r *reader) notice(s string) {
	if !slices.Contains(r.notices, s) {
		r.notices = append(r.notices, s)
	}
}

func (r *reader) notEvaluated(rule, reason string) {
	r.imp.RulesNotEvaluated = append(r.imp.RulesNotEvaluated, NotEvaluated{Rule: rule, Reason: reason})
}

// secrets adds the secret-looking environment values of one element. A value
// that is a reference or a placeholder is not a literal. It returns the names
// of all variables, secret or not.
func (r *reader) envSecrets(f *fileData, agent string, vars []pair) (names []string) {
	for _, p := range vars {
		names = append(names, p.k)
		if p.v == "" {
			continue
		}
		if (r.opt.Engine.IsSecretKey(p.k) && !r.opt.Engine.KeepValue(p.v)) || r.opt.Engine.MatchesShape([]byte(p.v)) {
			r.imp.Rows.Secrets = append(r.imp.Rows.Secrets, Secret{Where: Where{File: f.idx}, Agent: agent, KeyName: p.k, KindGuess: kindGuess(p.k),
				LengthClass: redact.LenClass(len(p.v)), Fingerprint: r.opt.Key.Fingerprint([]byte(p.v))})
		}
	}
	return names
}

func kindGuess(key string) string {
	k := strings.ToLower(key)
	switch {
	case strings.Contains(k, "oauth") || strings.Contains(k, "refresh"):
		return "oauth-token"
	case strings.Contains(k, "authorization") || strings.Contains(k, "bearer"):
		return "bearer-token"
	case strings.Contains(k, "password") || strings.Contains(k, "passwd"):
		return "password"
	case strings.Contains(k, "key"):
		return "api-key"
	case strings.Contains(k, "token"):
		return "token"
	case strings.Contains(k, "secret"):
		return "secret"
	}
	return ""
}
