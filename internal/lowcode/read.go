package lowcode

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/redact"
)

// rd holds the state of one Read: the rows being built and what the reading
// noticed on the way.
type rd struct {
	opt   Options
	eng   *redact.Engine
	imp   *Import
	files []*fileState

	sawNodes map[int]bool
	seenLit  map[string]bool
	litCount map[string]int
	limits   map[string]int
	notes    []string
	noteSeen map[string]bool
	owners   map[string]bool
	conflict int
	orgEnv   string
}

type fileState struct {
	rows    int
	ignored int
	unknown map[string]bool
	names   []string // member names seen at the top level, for a refusal message
}

func (r *rd) limit(name string, n int) { r.limits[name] += n }

func (r *rd) notef(format string, a ...any) {
	s := fmt.Sprintf(format, a...)
	if !r.noteSeen[s] {
		r.noteSeen[s] = true
		r.notes = append(r.notes, s)
	}
}

// unknown records the name of a member that was present and not read.
func (r *rd) unknown(file int, name string) {
	r.files[file].unknown[name] = true
}

func (r *rd) foundNames(file int) string {
	var out []string
	for _, n := range r.files[file].names {
		if len(out) == maxFoundNames {
			out = append(out, "...")
			break
		}
		out = append(out, quote(n))
	}
	return strings.Join(out, ", ")
}

// owner records who a file says owns, created or is the project of an agent.
func (r *rd) owner(file, line int, agent, principal, role string) {
	principal = strings.TrimSpace(principal)
	if principal == "" {
		return
	}
	if len(principal) > 253 {
		principal = cutUTF8(principal, 253)
	}
	via := "name"
	switch {
	case strings.Contains(principal, "@") && !strings.ContainsAny(principal, " \t<>"):
		via = "email"
	case !strings.ContainsAny(principal, " \t<>@"):
		via = "username"
	}
	key := agent + "\x00" + role + "\x00" + via + "\x00" + principal
	if r.owners[key] {
		return
	}
	r.owners[key] = true
	r.imp.Rows.OwnerLinks = append(r.imp.Rows.OwnerLinks, OwnerLink{Where: Where{File: file, Line: line}, Agent: agent, Principal: principal, Role: role, Via: via})
}

type read struct {
	file     File
	sum      string
	docs     []doc
	t        *table
	b        *binding
	next     bool
	byt      []byte
	index    int // position in the sorted order
	docNames []string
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
		return nil, nil, &RefusedError{Reason: "the export time is in the future"}
	}
	eng := opt.Engine
	if eng == nil {
		var err error
		if eng, err = redact.Default(); err != nil {
			return nil, nil, err
		}
	}
	r := &rd{opt: opt, eng: eng, sawNodes: map[int]bool{}, seenLit: map[string]bool{}, litCount: map[string]int{}, limits: map[string]int{},
		noteSeen: map[string]bool{}, owners: map[string]bool{},
		imp: &Import{Schema: Schema, Tenant: opt.Tenant, Platform: opt.Platform, Account: opt.Account,
			ExportedAt: exported.UTC().Truncate(time.Second), ImportedAt: opt.Now.UTC().Truncate(time.Second),
			Complete: opt.Platform == Zapier && opt.Complete}}

	var reads []*read
	seen := map[string]bool{}
	used := map[string]bool{}
	for _, fl := range files {
		sum := fileDigest(fl)
		if seen[string(fl.Kind)+sum] {
			return nil, nil, refuse(fl, 0, catMalformed, "the same file was given twice")
		}
		seen[string(fl.Kind)+sum] = true
		rr, err := r.load(fl, sum, used)
		if err != nil {
			return nil, nil, err
		}
		reads = append(reads, rr)
	}
	for field := range opt.Columns {
		if !used[field] {
			return nil, nil, &RefusedError{Reason: "--column " + quote(field) + " names a header that no file has"}
		}
	}
	slices.SortFunc(reads, func(a, b *read) int {
		return cmp.Or(strings.Compare(string(a.file.Kind), string(b.file.Kind)), strings.Compare(a.sum, b.sum))
	})

	pages := map[Kind]int{}
	last := map[Kind]int{} // pages of a kind that carry no next marker
	for _, x := range reads {
		pages[x.file.Kind]++
		if !x.next && x.file.Linked == 0 {
			last[x.file.Kind]++
		}
	}
	var partialKinds []Kind
	for _, k := range sortedKinds(pages) {
		if last[k] == 0 {
			partialKinds = append(partialKinds, k)
		}
		if pages[k] > 1 {
			r.notef("%s: joined from %d pages; a missing middle page cannot be detected", k, pages[k])
		}
	}
	if len(partialKinds) > 0 {
		r.imp.Partial = true
		if !opt.Partial {
			names := make([]string, len(partialKinds))
			for i, k := range partialKinds {
				names[i] = string(k)
			}
			return nil, nil, &RefusedError{Reason: "the export is partial (a next-page marker is still open in " + strings.Join(names, ", ") +
				"); give the missing page, or --partial to import it as partial"}
		}
	}
	if opt.Platform == Zapier && !opt.Complete {
		r.imp.Partial = true
	}

	for i, x := range reads {
		r.files = append(r.files, &fileState{unknown: map[string]bool{}})
		if err := r.extract(i, x); err != nil {
			return nil, nil, err
		}
		if x.b != nil && x.b.err != nil {
			return nil, nil, x.b.err
		}
		in := InputFile{Kind: x.file.Kind, SHA256: x.sum, Size: sizeOf(x.file), Rows: r.files[i].rows,
			Partial: slices.Contains(partialKinds, x.file.Kind)}
		if pages[x.file.Kind] > 1 {
			in.Pages = pages[x.file.Kind]
		}
		if x.file.Kind == AgentforceMetadata {
			in.Members = len(x.file.Members)
			in.MembersIgnored = x.file.Ignored + r.files[i].ignored
			if in.Members == 0 {
				in.Members = 1
			}
		}
		if x.b != nil {
			for _, u := range x.b.unknown {
				r.unknown(i, u)
			}
		}
		r.imp.Files = append(r.imp.Files, in)
	}
	extra := 0
	for i := range r.imp.Files {
		names := make([]string, 0, len(r.files[i].unknown))
		for n := range r.files[i].unknown {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			if len(r.imp.Files[i].UnknownFields) == MaxUnknown {
				extra++
				continue
			}
			r.imp.Files[i].UnknownFields = append(r.imp.Files[i].UnknownFields, cutUTF8(n, MaxUnknownLen))
		}
	}
	if extra > 0 {
		r.notef("%d further unread field names are not listed (the list holds %d per file)", extra, MaxUnknown)
	}
	r.finish(reads, pages)
	return r.imp, r.notes, nil
}

func sizeOf(f File) int {
	if f.Kind == AgentforceMetadata {
		n := 0
		for _, m := range f.Members {
			n += len(m.Data)
		}
		return n
	}
	return len(f.Data)
}

func sortedKinds(m map[Kind]int) []Kind {
	var out []Kind
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// fileDigest is the SHA-256 of a file; for the metadata folder, of the sorted
// list of the digests of its files.
func fileDigest(f File) string {
	if f.Kind != AgentforceMetadata {
		return digest(f.Data)
	}
	sums := make([]string, 0, len(f.Members))
	for _, m := range f.Members {
		sums = append(sums, digest(m.Data))
	}
	slices.Sort(sums)
	return digest([]byte(strings.Join(sums, "\n")))
}

func checkSet(files []File, opt Options) error {
	switch {
	case !oneOf(opt.Platform, N8n, Zapier, Agentforce):
		return &RefusedError{Reason: "unknown platform " + quote(opt.Platform)}
	case opt.Account == "" || len(opt.Account) > 253 || strings.TrimSpace(opt.Account) != opt.Account:
		return &RefusedError{Reason: "the account is empty, over 253 bytes or has spaces at an end"}
	case len(files) == 0:
		return &RefusedError{Reason: "no files"}
	case len(files) > MaxFiles:
		return &RefusedError{Reason: fmt.Sprintf("%s: %d files; the limit is %d (export one file for all workflows)", catTooLarge, len(files), MaxFiles)}
	case opt.Complete && opt.Platform != Zapier:
		return &RefusedError{Reason: "--complete applies to Zapier Zap exports only"}
	}
	for _, r := range opt.Account {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return &RefusedError{Reason: "the account holds a control character"}
		}
	}
	total, meta := 0, 0
	for _, fl := range files {
		if p, ok := PlatformOf(fl.Kind); !ok || p != opt.Platform {
			return refuse(fl, 0, catNotExport, "kind %s is not a %s export", quote(string(fl.Kind)), opt.Platform)
		}
		total += sizeOf(fl)
		if fl.Kind == AgentforceMetadata {
			if meta++; meta > 1 {
				return refuse(fl, 0, catMalformed, "agentforce-metadata is given twice")
			}
		}
	}
	for _, need := range requiredKinds(opt.Platform) {
		if !slices.ContainsFunc(files, func(f File) bool { return slices.Contains(need, f.Kind) }) {
			names := make([]string, len(need))
			for i, k := range need {
				names[i] = string(k)
			}
			return &RefusedError{Reason: catMissing + ": " + opt.Platform + " needs " + strings.Join(names, " or ")}
		}
	}
	if total > MaxSetBytes {
		return &RefusedError{Reason: fmt.Sprintf("%s: the files are %d bytes in all; the limit is %d", catTooLarge, total, MaxSetBytes)}
	}
	return nil
}

// requiredKinds lists, per platform, the groups of kinds of which the set
// must hold one.
func requiredKinds(platform string) [][]Kind {
	switch platform {
	case N8n:
		return [][]Kind{{N8nWorkflows}}
	case Zapier:
		return [][]Kind{{ZapierZaps, ZapierAgents, ZapierMCP}}
	case Agentforce:
		return [][]Kind{{SFOrg}, {AgentforceMetadata}}
	}
	return nil
}

var tableSpecs = map[Kind][]field{
	N8nUsers:              {fd("id", true, "id"), fd("mail", true, "email", "mail", "emailaddress"), fd("pending", false, "isPending", "pending"), fd("disabled", false, "disabled", "isDisabled")},
	ZapierConnections:     zapConnectionFields,
	ZapierMembers:         zapMemberFields,
	SFOrg:                 {fd("id", true, "Id"), fd("name", false, "Name"), fd("sandbox", false, "IsSandbox"), fd("instance", false, "InstanceName")},
	AgentforceAgents:      {fd("developer", true, "DeveloperName"), fd("label", false, "MasterLabel"), fd("type", false, "Type"), fd("agenttype", false, "AgentType"), fd("creator", false, "CreatedBy.Username"), fd("created", false, "CreatedDate")},
	SalesforceUsers:       {fd("username", true, "Username"), fd("active", false, "IsActive"), fd("profile", false, "Profile.Name")},
	SalesforcePermissions: {fd("assignee", true, "Assignee.Username"), fd("set", true, "PermissionSet.Name"), fd("group", false, "PermissionSetGroupId")},
}

// load reads one file far enough to refuse it or to extract rows from it.
func (r *rd) load(f File, sum string, used map[string]bool) (*read, error) {
	x := &read{file: f, sum: sum}
	switch f.Kind {
	case AgentforceMetadata:
		return x, nil
	}
	data, err := text(f)
	if err != nil {
		return nil, err
	}
	x.byt = data
	switch f.Kind {
	case N8nWorkflows, ZapierZaps, ZapierAgents, ZapierMCP:
		trim := strings.TrimLeft(string(head(data, 64)), " \t\r\n")
		if trim == "" || (trim[0] != '{' && trim[0] != '[') {
			return nil, refuse(f, 1, catMalformed, "the file is not JSON; export JSON")
		}
		docs, _, err := jsonDocs(f, data, MaxWorkflows)
		if err != nil {
			return nil, err
		}
		x.docs = docs
		if f.Kind == N8nWorkflows {
			for _, d := range docs {
				if n8nNext(d.root) {
					x.next = true
				}
			}
		}
		for _, d := range docs {
			switch d.root.Kind {
			case parse.Map:
				for _, e := range d.root.Entries {
					x.names(e.Key)
				}
			case parse.List:
				for _, it := range d.root.Items {
					if it.Kind == parse.Map {
						for _, e := range it.Entries {
							x.names(e.Key)
						}
					}
				}
			}
		}
		return x, nil
	}
	if f.Kind == SFOrg || f.Kind == AgentforceAgents || f.Kind == SalesforceUsers || f.Kind == SalesforcePermissions {
		if err := sfCredentialCheck(f, data); err != nil {
			return nil, err
		}
	}
	nextFn := func(root *parse.Node) bool { return false }
	switch f.Kind {
	case N8nUsers:
		nextFn = n8nNext
	case SFOrg, AgentforceAgents, SalesforceUsers, SalesforcePermissions:
		nextFn = sfNext
	}
	t, err := readTable(f, data, nextFn)
	if err != nil {
		return nil, err
	}
	b, err := bind(f, t, tableSpecs[f.Kind], r.opt.Columns, used)
	if err != nil {
		return nil, err
	}
	x.t, x.b, x.next = t, b, t.next
	return x, nil
}

func (x *read) names(n string) {
	if !slices.Contains(x.docNames, n) && len(x.docNames) <= maxFoundNames {
		x.docNames = append(x.docNames, n)
	}
}

func (r *rd) extract(i int, x *read) error {
	switch x.file.Kind {
	case N8nWorkflows:
		r.files[i].names = x.docNames
		return r.n8nWorkflows(i, x.file, x.docs)
	case N8nUsers:
		r.userRows(i, x, n8nUser)
	case ZapierZaps:
		r.files[i].names = x.docNames
		return r.zapierZaps(i, x.file, x.docs)
	case ZapierAgents:
		r.files[i].names = x.docNames
		return r.zapierRows(i, x.file, x.docs, KindZapierAgent, "agent:")
	case ZapierMCP:
		r.files[i].names = x.docNames
		return r.zapierRows(i, x.file, x.docs, KindZapierMCP, "mcp:")
	case ZapierConnections:
		return r.zapierConnections(i, x)
	case ZapierMembers:
		r.userRows(i, x, zapMember)
	case SFOrg:
		return r.sfOrg(i, x)
	case AgentforceMetadata:
		return r.agentforceMetadata(i, x.file)
	case AgentforceAgents:
		r.sfAgents(i, x)
	case SalesforceUsers:
		r.userRows(i, x, sfUser)
	case SalesforcePermissions:
		r.sfPermissions(i, x)
	}
	return nil
}

// finish adds what depends on the whole set: sorted rows, the rules that
// could not be judged, and the statements for the operator.
func (r *rd) finish(reads []*read, pages map[Kind]int) {
	imp := r.imp
	has := map[Kind]bool{}
	formulas := 0
	csv := false
	for _, x := range reads {
		has[x.file.Kind] = true
		if x.t != nil {
			formulas += x.t.formula
			csv = csv || !x.t.json
		}
	}
	if formulas > 0 {
		r.notef("%d cells start like a formula; they are read as text and neutralised in every output", formulas)
	}
	if csv {
		r.notef("CSV files carry no sign of being cut short: a truncated CSV cannot be told from a complete one")
	}
	if n := callDepthStops(&imp.Rows); n > 0 {
		r.limits[LimitCallDepth] += n
	}
	for k, n := range r.limits {
		if n > 0 {
			imp.LimitsReached = append(imp.LimitsReached, LimitReached{Limit: k, Count: n})
		}
	}
	slices.SortFunc(imp.LimitsReached, func(a, b LimitReached) int { return strings.Compare(a.Limit, b.Limit) })
	for _, l := range imp.LimitsReached {
		switch l.Limit {
		case LimitCallDepth:
			r.notef("%d calls of one workflow by another stop at %d levels; what lies beyond is unknown-tools", l.Count, MaxCallDepth)
		case LimitStringLength:
			r.notef("%d strings over %d bytes were dropped and not read; their elements are kept", l.Count, MaxString)
		case LimitLiteralsPerAgt:
			r.notef("%d further secret-looking values were not listed (the limit is %d per agent)", l.Count, MaxLiterals)
		}
	}
	if imp.Platform == Agentforce && r.orgEnv != "" {
		for i := range imp.Rows.Agents {
			imp.Rows.Agents[i].Container = r.orgEnv
		}
	}
	imp.RulesNotEvaluated = notEvaluated(imp.Platform, has)
	if imp.RulesNotEvaluated == nil {
		imp.RulesNotEvaluated = []NotEvaluated{}
	}
	r.platformNotices(has)
	sortRows(&imp.Rows)
}

func sortRows(rs *Rows) {
	key := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	strip := func(s string) string { return lineMember.ReplaceAllString(s, "") }
	sortBy(rs.Agents, func(a, b Agent) int {
		return cmp.Or(strings.Compare(a.ID, b.ID), strings.Compare(strip(key(a)), strip(key(b))))
	})
	sortBy(rs.Nodes, func(a, b Node) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.ID, b.ID), strings.Compare(a.Type, b.Type), strings.Compare(strip(key(a)), strip(key(b))))
	})
	sortBy(rs.Triggers, func(a, b Trigger) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.Node, b.Node), strings.Compare(strip(key(a)), strip(key(b))))
	})
	sortBy(rs.CredentialRefs, func(a, b CredentialRef) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.Node, b.Node), strings.Compare(strip(key(a)), strip(key(b))))
	})
	sortBy(rs.Literals, func(a, b Literal) int {
		return cmp.Or(strings.Compare(a.Agent, b.Agent), strings.Compare(a.Node, b.Node), strings.Compare(strip(key(a)), strip(key(b))))
	})
	sortBy(rs.OwnerLinks, func(a, b OwnerLink) int { return strings.Compare(strip(key(a)), strip(key(b))) })
	sortBy(rs.Users, func(a, b User) int { return strings.Compare(strip(key(a)), strip(key(b))) })
	sortBy(rs.Connections, func(a, b Connection) int { return strings.Compare(strip(key(a)), strip(key(b))) })
	sortBy(rs.Grants, func(a, b Grant) int { return strings.Compare(strip(key(a)), strip(key(b))) })
}

func sortBy[T any](s []T, c func(a, b T) int) { slices.SortStableFunc(s, c) }
