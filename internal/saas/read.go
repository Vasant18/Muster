package saas

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Read turns the files of one import set into the stored form. It refuses the
// whole set at the first file it cannot trust. The notices are plain
// statements for the operator; none holds file content.
func Read(files []File, opt Options) (*Import, []string, error) {
	if err := checkSet(files, opt); err != nil {
		return nil, nil, err
	}
	var notices []string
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

	type read struct {
		file File
		sum  string
		t    *table
		b    *binding
	}
	var reads []read
	seen := map[string]bool{}
	used := map[string]bool{}
	for _, fl := range files {
		sum := digest(fl.Data)
		if seen[string(fl.Kind)+sum] {
			return nil, nil, refuse(fl, 0, "the same file was given twice")
		}
		seen[string(fl.Kind)+sum] = true
		t, err := readTable(fl)
		if err != nil {
			return nil, nil, err
		}
		spec := specOf(fl.Kind)
		b, err := bind(fl, t, spec, opt.Columns, used)
		if err != nil {
			return nil, nil, err
		}
		if err := requireOne(fl, b); err != nil {
			return nil, nil, err
		}
		b.account = opt.Account
		reads = append(reads, read{file: fl, sum: sum, t: t, b: b})
	}
	for field := range opt.Columns {
		if !used[field] {
			return nil, nil, &RefusedError{Reason: "--column " + quote(field) + " names a header that no file has"}
		}
	}
	slices.SortFunc(reads, func(a, b read) int {
		if c := strings.Compare(string(a.file.Kind), string(b.file.Kind)); c != 0 {
			return c
		}
		return strings.Compare(a.sum, b.sum)
	})

	imp := &Import{Schema: Schema, Tenant: opt.Tenant, Vendor: opt.Vendor, Account: opt.Account,
		ExportedAt: exported.UTC().Truncate(time.Second), ImportedAt: opt.Now.UTC().Truncate(time.Second)}
	pages := map[Kind]int{}
	open := map[Kind]int{}   // pages of a kind with no next marker
	marked := map[Kind]int{} // pages of a kind with a next marker
	totals, listed := map[Kind]int{}, map[Kind]int{}
	for _, r := range reads {
		pages[r.file.Kind]++
		if r.t.next {
			marked[r.file.Kind]++
		} else {
			open[r.file.Kind]++
		}
		totals[r.file.Kind] = max(totals[r.file.Kind], r.t.total)
		listed[r.file.Kind] += len(r.t.rows)
	}
	var partialKinds []string
	for _, k := range sortedKinds(pages) {
		switch pageRule(k) {
		case strictPages:
			if pages[k] == 1 && open[k] == 0 || pages[k] > 1 && open[k] != 1 {
				partialKinds = append(partialKinds, string(k))
			}
			if pages[k] > 1 && open[k] == 1 {
				notices = append(notices, fmt.Sprintf("%s: joined from %d pages; a missing middle page cannot be detected", k, pages[k]))
			}
		case loosePages:
			if marked[k] > 0 && open[k] == 0 {
				partialKinds = append(partialKinds, string(k))
			}
			if pages[k] > 1 {
				notices = append(notices, fmt.Sprintf("%s: joined from %d files; a missing page cannot be detected", k, pages[k]))
			}
		case totalCount:
			if pages[k] > 1 {
				notices = append(notices, fmt.Sprintf("%s: joined from %d files; a missing page is found by the count of results", k, pages[k]))
			}
			if totals[k] > listed[k] {
				partialKinds = append(partialKinds, string(k))
				notices = append(notices, fmt.Sprintf("%s: the files say %d results exist and hold %d", k, totals[k], listed[k]))
			}
		default:
			if pages[k] > 1 {
				notices = append(notices, fmt.Sprintf("%s: joined from %d files; a missing page cannot be detected", k, pages[k]))
			}
		}
	}
	if len(partialKinds) > 0 {
		imp.Partial = true
		if !opt.Partial {
			return nil, nil, &RefusedError{Reason: "the export is partial (" + partialWhy(partialKinds) + "); give the missing page, or --partial to import it as partial"}
		}
	}
	extra, formulas := 0, 0
	oktaRows, oktaHosts := 0, 0
	csvSeen := false
	for i, r := range reads {
		switch v, _ := VendorOf(r.file.Kind); v {
		case Microsoft:
			if r.file.Kind == CopilotInventory {
				readCopilot(r.b, i, &imp.Rows)
			} else {
				readEntra(r.file.Kind, r.b, i, &imp.Rows)
			}
		case Google:
			readGoogle(r.file.Kind, r.b, i, &imp.Rows)
		case Slack:
			readSlack(r.file.Kind, r.b, i, &imp.Rows)
		case GitHub:
			readGitHub(r.file.Kind, r.b, i, &imp.Rows)
		case Okta:
			readOkta(r.file.Kind, r.b, i, &imp.Rows)
			oktaRows += len(r.t.rows)
			oktaHosts += r.b.hosts
		}
		if r.b.err != nil {
			return nil, nil, r.b.err
		}
		notices = append(notices, r.b.notices...)
		in := InputFile{Kind: r.file.Kind, SHA256: r.sum, Size: len(r.file.Data), Rows: len(r.t.rows), Partial: imp.Partial && slices.Contains(partialKinds, string(r.file.Kind))}
		if pages[r.file.Kind] > 1 {
			in.Pages = pages[r.file.Kind]
		}
		for _, u := range r.b.unknown {
			if len(in.UnknownFields) == MaxUnknown {
				extra++
				continue
			}
			if len(u) > MaxUnknownLen {
				u = cutUTF8(u, MaxUnknownLen)
			}
			in.UnknownFields = append(in.UnknownFields, u)
		}
		if !r.t.json {
			csvSeen = true
		}
		formulas += r.t.formula
		imp.Files = append(imp.Files, in)
	}
	if extra > 0 {
		notices = append(notices, fmt.Sprintf("%d further unread field names are not listed (the list holds %d per file)", extra, MaxUnknown))
	}
	if formulas > 0 {
		notices = append(notices, fmt.Sprintf("%d cells start like a formula; they are read as text and neutralised in every output", formulas))
	}
	if csvSeen {
		notices = append(notices, "CSV files carry no sign of being cut short: a truncated CSV cannot be told from a complete one")
	}
	notices = append(notices, vendorNotices(imp, oktaRows, oktaHosts)...)
	imp.RulesNotEvaluated = notEvaluated(imp)
	return imp, notices, nil
}

func cutUTF8(s string, n int) string {
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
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

func specOf(k Kind) []field {
	for _, m := range []map[Kind][]field{entraSpecs, googleSpecs, copilotSpecs, slackSpecs, githubSpecs, oktaSpecs} {
		if s, ok := m[k]; ok {
			return s
		}
	}
	return nil
}

// requireOne refuses a file that lacks every name of a group when the vendor
// needs one of them.
func requireOne(file File, b *binding) error {
	names := needOne[file.Kind]
	if len(names) == 0 || slices.ContainsFunc(names, b.has) {
		return nil
	}
	var found []string
	for _, c := range b.t.columns {
		if len(found) == maxFoundNames {
			found = append(found, "...")
			break
		}
		found = append(found, quote(c.name))
	}
	return refuse(file, 0, "no column or member for any of %s; found: %s", strings.Join(names, ", "), strings.Join(found, ", "))
}

// How a kind says a page set is complete.
const (
	noPages     = iota // the files carry no sign of being cut short
	strictPages        // exactly one page of the kind has no next marker
	loosePages         // a marker exists, but one file may belong to another request
	totalCount         // the files say how many results exist in all
)

func pageRule(k Kind) int {
	switch k {
	case GitHubInstallations:
		return totalCount
	case OktaOwners, OktaAIAgents:
		return loosePages
	case SlackApproved, CopilotInventory, GoogleAppsConfigured, GoogleAppsAccessed, GoogleTokens, GoogleUsers,
		EntraGrants, EntraServicePrincipals, EntraAppRoles, EntraOwners, EntraAgentIdentities, EntraSponsors, EntraUsers:
		return strictPages
	}
	return noPages
}

func partialWhy(kinds []string) string {
	return "a next-page marker is still open or a count is not reached in " + strings.Join(kinds, ", ")
}

func checkSet(files []File, opt Options) error {
	switch {
	case !slices.Contains([]string{Microsoft, Google, Slack, GitHub, Okta}, opt.Vendor):
		return &RefusedError{Reason: "unknown vendor " + quote(opt.Vendor)}
	case opt.Account == "" || len(opt.Account) > 253 || strings.TrimSpace(opt.Account) != opt.Account:
		return &RefusedError{Reason: "the account is empty, over 253 bytes or has spaces at an end"}
	case len(files) == 0:
		return &RefusedError{Reason: "no files"}
	case len(files) > MaxFiles:
		return &RefusedError{Reason: fmt.Sprintf("%d files; the limit is %d", len(files), MaxFiles)}
	}
	for _, r := range opt.Account {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 {
			return &RefusedError{Reason: "the account holds a control character"}
		}
	}
	total := 0
	for _, fl := range files {
		if v, ok := VendorOf(fl.Kind); !ok || v != opt.Vendor {
			return refuse(fl, 0, "kind %s is not a %s export", quote(string(fl.Kind)), opt.Vendor)
		}
		total += len(fl.Data)
	}
	if total > MaxSetBytes {
		return &RefusedError{Reason: fmt.Sprintf("the files are %d bytes in all; the limit is %d", total, MaxSetBytes)}
	}
	return nil
}

func notEvaluated(imp *Import) []NotEvaluated {
	out := []NotEvaluated{}
	has := map[Kind]bool{}
	for _, in := range imp.Files {
		has[in.Kind] = true
	}
	switch imp.Vendor {
	case Google:
		out = append(out, NotEvaluated{Rule: "MS-082", Reason: "no documented Google export says an app was granted for everyone"})
	case Slack:
		out = append(out, NotEvaluated{Rule: "MS-082", Reason: "no documented Slack export says an app was installed for everyone"})
	case Microsoft:
		if has[CopilotInventory] {
			ops, sharing := false, false
			for _, a := range imp.Rows.CopilotAgents {
				ops = ops || a.Connectors != nil
				sharing = sharing || a.SharedWithTenant != Unknown
			}
			if !ops {
				out = append(out, NotEvaluated{Rule: "MS-080", Reason: "Copilot Studio agents: the inventory lists no connector operations"})
			}
			if !sharing {
				out = append(out, NotEvaluated{Rule: "MS-082", Reason: "Copilot Studio agents: the inventory has no sharing data"})
			}
		}
	case Okta:
		if !has[OktaGrants] {
			out = append(out, NotEvaluated{Rule: "MS-080", Reason: "no okta-grants file was given, so the scopes the apps hold are not examined"},
				NotEvaluated{Rule: "MS-082", Reason: "no okta-grants file was given, so the grants the whole org made are not examined"})
		}
	}
	return out
}

func vendorNotices(imp *Import, oktaRows, oktaHosts int) []string {
	has := map[Kind]bool{}
	for _, in := range imp.Files {
		has[in.Kind] = true
	}
	const noID = " exports carry no account identifier: only your choice of --tenant and --account says whose they are"
	switch imp.Vendor {
	case Microsoft:
		out := []string{"Entra exports carry no account identifier: only your choice of --tenant and --account says whose they are"}
		if has[CopilotInventory] {
			out = append(out, "Copilot Studio agents: a tenantId in the inventory is checked against --account; a file without one is not")
		}
		anyEntra := false
		for k := range has {
			anyEntra = anyEntra || k != CopilotInventory
		}
		if anyEntra && !has[EntraAppRoles] {
			out = append(out, "application permissions not examined: no entra-app-roles file was given")
		}
		return out
	case Google:
		out := []string{"Google" + noID,
			"domain-wide delegation is not examined: Google documents no export of it"}
		domain := strings.ToLower(imp.Account)
		outside := 0
		for _, u := range imp.Rows.Users {
			if _, d, ok := strings.Cut(strings.ToLower(u.Login), "@"); ok && d != domain && !strings.HasSuffix(d, "."+domain) {
				outside++
			}
		}
		if outside > 0 {
			out = append(out, fmt.Sprintf("%d user addresses are outside the account domain (a Workspace can hold several domains)", outside))
		}
		return out
	case Slack:
		return []string{"Slack" + noID, "Slack lists no owner of an app: owners come from owners.csv only"}
	case GitHub:
		out := []string{}
		if !has[GitHubAudit] {
			out = append(out, "no github-audit file was given: the installer of each app is unknown, so owners come from owners.csv only")
		} else {
			out = append(out, "the audit log reaches back about 180 days: an app installed earlier has no installer here")
		}
		return out
	case Okta:
		out := []string{"Okta response bodies carry no sign of a missing page, except a next link in okta-owners and okta-ai-agents"}
		if oktaRows > 0 && oktaHosts == 0 {
			out = append(out, "no Okta file names the org host: only your choice of --tenant and --account says whose they are")
		}
		return out
	}
	return nil
}
