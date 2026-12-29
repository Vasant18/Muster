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
	open := map[Kind]int{} // pages of a kind with no next marker
	for _, r := range reads {
		pages[r.file.Kind]++
		if !r.t.next {
			open[r.file.Kind]++
		}
	}
	var partialKinds []string
	for _, k := range sortedKinds(pages) {
		if pages[k] == 1 && open[k] == 0 || pages[k] > 1 && open[k] != 1 {
			partialKinds = append(partialKinds, string(k))
		}
		if pages[k] > 1 && open[k] == 1 {
			notices = append(notices, fmt.Sprintf("%s: joined from %d pages; a missing middle page cannot be detected", k, pages[k]))
		}
	}
	if len(partialKinds) > 0 {
		imp.Partial = true
		if !opt.Partial {
			return nil, nil, &RefusedError{Reason: "the export is partial (a next-page marker is still open in " +
				strings.Join(partialKinds, ", ") + "); give the missing page, or --partial to import it as partial"}
		}
	}
	extra, formulas := 0, 0
	csvSeen := false
	for i, r := range reads {
		switch v, _ := VendorOf(r.file.Kind); v {
		case Microsoft:
			readEntra(r.file.Kind, r.b, i, &imp.Rows)
		case Google:
			readGoogle(r.file.Kind, r.b, i, &imp.Rows)
		}
		if r.b.err != nil {
			return nil, nil, r.b.err
		}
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
	notices = append(notices, vendorNotices(imp)...)
	imp.RulesNotEvaluated = notEvaluated(imp.Vendor)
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
	if s, ok := entraSpecs[k]; ok {
		return s
	}
	return googleSpecs[k]
}

func checkSet(files []File, opt Options) error {
	switch {
	case opt.Vendor != Microsoft && opt.Vendor != Google:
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

func notEvaluated(vendor string) []NotEvaluated {
	if vendor == Google {
		return []NotEvaluated{{Rule: "MS-082", Reason: "no documented Google export says an app was granted for everyone"}}
	}
	return []NotEvaluated{}
}

func vendorNotices(imp *Import) []string {
	has := map[Kind]bool{}
	for _, in := range imp.Files {
		has[in.Kind] = true
	}
	switch imp.Vendor {
	case Microsoft:
		out := []string{"Entra exports carry no account identifier: only your choice of --tenant and --account says whose they are"}
		if !has[EntraAppRoles] {
			out = append(out, "application permissions not examined: no entra-app-roles file was given")
		}
		return out
	case Google:
		out := []string{"Google exports carry no account identifier: only your choice of --tenant and --account says whose they are",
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
	}
	return nil
}
