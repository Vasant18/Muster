// Command gen writes the redaction data and the allowlist from the
// catalogue into the collection scripts, and copies the scripts to where the
// binary embeds them for the kit. Run it with go generate ./scripts.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
)

// The generated part of each script sits between these marker lines.
const (
	beginMarker = "# BEGIN GENERATED: redaction data (go generate ./scripts)"
	endMarker   = "# END GENERATED: redaction data"
)

// The two scripts, relative to the scripts directory.
const (
	unixScript    = "collect-unix.sh"
	windowsScript = "collect-windows.ps1"
)

// The allowlist part sits between these.
const (
	allowBegin = "# BEGIN GENERATED: allowlist (go generate ./scripts)"
	allowEnd   = "# END GENERATED: allowlist"
)

// kitDir holds the copies of the scripts the binary embeds for the kit,
// relative to the scripts directory.
const kitDir = "../cmd/muster/kit"

// splice replaces the generated parts of a script with fresh data.
func splice(name, script string, r *catalog.Redaction, a *catalog.Allowlist) (string, error) {
	cat, err := catalog.Builtin()
	if err != nil {
		return "", err
	}
	id := []string{cat.Version, r.Version, bundle.Schema}
	for _, v := range id {
		if strings.ContainsAny(v, "\t\n\r'\"$`\\") {
			return "", fmt.Errorf("%q cannot sit in a script", v)
		}
	}
	var data, allowData string
	switch name {
	case unixScript:
		data, err = shellData(r)
		data = shellIdentity(id) + data
		if err == nil {
			allowData, err = shellAllow(a)
		}
	case windowsScript:
		data, err = powershellData(r)
		data = powershellIdentity(id) + data
		if err == nil {
			allowData, err = powershellAllow(a)
		}
	default:
		return "", fmt.Errorf("unknown script %s", name)
	}
	if err != nil {
		return "", err
	}
	script, err = section(name, script, beginMarker, endMarker, data)
	if err != nil {
		return "", err
	}
	return section(name, script, allowBegin, allowEnd, allowData)
}

func section(name, script, begin, end, data string) (string, error) {
	i := strings.Index(script, begin+"\n")
	j := strings.Index(script, end+"\n")
	if i < 0 || j < i || strings.Count(script, begin) != 1 || strings.Count(script, end) != 1 {
		return "", fmt.Errorf("%s: generated markers missing or repeated", name)
	}
	return script[:i+len(begin)+1] + data + script[j:], nil
}

// shellIdentity names the catalogue, the rules and the bundle format; id is
// in that order.
func shellIdentity(id []string) string {
	return fmt.Sprintf("mu_catalog_version=%s\nmu_rules_version=%s\nmu_schema=%s\nmu_instruction_bytes=%d\n\n",
		shQuote(id[0]), shQuote(id[1]), shQuote(id[2]), catalog.InstructionBytes)
}

func powershellIdentity(id []string) string {
	return fmt.Sprintf("$MuCatalogVersion = %s\n$MuRulesVersion = %s\n$MuSchema = %s\n$MuInstructionBytes = %d\n",
		psQuote(id[0]), psQuote(id[1]), psQuote(id[2]), catalog.InstructionBytes)
}

// allowFields are the columns the scripts read, in order.
func allowFields(e catalog.AllowEntry) []string {
	cred := "content"
	if e.Credential {
		cred = "metadata"
	}
	return []string{strings.Join(e.OS, ","), e.Root, e.Path, e.Kind, e.Scope, e.Format, e.Size, cred}
}

func checkAllow(a *catalog.Allowlist) error {
	for _, e := range a.Entries {
		for _, f := range allowFields(e) {
			if strings.ContainsAny(f, "\t\n\r'\"$`\\") {
				return fmt.Errorf("allowlist %s: %q cannot sit in a script", e.Path, f)
			}
		}
	}
	return nil
}

func shellAllow(a *catalog.Allowlist) (string, error) {
	if err := checkAllow(a); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# Columns: OS list, root, path, kind, scope, format, size, read.\nmu_allow() {\n\tcat <<'MUSTER_ALLOW'\n")
	for _, e := range a.Entries {
		b.WriteString(strings.Join(allowFields(e), "\t") + "\n")
	}
	b.WriteString("MUSTER_ALLOW\n}\n")
	return b.String(), nil
}

func powershellAllow(a *catalog.Allowlist) (string, error) {
	if err := checkAllow(a); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("# Columns: OS list, root, path, kind, scope, format, size, read.\n$MuAllow = @(\n")
	for _, e := range a.Entries {
		b.WriteString("    ,@(" + strings.TrimPrefix(psList(allowFields(e)), "@(") + "\n")
	}
	b.WriteString(")\n")
	return b.String(), nil
}

// checkData refuses data the scripts could not carry safely.
func checkData(r *catalog.Redaction) error {
	for _, s := range r.Shapes {
		if strings.ContainsAny(s.Name+string(s.Kind)+s.Pattern, "\t\n\r") {
			return fmt.Errorf("shape %s: tab or line break", s.Name)
		}
		if err := redact.CheckPortable(s.Pattern, false); err != nil {
			return fmt.Errorf("shape %s: %w", s.Name, err)
		}
	}
	for _, c := range r.Keep.OnlyChars {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '*') {
			return fmt.Errorf("keep only_chars: %q cannot sit in a glob bracket", c)
		}
	}
	for _, list := range [][]string{r.Keys.Exact, r.Keys.Suffix, r.Keys.Never, r.Keep.Exact} {
		for _, s := range list {
			if strings.ContainsAny(s, "'\n\r\t") {
				return fmt.Errorf("%q cannot be quoted", s)
			}
		}
	}
	return nil
}

// shQuote quotes s for sh, inside single quotes.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }

// glob spells a lowercase key name as a case-insensitive sh glob in which an
// underscore also stands for "-" and ".".
func glob(name string) string {
	var b strings.Builder
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z':
			b.WriteString("[" + strings.ToUpper(string(c)) + string(c) + "]")
		case c == '_':
			b.WriteString("[._-]")
		default:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func globs(names []string, prefix string) string {
	var out []string
	for _, n := range names {
		out = append(out, prefix+glob(n))
	}
	return strings.Join(out, " | ")
}

func shellData(r *catalog.Redaction) (string, error) {
	if err := checkData(r); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("mu_shapes() {\n\tcat <<'MUSTER_SHAPES'\n")
	for _, s := range r.Shapes {
		fmt.Fprintf(&b, "%s\t%s\t%s\n", s.Name, s.Kind, s.Pattern)
	}
	b.WriteString("MUSTER_SHAPES\n}\n\n")
	b.WriteString("mu_kv_pattern() {\n\tcat <<'MUSTER_KV'\n" + redact.KVPattern(r.Keys) + "\nMUSTER_KV\n}\n\n")
	b.WriteString("# mu_secret_key succeeds when key name $1 holds a secret.\nmu_secret_key() {\n\tcase $1 in\n")
	fmt.Fprintf(&b, "\t%s) return 1 ;;\n", globs(r.Keys.Never, ""))
	fmt.Fprintf(&b, "\t%s) return 0 ;;\n", globs(r.Keys.Exact, ""))
	fmt.Fprintf(&b, "\t%s) return 0 ;;\n", globs(r.Keys.Suffix, "*"))
	b.WriteString("\tesac\n\treturn 1\n}\n\n")
	b.WriteString("# mu_keep_value succeeds when value $1 is left alone.\nmu_keep_value() {\n")
	b.WriteString("\t[ ${#1} -lt 4 ] && return 0\n\tcase $1 in\n")
	var pre []string
	for _, p := range r.Keep.Prefixes {
		pre = append(pre, shQuote(p)+"*")
	}
	if r.Keep.DollarLetter {
		pre = append(pre, "'$'[A-Za-z]*")
	}
	for _, x := range r.Keep.Exact {
		pre = append(pre, shQuote(x))
	}
	fmt.Fprintf(&b, "\t%s) return 0 ;;\n\tesac\n", strings.Join(pre, " | "))
	if r.Keep.OnlyChars != "" {
		fmt.Fprintf(&b, "\tcase $1 in\n\t*[!%s]*) ;;\n\t*) return 0 ;;\n\tesac\n", r.Keep.OnlyChars)
	}
	b.WriteString("\treturn 1\n}\n")
	return b.String(), nil
}

// psQuote quotes s for PowerShell, inside single quotes.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

func psList(xs []string) string {
	var q []string
	for _, x := range xs {
		q = append(q, psQuote(x))
	}
	return "@(" + strings.Join(q, ", ") + ")"
}

func powershellData(r *catalog.Redaction) (string, error) {
	if err := checkData(r); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("$MuShapes = @(\n")
	for _, s := range r.Shapes {
		fmt.Fprintf(&b, "    @{ Name = %s; Kind = %s; Pattern = %s }\n", psQuote(s.Name), psQuote(string(s.Kind)), psQuote(s.Pattern))
	}
	b.WriteString(")\n")
	fmt.Fprintf(&b, "$MuKV = %s\n", psQuote(redact.KVPattern(r.Keys)))
	fmt.Fprintf(&b, "$MuKeyExact = %s\n", psList(r.Keys.Exact))
	fmt.Fprintf(&b, "$MuKeySuffix = %s\n", psList(r.Keys.Suffix))
	fmt.Fprintf(&b, "$MuKeyNever = %s\n", psList(r.Keys.Never))
	fmt.Fprintf(&b, "$MuKeepPrefixes = %s\n", psList(r.Keep.Prefixes))
	fmt.Fprintf(&b, "$MuKeepDollarLetter = $%t\n", r.Keep.DollarLetter)
	fmt.Fprintf(&b, "$MuKeepExact = %s\n", psList(r.Keep.Exact))
	fmt.Fprintf(&b, "$MuKeepOnlyChars = %s\n", psQuote(r.Keep.OnlyChars))
	return b.String(), nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "gen:", err)
		os.Exit(1)
	}
}

func run() error {
	r, err := catalog.RedactionRules()
	if err != nil {
		return err
	}
	a, err := catalog.AllowlistRules()
	if err != nil {
		return err
	}
	for _, name := range []string{unixScript, windowsScript} {
		b, err := os.ReadFile(filepath.Clean(name))
		if err != nil {
			return err
		}
		out, err := splice(name, string(b), r, a)
		if err != nil {
			return err
		}
		if out != string(b) {
			if err := os.WriteFile(name, []byte(out), 0o644); err != nil {
				return err
			}
		}
		kit := filepath.Join(kitDir, name)
		if old, err := os.ReadFile(kit); err != nil || string(old) != out {
			if err := os.WriteFile(kit, []byte(out), 0o644); err != nil {
				return err
			}
		}
	}
	return nil
}
