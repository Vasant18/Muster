package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"flag"
	"fmt"
	"maps"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/repo"
	"github.com/Vasant18/muster/internal/safeout"
	"github.com/Vasant18/muster/internal/seal"
)

// Set at release with -ldflags "-X main.commit=... -X main.date=...".
var commit, date string

// printJSON writes a result for --json.
func (a *app) printJSON(v any) int {
	data, err := encodeJSON(v)
	if err != nil {
		return a.internal(err)
	}
	a.stdout.Write(data)
	return exitOK
}

func encodeJSON(v any) ([]byte, error) {
	data, err := json.Marshal(v, json.Deterministic(true), jsontext.WithIndent("  "))
	return safeout.JSON(append(data, '\n')), err
}

func revision() string {
	if commit != "" {
		return commit
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	rev, changed := "unknown", ""
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			rev = s.Value
		case s.Key == "vcs.modified" && s.Value == "true":
			changed = " with local changes"
		}
	}
	return rev + changed
}

func buildDate() string {
	if date != "" {
		return date
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.time" {
				return s.Value
			}
		}
	}
	return "unknown"
}

func (a *app) versionCmd(args []string) int {
	flags := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "")
	if rest, err := parseArgs(flags, args); err != nil || len(rest) != 0 {
		return a.usage("version")
	}
	c, err := catalog.Builtin()
	if err != nil {
		return a.internal(err)
	}
	collectors := ingest.CollectorVersions()
	collectors[repo.Collector] = repo.Version
	if *asJSON {
		return a.printJSON(struct {
			Version    string            `json:"version"`
			Commit     string            `json:"commit"`
			Date       string            `json:"date"`
			Catalog    string            `json:"catalog"`
			Standards  string            `json:"standards"`
			Roles      string            `json:"roles"`
			Collectors map[string]string `json:"collectors"`
		}{version, revision(), buildDate(), c.Version, c.StandardsVersion, c.RolesVersion, collectors})
	}
	fmt.Fprintf(a.stdout, "muster %s\ncommit %s\ndate %s\ncatalog %s (standards %s, roles %s)\ncollectors\n",
		version, revision(), buildDate(), c.Version, c.StandardsVersion, c.RolesVersion)
	for _, name := range slices.Sorted(maps.Keys(collectors)) {
		fmt.Fprintf(a.stdout, "  %s %s\n", name, collectors[name])
	}
	return exitOK
}

type ruleOut struct {
	ID       string             `json:"id"`
	Severity string             `json:"severity"`
	Title    string             `json:"title"`
	Labels   catalog.Labels     `json:"labels"`
	Points   map[string]float64 `json:"points,omitempty"`
}

func (a *app) rulesCmd(args []string) int {
	flags := flag.NewFlagSet("rules", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) > 1 {
		return a.usage("rules")
	}
	rules := analysis.Rules
	if len(rest) == 1 {
		i := slices.IndexFunc(rules, func(r analysis.RuleInfo) bool { return r.ID == rest[0] })
		if i < 0 {
			a.say("no rule %s; muster rules lists them", term(rest[0]))
			return exitUsage
		}
		rules = rules[i : i+1]
	}
	cat, err := catalog.Builtin()
	if err != nil {
		return a.internal(err)
	}
	wt := analysis.DefaultWeights()
	if !*asJSON {
		fmt.Fprint(a.stdout, analysis.RulesText(cat, wt, rest...))
		return exitOK
	}
	out := make([]ruleOut, 0, len(rules))
	for _, r := range rules {
		points := map[string]float64{}
		for key, v := range wt.Points {
			if what, ok := strings.CutPrefix(key, r.ID+"/"); ok {
				points[what] = v
			}
		}
		out = append(out, ruleOut{r.ID, r.Severity, r.Title, cat.Labels(r.ID), points})
	}
	return a.printJSON(out)
}

// bundleSummary is what verify prints. Every string in it is already safe to
// show on a terminal.
type bundleSummary struct {
	File            string `json:"file"`
	SHA256          string `json:"sha256"`
	Sidecar         bool   `json:"sidecar"`
	Schema          string `json:"schema"`
	Tenant          string `json:"tenant"`
	Kind            string `json:"kind"`
	Host            string `json:"host,omitempty"`
	OS              string `json:"os,omitempty"`
	Repo            string `json:"repo,omitempty"`
	RepoCommit      string `json:"repo_commit,omitempty"`
	CollectedAt     string `json:"collected_at"`
	Collector       string `json:"collector"`
	Catalog         string `json:"catalog"`
	Redaction       string `json:"redaction"`
	KeyID           string `json:"collection_key_id"`
	Files           int    `json:"files"`
	Links           int    `json:"links"`
	Skipped         int    `json:"skipped"`
	CredentialFiles int    `json:"credential_files"`
	Textual         int    `json:"textual_redactions"`
	Structural      int    `json:"structural_redactions"`
}

func summarise(path string, b *bundle.Bundle, checked bool) bundleSummary {
	m := b.Manifest
	text := func(t model.Text) string { return term(t.Raw()) }
	s := bundleSummary{
		File: term(filepath.Base(path)), SHA256: b.SHA256, Sidecar: checked,
		Schema: term(m.Schema), Tenant: term(m.Tenant), Kind: term(m.BundleKind),
		CollectedAt: term(m.CollectedAt),
		Collector:   term(m.Collector.Kind) + " " + text(m.Collector.Version),
		Catalog:     text(m.Collector.Catalog), Redaction: text(m.Collector.Redaction),
		KeyID: term(m.CollectionKeyID), Files: len(m.Files), Links: len(m.Links),
		Skipped: len(m.Skipped), CredentialFiles: len(m.CredentialFiles),
	}
	if s.Kind == "" {
		s.Kind = "host"
	}
	if s.KeyID == "" {
		s.KeyID = "none"
	}
	if m.Repo != nil {
		s.Repo, s.RepoCommit = text(m.Repo.Name), text(m.Repo.Commit)
	} else {
		s.Host, s.OS = text(m.Host.Hostname), term(m.Host.OS)+"/"+text(m.Host.Arch)
	}
	for _, f := range m.Files {
		if f.Redactions != nil {
			s.Textual += f.Redactions.Textual
			s.Structural += f.Redactions.Structural
		}
	}
	return s
}

func (a *app) verifyCmd(args []string) int {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	asJSON := flags.Bool("json", false, "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 {
		return a.usage("verify")
	}
	head, err := bundle.PeekFile(rest[0], len(seal.Magic))
	if err != nil {
		return a.fail(rest[0], err)
	}
	if seal.IsSealed(head) {
		return a.verifySealed(rest[0], *asJSON)
	}
	b, checked, err := bundle.ReadFile(rest[0], bundle.DefaultLimits())
	if err != nil {
		return a.fail(rest[0], err)
	}
	if len(b.Unknown) > 0 {
		a.say("%d manifest field(s) from a newer version were not read", len(b.Unknown))
	}
	s := summarise(rest[0], b, checked)
	if *asJSON {
		return a.printJSON(s)
	}
	side := "matches the .sha256 file"
	if !checked {
		side = "no .sha256 file to compare with"
	}
	row := func(name, format string, args ...any) {
		fmt.Fprintf(a.stdout, "%-17s %s\n", name, fmt.Sprintf(format, args...))
	}
	row("file", "%s", s.File)
	row("sha256", "%s", s.SHA256)
	row("", "%s", side)
	row("schema", "%s", s.Schema)
	row("tenant", "%s", s.Tenant)
	row("kind", "%s", s.Kind)
	if b.Manifest.Repo != nil {
		row("repo", "%s at %s", s.Repo, s.RepoCommit)
	} else {
		row("host", "%s (%s)", s.Host, s.OS)
	}
	row("collected", "%s", s.CollectedAt)
	row("collector", "%s, catalog %s, redaction %s", s.Collector, s.Catalog, s.Redaction)
	row("collection key", "%s", s.KeyID)
	row("files", "%d", s.Files)
	row("links", "%d", s.Links)
	row("skipped", "%d", s.Skipped)
	row("credential files", "%d", s.CredentialFiles)
	row("redactions", "%d textual, %d structural", s.Textual, s.Structural)
	return exitOK
}

// sealedSummary is what verify prints for a sealed bundle: the header, which
// is signed and not encrypted. Nothing of the bundle inside is shown.
type sealedSummary struct {
	File        string `json:"file"`
	SHA256      string `json:"sha256"`
	Sidecar     bool   `json:"sidecar"`
	Schema      string `json:"schema"`
	Tenant      string `json:"tenant"`
	SealedAt    string `json:"sealed_at"`
	Signer      string `json:"signer_key_id"`
	Recipient   string `json:"recipient_key_id"`
	Signature   string `json:"signature_suite"`
	KeyWrapping string `json:"key_wrapping_suite"`
	Cipher      string `json:"cipher_suite"`
	BundleSize  uint64 `json:"bundle_size"`
	Unread      int    `json:"unread_extension_bytes,omitempty"`
	Checks      string `json:"checks"`
}

// verifySealed checks a sealed bundle's structure and the digest of its
// ciphertext. It has no keys, so it cannot check the signature or decrypt:
// import does both.
func (a *app) verifySealed(path string, asJSON bool) int {
	data, err := bundle.ReadFileBytes(path, seal.FileLimit(seal.MaxPlain))
	if err != nil {
		return a.fail(path, err)
	}
	h, err := seal.ParseHeader(data)
	if err == nil {
		err = h.CheckCiphertext(data)
	}
	if err != nil {
		return a.fail(path, err)
	}
	d := sha256.Sum256(data)
	sum := hex.EncodeToString(d[:])
	checked, err := bundle.CheckSidecar(path, sum)
	if err != nil {
		return a.fail(path, err)
	}
	if h.UnreadExtension > 0 {
		a.say("%d extension byte(s) from a newer version were not read", h.UnreadExtension)
	}
	s := sealedSummary{
		File: term(filepath.Base(path)), SHA256: sum, Sidecar: checked,
		Schema: fmt.Sprintf("muster.sealed/%d.%d", h.Major, h.Minor), Tenant: term(h.Tenant),
		SealedAt: time.Unix(h.SealedAt, 0).UTC().Format(time.RFC3339),
		Signer:   h.Signer.String(), Recipient: h.Recipient.String(),
		Signature: h.Sig.String(), KeyWrapping: h.KEM.String(), Cipher: h.AEAD.String(),
		BundleSize: h.PlainSize, Unread: h.UnreadExtension,
		Checks: "structure and the digest of the encrypted part; import checks the signature and decrypts",
	}
	if asJSON {
		return a.printJSON(s)
	}
	side := "matches the .sha256 file"
	if !checked {
		side = "no .sha256 file to compare with"
	}
	row := func(name, format string, args ...any) {
		fmt.Fprintf(a.stdout, "%-17s %s\n", name, fmt.Sprintf(format, args...))
	}
	row("file", "%s", s.File)
	row("sha256", "%s", s.SHA256)
	row("", "%s", side)
	row("schema", "%s", s.Schema)
	row("tenant", "%s", s.Tenant)
	row("sealed at", "%s", s.SealedAt)
	row("signed by", "%s (%s)", s.Signer, s.Signature)
	row("encrypted to", "%s (%s, %s)", s.Recipient, s.KeyWrapping, s.Cipher)
	row("bundle size", "%d bytes", s.BundleSize)
	row("checked", "%s", s.Checks)
	return exitOK
}
