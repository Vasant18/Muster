package catalog

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"
)

//go:embed data/allowlist.json
var allowlistJSON []byte

// Roots an allowlist path is relative to.
const (
	RootHome    = "home"    // a user's home directory
	RootProject = "project" // a project directory named by a tool's own files or --projects
	RootFixed   = "fixed"   // an absolute path, the same on every machine of that OS
)

// Size classes.
const (
	SizeConfig       = "config"       // read whole, up to the walker's file limit
	SizeInstructions = "instructions" // the first InstructionBytes are kept
)

// InstructionBytes is how much of an instruction file a bundle keeps.
const InstructionBytes = 64 << 10

// Formats an allowlisted file is parsed as for the structural pass. "text"
// files get the textual pass only.
var allowFormats = []string{"json", "json5", "toml", "yaml", "env", "front-matter", "plist", "systemd", "text"}

// AllowEntry is one file, or one pattern of files, a collector may read.
type AllowEntry struct {
	Kind string   `json:"kind"`
	OS   []string `json:"os"`
	Root string   `json:"root"`
	// Path is slash-separated. A segment may hold "*", which matches any
	// run of characters within that one name.
	Path       string `json:"path"`
	Scope      string `json:"scope"`
	Format     string `json:"format"`
	Size       string `json:"size"`
	Credential bool   `json:"credential,omitempty"`
}

// Allowlist is the only way a file enters a bundle.
type Allowlist struct {
	Schema  string       `json:"schema"`
	Version string       `json:"version"`
	Entries []AllowEntry `json:"entries"`
}

var (
	allowOnce sync.Once
	allow     *Allowlist
	allowErr  error
)

// AllowlistRules is the embedded allowlist, loaded and checked once. The
// result is shared: callers must not change it.
func AllowlistRules() (*Allowlist, error) {
	allowOnce.Do(func() { allow, allowErr = ParseAllowlist(allowlistJSON) })
	return allow, allowErr
}

var (
	allowKind = regexp.MustCompile(`^[a-z0-9-]+/[a-z0-9.-]+$`)
	// A segment: printable ASCII but no shell, glob or path specials other
	// than "*". Spaces are allowed (macOS "Application Support").
	allowSegment = regexp.MustCompile(`^[A-Za-z0-9 ._+*-]+$`)
	fixedPrefix  = regexp.MustCompile(`^(/|[A-Z]:/)`)
)

// ParseAllowlist reads and checks allowlist data.
func ParseAllowlist(b []byte) (*Allowlist, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var a Allowlist
	if err := dec.Decode(&a); err != nil {
		return nil, fmt.Errorf("allowlist: %w", err)
	}
	if a.Schema != "muster.allowlist/1.0" || a.Version == "" || len(a.Entries) == 0 {
		return nil, fmt.Errorf("allowlist: schema %q version %q", a.Schema, a.Version)
	}
	seen := map[string]bool{}
	for i, e := range a.Entries {
		if err := e.check(); err != nil {
			return nil, fmt.Errorf("allowlist entry %d (%s): %w", i, e.Path, err)
		}
		for _, o := range e.OS {
			k := o + "\x00" + e.Root + "\x00" + e.Path
			if seen[k] {
				return nil, fmt.Errorf("allowlist entry %d (%s): repeated for %s", i, e.Path, o)
			}
			seen[k] = true
		}
	}
	return &a, nil
}

func (e AllowEntry) check() error {
	if !allowKind.MatchString(e.Kind) {
		return fmt.Errorf("kind %q", e.Kind)
	}
	if len(e.OS) == 0 {
		return fmt.Errorf("no OS")
	}
	for _, o := range e.OS {
		if !slices.Contains([]string{"darwin", "linux", "windows"}, o) {
			return fmt.Errorf("os %q", o)
		}
	}
	if !slices.Contains([]string{"managed", "user", "project", "local", "system"}, e.Scope) {
		return fmt.Errorf("scope %q", e.Scope)
	}
	if !slices.Contains(allowFormats, e.Format) {
		return fmt.Errorf("format %q", e.Format)
	}
	if e.Size != SizeConfig && e.Size != SizeInstructions {
		return fmt.Errorf("size %q", e.Size)
	}
	p := e.Path
	switch e.Root {
	case RootHome, RootProject:
		if fixedPrefix.MatchString(p) {
			return fmt.Errorf("a %s path is relative", e.Root)
		}
	case RootFixed:
		m := fixedPrefix.FindString(p)
		if m == "" || strings.Contains(m, ":") != slices.Equal(e.OS, []string{"windows"}) {
			return fmt.Errorf("a fixed path is absolute for its one OS")
		}
		if len(e.OS) != 1 {
			return fmt.Errorf("a fixed path names one OS")
		}
		p = p[len(m):]
	default:
		return fmt.Errorf("root %q", e.Root)
	}
	segs := strings.Split(p, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." || !allowSegment.MatchString(s) || s != strings.TrimSpace(s) {
			return fmt.Errorf("segment %q", s)
		}
	}
	// A leading "*" searches a tree, which only a project may be.
	if segs[0] == "*" && e.Root != RootProject {
		return fmt.Errorf("a %s path cannot start with %q", e.Root, "*")
	}
	if strings.Contains(segs[len(segs)-1], "*") && e.Credential {
		return fmt.Errorf("a credential entry names one file")
	}
	return nil
}

// ForOS returns the entries for one OS, in file order.
func (a *Allowlist) ForOS(goos string) []AllowEntry {
	var out []AllowEntry
	for _, e := range a.Entries {
		if slices.Contains(e.OS, goos) {
			out = append(out, e)
		}
	}
	return out
}

// Match reports whether rel, a slash-separated path relative to the entry's
// root (for a fixed entry, the absolute path), is a file the entry names.
func (e AllowEntry) Match(rel string) bool {
	ps, rs := strings.Split(e.Path, "/"), strings.Split(rel, "/")
	if len(ps) != len(rs) {
		return false
	}
	for i := range ps {
		if ok, err := path.Match(ps[i], rs[i]); err != nil || !ok {
			return false
		}
	}
	return true
}

// HasGlob reports whether the entry's path holds a pattern.
func (e AllowEntry) HasGlob() bool { return strings.Contains(e.Path, "*") }

// ListLines is what collect --list prints, one line per path it would read:
// kind, scope, "content" or "metadata", and the path, separated by tabs. Home
// entries come first for each home, then project entries for each project,
// then, when fixed is set (a run as root or Administrator), the fixed paths.
// Homes and projects are slash-separated directories. The scripts print the
// same lines; TestScriptsMatchAllowlist holds them to it.
func (a *Allowlist) ListLines(goos string, homes, projects []string, fixed bool) []string {
	var out []string
	line := func(e AllowEntry, p string) {
		read := "content"
		if e.Credential {
			read = "metadata"
		}
		out = append(out, e.Kind+"\t"+e.Scope+"\t"+read+"\t"+p)
	}
	for _, h := range homes {
		for _, e := range a.ForOS(goos) {
			if e.Root == RootHome {
				line(e, strings.TrimSuffix(h, "/")+"/"+e.Path)
			}
		}
	}
	for _, d := range projects {
		for _, e := range a.ForOS(goos) {
			if e.Root == RootProject {
				line(e, strings.TrimSuffix(d, "/")+"/"+e.Path)
			}
		}
	}
	if fixed {
		for _, e := range a.ForOS(goos) {
			if e.Root == RootFixed {
				line(e, e.Path)
			}
		}
	}
	return out
}
