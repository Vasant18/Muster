// Package sim describes synthetic worlds and writes them without touching a disk itself.
package sim

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// TruthSchema names the format of truth.json.
const TruthSchema = "muster.truth/1.0"

type World struct {
	Name    string   `json:"name"`
	Seed    int64    `json:"seed"`
	Weeks   int      `json:"weeks"`
	Tenants []Tenant `json:"tenants"`
	Truth   Truth    `json:"-"`
}

type Tenant struct {
	Slug  string `json:"slug"`
	Weeks []Week `json:"-"`
}

type Week struct {
	Hosts  []Host
	Repos  []Repo
	Owners []Owner
}

type Host struct {
	Name, User string
	Files      []File   // paths are relative to the home directory
	Projects   []string // home-relative directories to collect as projects
}

// With fs.ModeSymlink in Mode, Data is the link's target.
type File struct {
	Path string
	Data []byte
	Mode fs.FileMode
}

type Repo struct {
	Name    string
	Files   []File
	Commits []Commit
}

type Commit struct {
	Email string
	Files []string
}

type Owner struct {
	Account, Principal, Team string
	Shared                   bool
}

// Truth is what was planted in a world.
type Truth struct {
	Schema         string    `json:"schema"`
	World          string    `json:"world"`
	Seed           int64     `json:"seed"`
	Planted        []Planted `json:"planted"`
	CleanHosts     []string  `json:"clean_hosts"` // "tenant/host"
	Secrets        []string  `json:"secrets,omitempty"`
	Gaps           []string  `json:"gaps,omitempty"`
	HostileStrings []string  `json:"hostile_strings,omitempty"`
	Changes        []Change  `json:"changes,omitempty"`
}

// Planted is one agent of a world and what a census should say about it.
type Planted struct {
	What    string  `json:"what"`
	Locator Locator `json:"locator"`
	Expect  Expect  `json:"expect"`
}

// Locator avoids record IDs, which depend on the tenant's collection key.
type Locator struct {
	Tenant  string `json:"tenant"`
	Week    int    `json:"week"`
	Host    string `json:"host,omitempty"`
	User    string `json:"user,omitempty"`
	Tool    string `json:"tool"`
	Project string `json:"project,omitempty"`
	Repo    string `json:"repo,omitempty"`
	Path    string `json:"path"`
}

type Expect struct {
	Findings   []string `json:"findings,omitempty"`
	NoFindings []string `json:"no_findings,omitempty"`
	Verdict    string   `json:"verdict,omitempty"`
	Owner      string   `json:"owner,omitempty"` // a principal, or "none"
}

// Kind is finding, added, removed or stale.
type Change struct {
	Tenant string `json:"tenant"`
	Week   int    `json:"week"`
	Kind   string `json:"kind"`
	Rule   string `json:"rule,omitempty"`
	Host   string `json:"host,omitempty"`
	User   string `json:"user,omitempty"`
	Tool   string `json:"tool,omitempty"`
}

// WeekName is the two digits of a week's directory.
func WeekName(i int) string { return fmt.Sprintf("%02d", i) }

// FS takes slash-separated relative names and makes the directories they need.
type FS interface {
	WriteFile(name string, data []byte, mode fs.FileMode) error
	Symlink(target, name string) error
}

// Write checks every name and link first, so an unsafe world writes nothing.
func Write(w *World, out FS) error {
	var files, links []File
	add := func(name string, data []byte, mode fs.FileMode) {
		if mode&fs.ModeSymlink != 0 {
			links = append(links, File{Path: name, Data: data, Mode: mode})
			return
		}
		if mode == 0 {
			mode = 0o600
		}
		files = append(files, File{Path: name, Data: data, Mode: mode})
	}
	for _, top := range []struct {
		name string
		v    any
	}{{"world.json", w}, {"truth.json", w.Truth}} {
		b, err := json.MarshalIndent(top.v, "", "  ")
		if err != nil {
			return err
		}
		add(top.name, append(b, '\n'), 0)
	}
	for _, t := range w.Tenants {
		if err := checkName(t.Slug); err != nil {
			return err
		}
		for i, week := range t.Weeks {
			base := "tenants/" + t.Slug + "/week-" + WeekName(i)
			under := func(dir string, list []File) error {
				for _, f := range list {
					if err := checkFile(f); err != nil {
						return err
					}
					add(dir+"/"+f.Path, f.Data, f.Mode)
				}
				return nil
			}
			for _, h := range week.Hosts {
				if err := checkName(h.Name, h.User); err != nil {
					return err
				}
				if err := under(base+"/hosts/"+h.Name+"/home/"+h.User, h.Files); err != nil {
					return err
				}
			}
			for _, r := range week.Repos {
				if err := checkName(r.Name); err != nil {
					return err
				}
				if err := under(base+"/repos/"+r.Name, r.Files); err != nil {
					return err
				}
				if len(r.Commits) > 0 {
					add(base+"/authors/"+r.Name+".txt", authors(r.Commits), 0)
				}
			}
			if len(week.Owners) > 0 {
				b, err := owners(week.Owners)
				if err != nil {
					return err
				}
				add(base+"/owners.csv", b, 0)
			}
		}
	}
	if err := checkTree(files, links); err != nil {
		return err
	}
	for _, f := range files {
		if err := out.WriteFile(f.Path, f.Data, f.Mode); err != nil {
			return err
		}
	}
	for _, l := range links {
		if err := out.Symlink(string(l.Data), l.Path); err != nil {
			return err
		}
	}
	return nil
}

func checkName(names ...string) error {
	for _, n := range names {
		if !fs.ValidPath(n) || n == "." || strings.ContainsAny(n, "/\x00") {
			return fmt.Errorf("sim: unusable name %q", n)
		}
	}
	return nil
}

func checkFile(f File) error {
	if !fs.ValidPath(f.Path) || f.Path == "." || strings.ContainsRune(f.Path, 0) {
		return fmt.Errorf("sim: unusable path %q", f.Path)
	}
	if f.Mode&fs.ModeSymlink == 0 {
		return nil
	}
	// A target that is not already clean could step back out of another link.
	t := string(f.Data)
	if t == "" || path.IsAbs(t) || path.Clean(t) != t || !fs.ValidPath(path.Join(path.Dir(f.Path), t)) {
		return fmt.Errorf("sim: unusable link target %q", t)
	}
	return nil
}

// checkTree refuses a name used twice, and anything below a link.
func checkTree(files, links []File) error {
	seen, linked := map[string]bool{}, map[string]bool{}
	for _, l := range links {
		linked[l.Path] = true
	}
	for _, f := range append(append([]File{}, files...), links...) {
		if seen[f.Path] {
			return fmt.Errorf("sim: %q written twice", f.Path)
		}
		seen[f.Path] = true
		for d := path.Dir(f.Path); d != "."; d = path.Dir(d) {
			if linked[d] {
				return fmt.Errorf("sim: %q is below a link", f.Path)
			}
		}
	}
	return nil
}

// authors is the output of git log --format='%ae%x09%H' --name-only.
func authors(commits []Commit) []byte {
	var b bytes.Buffer
	for i, c := range commits {
		fmt.Fprintf(&b, "%s\t%040x\n\n%s\n", c.Email, i+1, strings.Join(c.Files, "\n"))
	}
	return b.Bytes()
}

func owners(list []Owner) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"account", "owner", "team", "shared"})
	for _, o := range list {
		shared := ""
		if o.Shared {
			shared = "true"
		}
		_ = w.Write([]string{o.Account, o.Principal, o.Team, shared})
	}
	w.Flush()
	return b.Bytes(), w.Error()
}
