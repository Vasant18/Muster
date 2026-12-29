// Package worlds holds worlds written by the author of the rules they are scored against.
package worlds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/sim"
)

var builders = []struct {
	name  string
	build func(*gen)
}{
	{"small-office", smallOffice},
	{"clean-1", clean}, {"clean-2", clean}, {"clean-3", clean}, {"clean-4", clean}, {"clean-5", clean},
	{"lookalikes", lookalikes},
	{"hostile", hostile},
	{"secrets", secrets},
	{"drift-8w", drift},
	{"msp-3", msp},
	{"large", large},
}

// Names lists the worlds.
func Names() []string {
	var out []string
	for _, b := range builders {
		out = append(out, b.name)
	}
	return out
}

// Build makes a world. The same name and seed give the same world.
func Build(name string, seed int64) (*sim.World, error) {
	for _, b := range builders {
		if b.name != name {
			continue
		}
		h := fnv.New64a()
		h.Write([]byte(name))
		g := &gen{
			r:     rand.New(rand.NewPCG(uint64(seed), h.Sum64())),
			taken: map[string]bool{},
			w: &sim.World{Name: name, Seed: seed, Truth: sim.Truth{Schema: sim.TruthSchema, World: name, Seed: seed,
				Planted: []sim.Planted{}, CleanHosts: []string{}}},
		}
		b.build(g)
		for _, t := range g.w.Tenants {
			g.w.Weeks = max(g.w.Weeks, len(t.Weeks))
		}
		return g.w, nil
	}
	return nil, fmt.Errorf("worlds: no world %q (have %s)", name, strings.Join(Names(), ", "))
}

type gen struct {
	r     *rand.Rand
	w     *sim.World
	taken map[string]bool // machine names in use
}

func (g *gen) from(chars string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = chars[g.r.IntN(len(chars))]
	}
	return string(b)
}

// tag makes names differ between seeds.
func (g *gen) tag() string { return g.from("abcdefghjkmnpqrstuvwxyz23456789", 4) }

func (g *gen) secret(s string) string {
	g.w.Truth.Secrets = append(g.w.Truth.Secrets, s)
	return s
}

// gap records part of a secret that redaction cannot know for one.
func (g *gen) gap(s string) string {
	g.w.Truth.Gaps = append(g.w.Truth.Gaps, s)
	return s
}

// machine is one home directory and its user's line in owners.csv.
type machine struct {
	name, user string
	email      string // empty when nobody owns the account
	files      []sim.File
	projects   []string
}

func (g *gen) machine(name, user string) *machine {
	full := name + "-" + g.tag()
	for g.taken[full] {
		full = name + "-" + g.tag()
	}
	g.taken[full] = true
	return &machine{name: full, user: user, email: user + "@example.com"}
}

// shared is a machine whose account belongs to no one person.
func (g *gen) shared(name, user string) *machine {
	m := g.machine(name, user)
	m.email = ""
	return m
}

func (m *machine) owner() string {
	if m.email == "" {
		return "none"
	}
	return m.email
}

func (m *machine) row() sim.Owner {
	return sim.Owner{Account: m.user, Principal: m.email, Team: "staff", Shared: m.email == ""}
}

// put writes a file of the home directory, replacing an earlier one.
func (m *machine) put(path string, data []byte, mode ...uint32) {
	f := sim.File{Path: path, Data: data}
	if len(mode) > 0 {
		f.Mode = fsMode(mode[0])
	}
	m.drop(path)
	m.files = append(m.files, f)
}

func (m *machine) has(path string) bool {
	return slices.ContainsFunc(m.files, func(f sim.File) bool { return f.Path == path })
}

func (m *machine) drop(path string) {
	m.files = slices.DeleteFunc(m.files, func(f sim.File) bool { return f.Path == path })
}

func (m *machine) host() sim.Host {
	return sim.Host{Name: m.name, User: m.user, Files: slices.Clone(m.files), Projects: slices.Clone(m.projects)}
}

// week is the hosts and repositories of one tenant in one week.
func week(machines []*machine, repos ...sim.Repo) sim.Week {
	w := sim.Week{Repos: repos}
	seen := map[string]bool{}
	for _, m := range machines {
		w.Hosts = append(w.Hosts, m.host())
		if !seen[m.user] {
			seen[m.user] = true
			w.Owners = append(w.Owners, m.row())
		}
	}
	for _, r := range repos {
		for _, c := range r.Commits {
			if !seen[c.Email] {
				seen[c.Email] = true
				w.Owners = append(w.Owners, sim.Owner{Account: c.Email, Principal: c.Email, Team: "staff"})
			}
		}
	}
	return w
}

func (g *gen) tenant(slug string, weeks ...sim.Week) {
	g.w.Tenants = append(g.w.Tenants, sim.Tenant{Slug: slug, Weeks: weeks})
}

// plant lists an agent of a machine in the truth.
func (g *gen) plant(tenant string, weekNo int, m *machine, tool, path, what string, e sim.Expect) {
	if e.Owner == "" {
		e.Owner = m.owner()
	}
	g.w.Truth.Planted = append(g.w.Truth.Planted, sim.Planted{What: what, Expect: e,
		Locator: sim.Locator{Tenant: tenant, Week: weekNo, Host: m.name, User: m.user, Tool: tool, Path: path}})
}

func (g *gen) plantRepo(tenant string, weekNo int, repo, tool, path, what string, e sim.Expect) {
	g.w.Truth.Planted = append(g.w.Truth.Planted, sim.Planted{What: what, Expect: e,
		Locator: sim.Locator{Tenant: tenant, Week: weekNo, Repo: repo, Tool: tool, Path: path}})
}

// doc is JSON as a tool would write it: indented, with <, > and & left as they are.
func doc(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		panic(err) // only maps, slices and strings are ever passed
	}
	return b.Bytes()
}
