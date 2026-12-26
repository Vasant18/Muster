package sim_test

import (
	"io/fs"
	"testing"

	"github.com/Vasant18/muster/internal/sim"
)

type recorder struct{ names []string }

func (r *recorder) WriteFile(name string, _ []byte, _ fs.FileMode) error {
	r.names = append(r.names, name)
	return nil
}

func (r *recorder) Symlink(_, name string) error {
	r.names = append(r.names, name)
	return nil
}

func world(host sim.Host) *sim.World {
	return &sim.World{Name: "t", Tenants: []sim.Tenant{{Slug: "acme", Weeks: []sim.Week{{Hosts: []sim.Host{host}}}}}}
}

func TestWriteRefusesPathsThatLeaveTheWorld(t *testing.T) {
	file := func(p string) sim.Host { return sim.Host{Name: "h", User: "u", Files: []sim.File{{Path: p}}} }
	link := func(target string) sim.Host {
		return sim.Host{Name: "h", User: "u", Files: []sim.File{{Path: "l", Data: []byte(target), Mode: fs.ModeSymlink}}}
	}
	bad := map[string]*sim.World{
		"parent":        world(file("../../x")),
		"inner parent":  world(file("a/../../../x")),
		"absolute":      world(file("/etc/x")),
		"empty":         world(file("")),
		"dot":           world(file(".")),
		"nul":           world(file("a\x00b")),
		"host":          world(sim.Host{Name: "../h", User: "u"}),
		"user":          world(sim.Host{Name: "h", User: ".."}),
		"tenant":        {Name: "t", Tenants: []sim.Tenant{{Slug: "../a", Weeks: []sim.Week{{}}}}},
		"repo":          {Name: "t", Tenants: []sim.Tenant{{Slug: "a", Weeks: []sim.Week{{Repos: []sim.Repo{{Name: "a/b"}}}}}}},
		"absolute link": world(link("/etc/passwd")),
		"escaping link": world(link("../../x")),
	}
	for name, w := range bad {
		r := &recorder{}
		if err := sim.Write(w, r); err == nil {
			t.Errorf("%s: written: %q", name, r.names)
		}
		if len(r.names) != 0 {
			t.Errorf("%s: wrote %q before refusing", name, r.names)
		}
	}
}
