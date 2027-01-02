package analysis

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// findProjects notes every context's project, the users, and the files a user
// context cites, which say something about every project.
func (w *world) findProjects() {
	if allow, err := catalog.AllowlistRules(); err == nil {
		for _, e := range allow.Entries {
			if e.Root == catalog.RootHome {
				w.homeEntries = append(w.homeEntries, e)
			}
		}
	}
	for _, c := range w.contexts {
		w.projects[c.Project.Raw()] = true
		if c.Project.IsZero() {
			for _, e := range c.Evidence {
				w.userFiles[e.Path.Raw()] = true
			}
		}
	}
	for _, a := range w.agents {
		w.users[a.OSUser.Raw()] = true
	}
	// A project in a known user's home, as a path under "~/" names it.
	for project := range w.projects {
		if rest, ok := strings.CutPrefix(project, "~"); ok {
			if user, folder, ok := strings.Cut(rest, "/"); ok && user != "" && w.users[user] {
				w.homeProjects["~/"+folder] = true
			}
		}
	}
}

// homeOf is the user whose home the path lies in.
func homeOf(p string) string {
	for _, root := range []string{"/Users/", "/home/", "c:/Users/", "c:/users/"} {
		if rest, ok := strings.CutPrefix(p, root); ok {
			name, _, _ := strings.Cut(rest, "/")
			return name
		}
	}
	return ""
}

func (w *world) userOf(c *model.Context) string {
	if a := w.agentOf(c); a != nil {
		return a.OSUser.Raw()
	}
	return ""
}

// inProject reports that the file lies in the context's project.
func (w *world) inProject(c *model.Context, file string) bool {
	return strings.HasPrefix(collect.ProjectKey(file, w.userOf(c)), c.Project.Raw()+"/")
}

// ofAProject reports that the file lies in the folder of a project, whoever of
// the users listed it.
func (w *world) ofAProject(file string) bool {
	of, ok := w.projectFiles[file]
	if !ok {
		keys := []string{collect.ProjectKey(file, "")}
		// Only the home's own user can name the path another way.
		if user := homeOf(keys[0]); w.users[user] {
			keys = append(keys, collect.ProjectKey(file, user))
		}
		if w.userLevel(keys[len(keys)-1]) {
			keys = nil
		}
		for _, key := range keys {
			for i := len(key) - 1; i > 0 && !of; i-- {
				of = key[i] == '/' && (w.projects[key[:i]] || w.homeProjects[key[:i]]) && !userFolder(key[:i])
			}
		}
		w.projectFiles[file] = of
	}
	return of
}

// userLevel reports a file the collectors read from a user's home: it stays the
// user's whoever lists its folder as a project.
func (w *world) userLevel(key string) bool {
	rest, ok := strings.CutPrefix(key, "~")
	if !ok {
		return false
	}
	_, file, _ := strings.Cut(rest, "/")
	depth := strings.Count(file, "/")
	return slices.ContainsFunc(w.homeEntries, func(e catalog.AllowEntry) bool {
		return strings.Count(e.Path, "/") == depth && e.Match(file)
	})
}

// userFolder is a home, or a folder of it that holds a user's own settings:
// listed as a project, it says nothing about which files are a project's. What
// lies deeper is a project like any other, or citing it grows with the square.
func userFolder(project string) bool {
	rest, ok := strings.CutPrefix(project, "~")
	if !ok {
		return false
	}
	_, folder, ok := strings.Cut(rest, "/")
	return !ok || folder == ".config" || folder == "Library" || folder == "AppData" || slices.Contains(collect.ToolDirs, folder)
}

var unescapePointer = strings.NewReplacer("~1", "/", "~0", "~")

// otherEntry reports a state file's entry of a project other than the context's.
func (w *world) otherEntry(c *model.Context, pointer string) bool {
	rest, ok := strings.CutPrefix(pointer, "/projects/")
	if !ok {
		return false
	}
	name, _, _ := strings.Cut(rest, "/")
	at := [2]string{w.userOf(c), name}
	key, ok := w.entryKeys[at]
	if !ok {
		key = collect.ProjectKey(unescapePointer.Replace(name), at[0])
		w.entryKeys[at] = key
	}
	return key != c.Project.Raw() && w.projects[key]
}

// projectEvidence leaves out other projects' files and state file entries: they
// say nothing about this one, and citing them everywhere grows with the square
// of the projects.
func (w *world) projectEvidence(c *model.Context, ev []model.Evidence) []model.Evidence {
	if c.Project.IsZero() {
		return ev
	}
	var out []model.Evidence
	for _, e := range ev {
		p := e.Path.Raw()
		if !w.userFiles[p] && w.ofAProject(p) && !w.inProject(c, p) || w.otherEntry(c, e.Pointer.Raw()) {
			continue
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return ev
	}
	return out
}
