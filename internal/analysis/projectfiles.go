package analysis

import (
	"maps"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// findProjects notes every context's project, the users, and the files a user
// context cites, which say something about every project.
func (w *world) findProjects() {
	for _, c := range w.contexts {
		w.projects[c.Project.Raw()] = true
		if c.Project.IsZero() {
			for _, e := range c.Evidence {
				w.userFiles[e.Path.Raw()] = true
			}
		}
	}
	users := map[string]bool{"": true}
	for _, a := range w.agents {
		users[a.OSUser.Raw()] = true
	}
	w.users = slices.Sorted(maps.Keys(users))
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
		for _, user := range w.users {
			key := collect.ProjectKey(file, user)
			for i := len(key) - 1; i > 0 && !of; i-- {
				of = key[i] == '/' && w.projects[key[:i]] && !userFolder(key[:i])
			}
		}
		w.projectFiles[file] = of
	}
	return of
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
