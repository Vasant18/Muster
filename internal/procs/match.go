package procs

import (
	"regexp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// MaxEvidence is the most list lines one agent cites.
const MaxEvidence = 5

// Agent is an agent of the bundle's host, as matching sees it.
type Agent struct {
	ID   model.ID
	Tool string
	User string // the OS account the agent was collected for
}

// Server is a stdio MCP server of the bundle and the agents that use it.
type Server struct {
	Command string
	Args    []string
	Agents  []model.ID
}

// Facts is what one bundle gives matching.
type Facts struct {
	OS       string // the host's, as the manifest says
	Agents   []Agent
	Servers  []Server
	Programs []catalog.AgentProcess
}

// Marks is the result: the agents shown running, each with the lines that show it.
type Marks struct {
	Lines  map[model.ID][]int
	Counts MatchCounts
}

// MatchCounts says what matching could not use.
type MatchCounts struct {
	NoPath    int // records of a known program named without a path
	Ambiguous int // records that fit a server of more than one agent
}

var interpreter = regexp.MustCompile(`^(node|nodejs|bun|deno|python[0-9.]*)$`)

// Match marks the agents that a record of the list shows running. A record
// shows an agent running in two ways, and only these:
//
//   - its program has an absolute path whose file name is the one the
//     catalogue gives the agent's tool (and whose path holds the part it
//     gives), and the account that runs it is the agent's;
//   - its program and arguments are, word for word, the command of a stdio
//     MCP server that one agent of that account uses.
//
// Nothing else marks an agent, a name alone least of all. A record that fits
// nothing says nothing: the agent stays unknown.
func Match(l List, f Facts) Marks {
	m := Marks{Lines: map[model.ID][]int{}}
	st := style(f.OS == "windows")
	byID := map[model.ID]Agent{}
	for _, a := range f.Agents {
		byID[a.ID] = a
	}
	mark := func(a Agent, line int) {
		if ls := m.Lines[a.ID]; len(ls) < MaxEvidence && !slices.Contains(ls, line) {
			m.Lines[a.ID] = append(ls, line)
		}
	}
	for _, e := range l.Entries {
		user := e.User.Raw()
		if user == "" {
			continue
		}
		if prog, ok := st.program(e); ok {
			named, placed := false, false
			for _, p := range f.Programs {
				if st.baseName(prog) != p.Name {
					continue
				}
				named = true
				if !st.absolute(prog) || !strings.Contains(st.slashes(prog), p.Under) {
					continue
				}
				placed = true
				for _, a := range f.Agents {
					if a.Tool == p.Tool && st.sameUser(a.User, user) {
						mark(a, e.Line)
					}
				}
			}
			if named && !placed {
				m.Counts.NoPath++
			}
		}
		for _, s := range f.Servers {
			if !st.commandIs(e, s) {
				continue
			}
			var who []Agent
			for _, id := range s.Agents {
				if a, ok := byID[id]; ok && st.sameUser(a.User, user) && !slices.Contains(who, a) {
					who = append(who, a)
				}
			}
			switch len(who) {
			case 0:
			case 1:
				mark(who[0], e.Line)
			default:
				m.Counts.Ambiguous++
			}
		}
	}
	return m
}

// program is the executable a record runs: the one the list names, or the
// first word of the command; for an interpreter, its script.
func (s style) program(e Entry) (string, bool) {
	p, rest := e.Exe.Raw(), e.Args
	if p == "" {
		if len(rest) == 0 {
			return "", false
		}
		p = rest[0].Raw()
	}
	if len(rest) > 0 {
		rest = rest[1:]
	}
	if !interpreter.MatchString(s.baseName(p)) {
		return p, true
	}
	// Only a script named right after the interpreter counts: a flag may take
	// a value that is not the program.
	if len(rest) == 0 || strings.HasPrefix(rest[0].Raw(), "-") {
		return "", false
	}
	return rest[0].Raw(), true
}

// commandIs reports a record that is the server's command line.
func (s style) commandIs(e Entry, srv Server) bool {
	if srv.Command == "" || len(e.Args) != len(srv.Args)+1 {
		return false
	}
	// A command with no arguments is named by its whole path.
	if len(srv.Args) == 0 && !s.absolute(srv.Command) {
		return false
	}
	first := e.Args[0].Raw()
	if s.absolute(srv.Command) && s.slashes(first) != s.slashes(srv.Command) {
		return false
	}
	if s.baseName(first) != s.baseName(srv.Command) {
		return false
	}
	for i, a := range srv.Args {
		if e.Args[i+1].Raw() != a {
			return false
		}
	}
	return true
}

// style reads paths the way the host's system writes them: true is Windows.
type style bool

// absolute: a Windows path starts with a drive letter or a share, any other
// with a slash.
func (s style) absolute(p string) bool {
	if !s {
		return strings.HasPrefix(p, "/")
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z') ||
		strings.HasPrefix(p, `\\`)
}

// slashes writes a Windows path with "/"; a Unix path may hold "\" in a name.
func (s style) slashes(p string) string {
	if s {
		return strings.ReplaceAll(p, `\`, "/")
	}
	return p
}

// baseName is the file name of a path; on Windows without a trailing ".exe".
func (s style) baseName(p string) string {
	p = s.slashes(p)
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		p = p[i+1:]
	}
	if n := len(p) - 4; bool(s) && n > 0 && strings.EqualFold(p[n:], ".exe") {
		p = p[:n]
	}
	return p
}

// sameUser compares the account of a process with the one an agent was
// collected for. Windows names are not case-sensitive and may carry a domain.
func (s style) sameUser(agent, process string) bool {
	if agent == "" {
		return false
	}
	if s {
		if i := strings.LastIndexByte(process, '\\'); i >= 0 {
			process = process[i+1:]
		}
		return strings.EqualFold(agent, process)
	}
	return agent == process
}
