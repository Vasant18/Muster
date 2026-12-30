package catalog

import (
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// MatchServer finds the server whose k list holds v. Package names, images
// and hosts compare without case; a command compares by its base name.
// The caller strips versions, tags, digests and ports first.
func (c *Catalog) MatchServer(k MatchKind, v string) (Server, bool) {
	if k == ByCommand {
		v = baseName(v)
	} else {
		v = strings.ToLower(v)
	}
	if v == "" {
		return Server{}, false
	}
	for _, s := range c.Servers {
		for _, m := range s.Match.list(k) {
			if normal(k, m) == v {
				return s, true
			}
		}
	}
	return Server{}, false
}

func baseName(cmd string) string {
	cmd = strings.ReplaceAll(cmd, `\`, "/")
	if i := strings.LastIndexByte(cmd, '/'); i >= 0 {
		cmd = cmd[i+1:]
	}
	return strings.TrimSuffix(strings.TrimSuffix(cmd, ".exe"), ".cmd")
}

// Server returns the server with the given key.
func (c *Catalog) Server(key string) (Server, bool) {
	i := slices.IndexFunc(c.Servers, func(s Server) bool { return s.Key == key })
	if i < 0 {
		return Server{}, false
	}
	return c.Servers[i], true
}

// Tool returns a built-in tool of an agent product. Tool names compare exactly.
func (c *Catalog) Tool(product, name string) (Tool, bool) {
	i := slices.IndexFunc(c.Tools, func(t Tool) bool { return t.Tool == product && t.Name == name })
	if i < 0 {
		return Tool{}, false
	}
	return c.Tools[i], true
}

// ToolsOf lists the built-in tools of an agent product.
func (c *Catalog) ToolsOf(product string) []Tool {
	var out []Tool
	for _, t := range c.Tools {
		if t.Tool == product {
			out = append(out, t)
		}
	}
	return out
}

// AIDomain reports which entry of the AI domain list a host name belongs to.
func (c *Catalog) AIDomain(host string) (AIEntry, bool) { return c.AIList.Match(host) }

// AgentAction finds a CI action by its "owner/repo" (any "@ref" or path is
// ignored).
func (c *Catalog) AgentAction(uses string) (AgentAction, bool) {
	uses, _, _ = strings.Cut(strings.ToLower(uses), "@")
	parts := strings.SplitN(uses, "/", 3)
	if len(parts) < 2 {
		return AgentAction{}, false
	}
	repo := parts[0] + "/" + parts[1]
	for _, a := range c.AgentActions {
		if strings.ToLower(a.Uses) == repo {
			return a, true
		}
	}
	return AgentAction{}, false
}

// Labels returns the standards labels of a rule.
func (c *Catalog) Labels(rule string) Labels { return c.Standards[rule] }

// RoleFor suggests a role for an agent with these capability classes.
func (c *Catalog) RoleFor(classes []model.Class) Role {
	for _, r := range c.Roles {
		ok := true
		for _, x := range r.All {
			ok = ok && slices.Contains(classes, x)
		}
		for _, x := range r.None {
			ok = ok && !slices.Contains(classes, x)
		}
		if ok {
			return r
		}
	}
	return Role{Name: "assistant"}
}

// SkillSourceAllowed reports whether a skill source is on the built-in allow
// list: equal to an entry, or under it as a path.
// A scheme is ignored; a source with ".." is never allowed.
func (c *Catalog) SkillSourceAllowed(source string) bool {
	source = strings.ToLower(source)
	if strings.Contains(source, "..") {
		return false
	}
	for _, p := range []string{"https://", "http://", "git+https://"} {
		source = strings.TrimPrefix(source, p)
	}
	source = strings.TrimSuffix(source, "/")
	for _, a := range c.SkillSourcesAllowed {
		a = strings.ToLower(a)
		if source == a || strings.HasPrefix(source, a+"/") {
			return true
		}
	}
	return false
}

// MatchImage finds the agent an image reference runs. The tag and digest are
// ignored; another registry's image of the same name is not a match.
func (c *Catalog) MatchImage(ref string) (AgentImage, bool) {
	name := imageName(ref)
	for _, i := range c.AgentImages {
		if i.Image == name {
			return i, true
		}
	}
	return AgentImage{}, false
}

// imageName is a reference without tag, digest or Docker Hub's prefixes.
func imageName(ref string) string {
	ref = strings.ToLower(ref)
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	for _, p := range []string{"docker.io/", "index.docker.io/", "library/"} {
		ref = strings.TrimPrefix(ref, p)
	}
	return ref
}

// GalleryHost reports whether host is one of the hosts of the product's own
// extension gallery. The host compares without case, a trailing dot or a port;
// "*.x" names the subdomains of x, not x itself.
func (c *Catalog) GalleryHost(tool, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.TrimSuffix(host, ".")
	if i := strings.LastIndexByte(host, ':'); i > 0 && strings.Trim(host[i+1:], "0123456789") == "" && host[i+1:] != "" {
		host = host[:i]
	}
	if host == "" || strings.ContainsAny(host, "*/ ") {
		return false
	}
	for _, g := range c.GalleryHosts {
		if g.Tool != tool {
			continue
		}
		for _, h := range g.Hosts {
			if sub, ok := strings.CutPrefix(h, "*"); ok {
				if strings.HasSuffix(host, sub) && len(host) > len(sub) {
					return true
				}
			} else if host == h {
				return true
			}
		}
	}
	return false
}

// ReadersOf lists, sorted, the tools that read the file or folder at
// path: every table row whose name ends the path, or is a folder in it. Names
// compare without case and with / or \ as the separator.
func (c *Catalog) ReadersOf(path string) []string {
	p := "/" + strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	var out []string
	for _, r := range c.InstructionReaders {
		k := "/" + strings.ToLower(r.File)
		if strings.HasSuffix(p, k) || strings.Contains(p, k+"/") {
			out = append(out, r.Tools...)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
