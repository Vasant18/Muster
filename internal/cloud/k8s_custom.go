package cloud

import (
	"slices"
	"strings"
)

type k8sKTool struct {
	typ, name, kind, ns string
	toolNames, require  []string
	file                int
	bad                 []string
}

type k8sRemote struct {
	url  string
	auth string
}

var k8sCustomKinds = []string{"Agent", "SandboxAgent", "Sandbox", "SandboxTemplate", "RemoteMCPServer", "ModelConfig"}

func (r *reader) k8sCustom(f *fileData, st *k8sState) error {
	return r.k8sEach(f, func(c *cur, it node, lk string) error {
		kind, ns, name, meta, ok := r.k8sHeader(f, st, c, it, lk, func(k string) bool { return slices.Contains(k8sCustomKinds, k) })
		if !ok {
			return nil
		}
		switch kind {
		case "Agent", "SandboxAgent":
			r.k8sKagent(f, st, c, it, meta, kind, ns, name)
		case "Sandbox", "SandboxTemplate":
			r.k8sPut(f, st, c, it, meta, kind, ns, name)
		case "RemoteMCPServer":
			st.remotes[ns+"/"+name] = k8sRemoteServer(c, c.obj(it, "spec"))
		case "ModelConfig":
			spec := c.obj(it, "spec")
			c.str(spec, "provider")
			c.str(spec, "model")
		}
		return nil
	})
}

// k8sRemoteServer reads the address of an MCP server and whether the cluster
// sends a credential to it. The values of headers are not stored.
func k8sRemoteServer(c *cur, spec node) *k8sRemote {
	rm := &k8sRemote{url: c.str(spec, "url"), auth: AuthNone}
	c.str(spec, "protocol")
	for _, h := range c.list(spec, "headersFrom") {
		n := strings.ToLower(c.str(h, "name"))
		c.str(h, "value")
		c.f.get(h, "valueFrom")
		for _, w := range []string{"auth", "token", "key", "secret", "credential"} {
			if strings.Contains(n, w) {
				rm.auth = AuthKey
			}
		}
	}
	return rm
}

// k8sKagent reads a kagent Agent or SandboxAgent: its tools, and the image and
// environment of one that runs its own code. Prompts are not read.
func (r *reader) k8sKagent(f *fileData, st *k8sState, c *cur, it, meta node, kind, ns, name string) {
	o := st.k8sObject(f, kind, ns, name)
	o.custom = true
	o.live = true
	o.read(c, meta)
	spec := c.obj(it, "spec")
	c.str(spec, "type")
	decl := c.obj(spec, "declarative")
	c.str(decl, "modelConfig")
	for _, tl := range c.list(decl, "tools") {
		t := k8sKTool{typ: c.str(tl, "type"), file: f.idx}
		ref := c.obj(tl, "mcpServer")
		if t.typ == "Agent" {
			ref = c.obj(tl, "agent")
		}
		t.name, t.kind, t.ns = c.str(ref, "name"), c.str(ref, "kind"), c.str(ref, "namespace")
		c.str(ref, "apiGroup")
		if t.typ == "McpServer" {
			t.toolNames, t.require = c.strs(ref, "toolNames"), c.strs(ref, "requireApproval")
		}
		t.bad = f.mergeBad(nil, c.bad)
		o.tools = append(o.tools, t)
	}
	p := &k8sPod{auto: Unknown}
	for _, dep := range []node{c.obj(c.obj(spec, "byo"), "deployment"), c.obj(decl, "deployment")} {
		if dep == nil {
			continue
		}
		if img := c.str(dep, "image"); img != "" {
			p.images = append(p.images, img)
			st.words(p, img)
		}
		for _, key := range []string{"cmd", "args"} {
			for _, s := range c.strs(dep, key) {
				st.words(p, s)
			}
		}
		p.envList(c, c.list(dep, "env"))
	}
	if len(p.images)+len(p.vars)+len(p.words) > 0 {
		o.pods = append(o.pods, p)
	}
	o.bad = f.mergeBad(o.bad, c.bad)
}

// k8sTools writes the tools of a kagent agent. An MCP server that the file
// names and that k8s-custom lists gives its address and whether a header
// carries a credential. The tool asks for approval when every tool it offers
// is on its approval list.
func (r *reader) k8sTools(st *k8sState, o *k8sObj) {
	seen := map[string]bool{}
	for _, t := range o.tools {
		tool := Tool{Where: Where{File: t.file, Unreadable: t.bad}, Agent: o.key(), Name: t.name, Enabled: Yes, Approval: ApprovalNone, Auth: AuthUnknown}
		switch t.typ {
		case "McpServer":
			tool.Kind, tool.Type = ToolMCP, t.kind
			asked := map[string]bool{}
			for _, n := range t.require {
				asked[n] = true
			}
			if len(t.toolNames) > 0 && !slices.ContainsFunc(t.toolNames, func(n string) bool { return !asked[n] }) {
				tool.Approval = ApprovalAsk
			}
			if t.kind == "RemoteMCPServer" {
				ns, name := t.ns, t.name
				if a, b, ok := strings.Cut(name, "/"); ok {
					ns, name = a, b
				}
				if ns == "" {
					ns = o.ns
				}
				if rm := st.remotes[ns+"/"+name]; rm != nil {
					tool.Endpoint, tool.Auth = rm.url, rm.auth
				} else {
					st.noRemote++
				}
			}
		case "Agent":
			tool.Kind, tool.Type = ToolAgent, t.kind
		default:
			tool.Kind, tool.Name = ToolOther, t.typ
		}
		if tool.Name == "" {
			tool.Name = "unknown"
		}
		if k := strings.Join([]string{tool.Kind, tool.Name, tool.Type, tool.Endpoint}, "\x00"); !seen[k] {
			seen[k] = true
			r.imp.Rows.Tools = append(r.imp.Rows.Tools, tool)
		}
	}
}
