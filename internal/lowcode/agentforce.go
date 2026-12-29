package lowcode

import (
	"errors"
	"path"
	"slices"
	"strings"
)

// Suffixes of the metadata files that are read. The member names of the
// API 68 types are not confirmed against a real folder.
var metaSuffixes = []struct{ suffix, kind string }{
	{".bot-meta.xml", "bot"}, {".botVersion-meta.xml", "botversion"},
	{".genAiPlannerBundle-meta.xml", "planner"}, {".genAiPlannerBundle", "planner"}, {".genAiPlanner-meta.xml", "planner"},
	{".genAiPlugin-meta.xml", "plugin"}, {".genAiFunction-meta.xml", "function"},
	{".agent", "script"}, {".flow-meta.xml", "flow"},
	{".aiAgentDefinition-meta.xml", "aidef"}, {".aiAgentDefinitionVersion-meta.xml", "aiversion"},
}

// MetaSuffix reports whether a file name has a suffix that is read, and which kind of file it is.
func MetaSuffix(name string) (string, bool) {
	for _, s := range metaSuffixes {
		if strings.HasSuffix(name, s.suffix) && len(name) > len(s.suffix) {
			return s.kind, true
		}
	}
	return "", false
}

type metaFile struct {
	kind, name, dir string
	root            *xel
	script          scriptInfo
}

type afAgent struct {
	name, label, agentType, typ, user string
	versions, active                  int
	planners                          []string
	targets                           []string
	fromScript, classic               bool
	users                             []string
}

type afFunction struct {
	label, target, targetType, confirm string
}

type afPlan struct {
	plugins, functions []string
}

func (r *rd) agentforceMetadata(i int, f File) error {
	if len(f.Members) == 0 {
		return refuse(f, 0, catMissing, "the folder holds no file with a read suffix (.bot-meta.xml, .genAiPlugin-meta.xml, .genAiFunction-meta.xml, .agent and the others in the export steps)")
	}
	if len(f.Members) > MaxMembers {
		return refuse(f, 0, catTooLarge, "the metadata folder holds %d files to read; the limit is %d", len(f.Members), MaxMembers)
	}
	total := 0
	var files []metaFile
	for _, m := range f.Members {
		total += len(m.Data)
		if len(m.Data) > MaxMemberBytes {
			return refuse(f, 0, catTooLarge, "%s is %d bytes; the limit for one metadata file is %d", quote(m.Path), len(m.Data), MaxMemberBytes)
		}
		if total > MaxMetaBytes {
			return refuse(f, 0, catTooLarge, "the metadata files are over %d bytes in all", MaxMetaBytes)
		}
		if strings.Count(m.Path, "/") > MaxMetaDepth {
			return refuse(f, 0, catTooLarge, "%s is nested more than %d folders deep", quote(m.Path), MaxMetaDepth)
		}
		file := path.Base(m.Path)
		kind, ok := MetaSuffix(file)
		if !ok {
			r.files[i].ignored++
			continue
		}
		mf := metaFile{kind: kind, dir: path.Base(path.Dir(m.Path))}
		for _, s := range metaSuffixes {
			if s.kind == kind && strings.HasSuffix(file, s.suffix) {
				mf.name = strings.TrimSuffix(file, s.suffix)
				break
			}
		}
		if kind == "script" {
			mf.script = parseAgentScript(m.Data)
			r.limit(LimitStringLength, mf.script.cut)
		} else {
			root, cut, err := parseXML(m.Data)
			if err != nil {
				return xmlRefusal(f, m.Path, err)
			}
			r.limit(LimitStringLength, cut)
			mf.root = root
		}
		files = append(files, mf)
	}
	slices.SortStableFunc(files, func(a, b metaFile) int {
		return strings.Compare(a.kind+"\x00"+a.name+"\x00"+a.dir, b.kind+"\x00"+b.name+"\x00"+b.dir)
	})
	r.files[i].rows = len(files)

	agents := map[string]*afAgent{}
	get := func(name string) *afAgent {
		k := strings.ToLower(name)
		if agents[k] == nil {
			agents[k] = &afAgent{name: name}
		}
		return agents[k]
	}
	plans := map[string]*afPlan{}
	plugins := map[string]*afPlan{}
	pluginTopics := map[string]bool{}
	funcs := map[string]*afFunction{}
	flows := map[string]string{}
	classic := 0
	for _, mf := range files {
		switch mf.kind {
		case "bot":
			if t := mf.root.val("type"); strings.EqualFold(t, "Bot") {
				classic++
				continue
			}
			a := get(mf.name)
			a.label, a.typ = pick(a.label, mf.root.val("label")), pick(a.typ, mf.root.val("type"))
			a.agentType = pick(a.agentType, mf.root.val("agentType"))
			a.addUser(mf.root.val("botUser"))
			r.unknownMembers(i, "bot", mf.root, "label", "type", "agentType", "botUser", "description", "conversationChannelProviders", "botVersions", "botMlDomain", "contextVariables")
		case "botversion":
			a := get(mf.dir)
			a.versions++
			if strings.EqualFold(mf.root.val("status"), "Active") {
				a.active++
			}
			r.unknownMembers(i, "botVersion", mf.root, "status", "description", "fullName", "entryDialog", "conversationDefinitionPlanners", "toneType", "responseFormats")
		case "aidef":
			a := get(mf.name)
			a.label = pick(a.label, pick(mf.root.val("masterLabel"), mf.root.val("label")))
			a.agentType = pick(a.agentType, mf.root.val("agentType"))
			a.addUser(pick(mf.root.val("botUser"), mf.root.val("defaultAgentUser")))
			r.unknownMembers(i, "aiAgentDefinition", mf.root, "masterLabel", "label", "agentType", "botUser", "defaultAgentUser", "description")
		case "aiversion":
			a := get(mf.dir)
			a.versions++
			if strings.EqualFold(mf.root.val("status"), "Active") {
				a.active++
			}
			plans["version:"+strings.ToLower(mf.dir)] = merge(plans["version:"+strings.ToLower(mf.dir)], planOf(mf.root))
			a.planners = append(a.planners, "version:"+strings.ToLower(mf.dir))
			r.unknownMembers(i, "aiAgentDefinitionVersion", mf.root, "status", "genAiPlugins", "genAiFunctions", "plannerType", "masterLabel", "description")
		case "planner":
			plans[strings.ToLower(mf.name)] = merge(plans[strings.ToLower(mf.name)], planOf(mf.root))
			r.unknownMembers(i, "genAiPlannerBundle", mf.root, "masterLabel", "plannerType", "genAiPlugins", "genAiFunctions", "description")
		case "plugin":
			p := planOf(mf.root)
			plugins[strings.ToLower(mf.name)] = merge(plugins[strings.ToLower(mf.name)], p)
			pluginTopics[strings.ToLower(mf.name)] = true
			r.unknownMembers(i, "genAiPlugin", mf.root, "developerName", "masterLabel", "pluginType", "canEscalate", "genAiFunctions", "description", "genAiPluginInstructions", "aiPluginUtterances")
		case "function":
			funcs[strings.ToLower(mf.name)] = &afFunction{label: mf.root.val("masterLabel"), target: mf.root.val("invocationTarget"),
				targetType: mf.root.val("invocationTargetType"), confirm: mf.root.val("isConfirmationRequired")}
			r.unknownMembers(i, "genAiFunction", mf.root, "developerName", "masterLabel", "invocationTarget", "invocationTargetType", "isConfirmationRequired", "description", "capability")
		case "flow":
			flows[strings.ToLower(mf.name)] = mf.root.val("runInMode")
		case "script":
			name := pick(mf.script.developer, mf.name)
			a := get(name)
			a.fromScript = true
			a.label = pick(a.label, mf.script.developer)
			a.agentType = pick(a.agentType, mf.script.agentType)
			a.addUser(mf.script.user)
			a.targets = append(a.targets, mf.script.targets...)
		}
	}
	if classic > 0 {
		r.notef("agentforce-metadata: %d classic bots (type Bot) are not agents and were left out", classic)
	}
	names := make([]string, 0, len(agents))
	for k := range agents {
		names = append(names, k)
	}
	slices.Sort(names)
	referenced := map[string]bool{}
	for _, k := range names {
		a := agents[k]
		if len(a.users) > 1 {
			r.notef("agent %s has different agent users in different files; the least of them is used", quote(a.name))
			r.conflict++
		}
		a.user = ""
		if len(a.users) > 0 {
			slices.Sort(a.users)
			a.user = a.users[0]
		}
		ag := Agent{Where: Where{File: i}, ID: k, Kind: KindAgentforce, Name: pick(a.label, a.name), State: "unknown", AgentType: a.agentType}
		if a.versions > 0 {
			ag.State = "disabled"
			if a.active > 0 {
				ag.State = "enabled"
			}
		}
		ag.Audience, ag.RunAs = audienceOf(a.typ, a.agentType, a.user)
		if ag.RunAs.Kind == "agent-user" && a.user == "" {
			r.notef("agent %s runs as an agent user that the files do not name", quote(a.name))
		}
		ag.Topics = r.nodesOf(i, &ag, a, plans, plugins, funcs, flows, referenced)
		r.imp.Rows.Agents = append(r.imp.Rows.Agents, ag)
	}
	for name := range flows {
		if !referenced[name] {
			r.files[i].ignored++
		}
	}
	if f.Linked > 0 {
		r.notef("agentforce-metadata: %d files with a read suffix were links or not regular files and were not opened; the folder is treated as partial", f.Linked)
	}
	r.notef("agentforce-metadata: the folder carries no sign of a missing file")
	if len(r.imp.Rows.Nodes) > MaxNodeRows {
		return refuse(f, 0, catTooLarge, "more than %d actions in the set; the limit is %d", MaxNodeRows, MaxNodeRows)
	}
	return nil
}

func (a *afAgent) addUser(u string) {
	if u != "" && !slices.Contains(a.users, u) {
		a.users = append(a.users, u)
	}
}

func xmlRefusal(f File, p string, err error) error {
	switch {
	case errors.Is(err, errXMLDoctype):
		return refuse(f, 0, catMalformed, "%s has a document type; none is accepted, and no entity is expanded or fetched", quote(p))
	case errors.Is(err, errXMLDeep):
		return refuse(f, 0, catTooLarge, "%s is nested more than %d elements deep", quote(p), MaxNesting)
	case errors.Is(err, errXMLMany):
		return refuse(f, 0, catTooLarge, "%s has more than %d elements", quote(p), MaxJSONNodes)
	}
	return refuse(f, 0, catMalformed, "%s is not well-formed XML", quote(p))
}

// pick returns the lesser of two non-empty texts, so that the files of one
// folder give the same reading whatever their order.
func pick(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "" || a < b:
		return a
	}
	return b
}

func planOf(root *xel) *afPlan {
	p := &afPlan{}
	for _, e := range root.children("genAiPlugins") {
		if n := e.firstText(); n != "" {
			p.plugins = append(p.plugins, n)
		}
	}
	for _, e := range root.children("genAiFunctions") {
		if n := e.firstText(); n != "" {
			p.functions = append(p.functions, n)
		}
	}
	return p
}

func merge(a, b *afPlan) *afPlan {
	if a == nil {
		return b
	}
	a.plugins = append(a.plugins, b.plugins...)
	a.functions = append(a.functions, b.functions...)
	return a
}

// unknownMembers lists the children of a metadata file that are not read.
func (r *rd) unknownMembers(i int, label string, root *xel, read ...string) {
	for _, k := range root.kids {
		if !slices.Contains(read, k.name) {
			r.unknown(i, label+"."+k.name)
		}
	}
}

// nodesOf adds the actions of one agent as node rows and returns its topics.
// A name that no file in the folder answers is kept as an action of an unknown
// kind, so that a missing file never makes an agent look safe.
func (r *rd) nodesOf(i int, ag *Agent, a *afAgent, plans, plugins map[string]*afPlan, funcs map[string]*afFunction, flows map[string]string, referenced map[string]bool) int {
	key := strings.ToLower(a.name)
	var planKeys []string
	switch {
	case len(a.planners) > 0:
		planKeys = a.planners
	case plans[key] != nil:
		planKeys = []string{key}
	case len(plans) > 0 && !a.fromScript:
		for k := range plans {
			if !strings.HasPrefix(k, "version:") {
				planKeys = append(planKeys, k)
			}
		}
		slices.Sort(planKeys)
		if len(planKeys) > 0 {
			r.notef("agent %s names no planner: the planners of the folder are counted for it", quote(a.name))
		}
	}
	fnames := map[string]bool{}
	topics := map[string]bool{}
	for _, pk := range planKeys {
		p := plans[pk]
		if p == nil {
			continue
		}
		for _, fn := range p.functions {
			fnames[fn] = true
		}
		for _, pl := range p.plugins {
			topics[strings.ToLower(pl)] = true
			if pp, ok := plugins[strings.ToLower(pl)]; ok {
				for _, fn := range pp.functions {
					fnames[fn] = true
				}
			} else {
				fnames["(topic) "+pl] = true
			}
		}
	}
	if len(planKeys) == 0 && !a.fromScript {
		fnames["(planner)"] = true
	}
	order := make([]string, 0, len(fnames))
	for n := range fnames {
		order = append(order, n)
	}
	slices.Sort(order)
	for _, n := range order {
		node := Node{Where: Where{File: i}, Agent: ag.ID, ID: n, Name: n, Role: "tool", Disabled: No, AsTool: Yes, Approval: "none"}
		fn := funcs[strings.ToLower(n)]
		if fn == nil || strings.HasPrefix(n, "(") {
			node.Type = "(unresolved)"
			node.Target = n
			node.Unreadable = []string{"action"}
			r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, node)
			continue
		}
		var un unreadable
		node.Name = pick(fn.label, n)
		node.Type, node.Target = fn.targetType, fn.target
		if node.Type == "" || isExpr(node.Type) {
			node.Type = "(unreadable)"
			un.add("invocationTargetType")
		}
		if isExpr(fn.target) {
			node.Target = ""
			node.Dynamic = []string{"invocationTarget"}
		}
		switch strings.ToLower(fn.confirm) {
		case "true":
			node.Approval = "ask"
		case "false", "":
		default:
			un.add("isConfirmationRequired") // an expression reads as no confirmation: the riskier reading
		}
		node.RunMode = flowMode(node.Type, node.Target, flows, referenced)
		node.Unreadable = un
		r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, node)
	}
	for _, t := range a.targets {
		typ, name, dyn := scriptTarget(t)
		node := Node{Where: Where{File: i}, Agent: ag.ID, ID: "target:" + t, Name: name, Type: typ, Target: t, Role: "tool", Disabled: No, AsTool: Yes, Approval: "none"}
		if dyn {
			node.Target, node.Type, node.Dynamic = "", "(unreadable)", []string{"target"}
			node.ID = "target:(expression)"
		}
		if typ == "" && !dyn {
			node.Type = "(unreadable)"
		}
		node.RunMode = flowMode(node.Type, name, flows, referenced)
		r.imp.Rows.Nodes = append(r.imp.Rows.Nodes, node)
	}
	return len(topics)
}

// flowMode reads the run mode of a flow that an action names, when its file
// is in the folder.
func flowMode(typ, target string, flows map[string]string, referenced map[string]bool) string {
	if !strings.EqualFold(typ, "flow") || target == "" {
		return ""
	}
	mode, ok := flows[strings.ToLower(target)]
	if !ok {
		return ""
	}
	referenced[strings.ToLower(target)] = true
	switch strings.ToLower(mode) {
	case "systemmodewithoutsharing":
		return "system-without-sharing"
	case "systemmodewithsharing":
		return "system-with-sharing"
	case "defaultmode", "":
		return "user"
	}
	return "unknown"
}
