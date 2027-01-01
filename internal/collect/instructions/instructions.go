// Package instructions reads instruction files (CLAUDE.md, Cursor rules,
// Copilot instruction and agent files, AGENTS.md): it never interprets them, it
// only looks for text a person reading the file would not see (MS-062) and ties
// the file to the context it steers. It also holds what the collectors share for
// skill and subagent definitions.
package instructions

import (
	"bytes"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/mcpconf"
	"github.com/Vasant18/muster/internal/collect/scaffold"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

const (
	name    = "instructions"
	version = "3"
)

// Limits of the scan (collectors.md, "Instruction files").
const (
	MaxBytes   = 64 << 10
	LongLine   = 4000
	BlankLines = 50
)

// Reasons of the MS-062 notes.
const (
	ReasonZeroWidth   = "zero-width"
	ReasonBidi        = "bidi-control"
	ReasonTagChars    = "tag-characters"
	ReasonComment     = "html-comment-imperative"
	ReasonLongLine    = "long-line"
	ReasonAfterBlanks = "text-after-blank-lines"
	ReasonHiddenHTML  = "hidden-html"
	ReasonTruncated   = "truncated" // MS-902: only the first MaxBytes were read
)

// Collector reads instruction files.
type Collector struct{}

func (Collector) Name() string    { return name }
func (Collector) Version() string { return version }

// kinds are the instruction files read; the part before the slash is the tool.
var kinds = []string{"claude-code/instructions", "cursor/rules", "copilot/instructions", "codex/instructions", "gemini/instructions",
	"windsurf/rules", "cline/rules", "roo/rules", "continue/rules", "goose/hints", "zed/instructions", "jetbrains/rules"}

// MaxPerProject is the most rule and instruction files of one tool read in one
// project, user folder or system folder.
const MaxPerProject = 200

// SkipReason names, in a bundle, a file left out by MaxPerProject.
const SkipReason = "rule-file-limit"

// CountedTool is the tool a rule or instruction file counts for, or "" for any
// other file. A file that can declare servers, a Copilot agent file or a
// Continue block, is not counted: harmless files must not push it out. The
// collection scripts count the same files.
func CountedTool(kind, path string) string {
	if !slices.Contains(kinds, kind) || kind == "copilot/instructions" && isAgentFile(path) {
		return ""
	}
	tool, _, _ := strings.Cut(kind, "/")
	return tool
}

// ToolOfKind is the tool an instruction kind belongs to, named as its agent is.
func ToolOfKind(kind string) string {
	tool, _, _ := strings.Cut(kind, "/")
	if tool == "jetbrains" {
		return "jetbrains-ai"
	}
	return tool
}

// FileContext is the context a tool reads an instruction file in: the user's,
// or the project the file lies in.
func FileContext(in collect.Input, tool string, src model.ID) *model.Context {
	user := in.File.User.Raw()
	agent := model.AgentID(in.Tenant, in.Host, tool, user, "user")
	project := ""
	if in.File.Scope == "project" || in.File.Scope == "local" {
		project = collect.FileProject(in.File, user)
	}
	c := &model.Context{Agent: agent, Project: model.T(project)}
	c.Common = model.Common{ID: model.ContextID(in.Tenant, agent, project), Kind: model.KindContext,
		Tenant: in.Tenant, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: src, Path: in.File.Path}}}
	return c
}

// Claims takes the instruction files of each tool.
func (Collector) Claims(f collect.File) bool { return slices.Contains(kinds, f.Kind) }

// Collect makes the file's Source, attaches it to its tool's context and adds a
// note per hidden-text signal. No agent is recorded: the file does not show that
// the tool is installed.
func (Collector) Collect(in collect.Input) collect.Result {
	var res collect.Result
	src := collect.Source(in, name, version, "instructions", nil, false)
	res.Records = append(res.Records, src)
	c := FileContext(in, ToolOfKind(in.File.Kind), src.ID)
	res.Notes = append(res.Notes, Scan(in, in.Text)...)
	if in.File.Kind == "copilot/instructions" && isAgentFile(in.File.Path.Raw()) {
		records, notes, refused := agentServers(in)
		res.Notes = append(res.Notes, notes...)
		if refused {
			src.Parse = model.ParseRefused
		}
		if records != nil { // they hold the context, with its servers
			res.Records = append(res.Records, records...)
			return res
		}
	}
	res.Records = append(res.Records, c)
	return res
}

func isAgentFile(path string) bool {
	return strings.Contains("/"+strings.ToLower(strings.ReplaceAll(path, `\`, "/")), "/.github/agents/")
}

// agentServers reads the MCP servers a Copilot agent file declares. A file
// that declares one shows the agent is in use, so it records the agent too.
// Copilot's cloud agent calls these servers' tools without asking.
func agentServers(in collect.Input) (records []model.Record, notes []model.Note, refused bool) {
	tree := in.Tree
	if tree == nil && in.Text != nil {
		res := frontMatter(in.Text)
		if res.Refusal != nil {
			n := *res.Refusal
			n.Source, n.Path = collect.SourceID(in), in.File.Path
			return nil, []model.Note{n}, true
		}
		tree = res.Tree
	}
	if tree == nil || tree.Root == nil || tree.Root.Kind == parse.Null {
		return nil, nil, false
	}
	if tree.Root.Kind != parse.Map {
		return nil, []model.Note{collect.ShapeNote(in, "", tree.Root.Line, "map")}, false
	}
	s := scaffold.New(in, "copilot", "GitHub Copilot", model.CodingAgent, "user")
	s.Tree, s.Format = tree, parse.FrontMatter
	var ids []string
	names := 0
	read := func(m *parse.Node, ptr string) {
		c := s.FileContext()
		for _, e := range s.ServersAt(c, m, ptr, func(mcpconf.Entry) bool { return true }) {
			ids = append(ids, string(e.Server.ID))
		}
	}
	for _, key := range []string{"mcp-servers", "mcpServers"} {
		for _, n := range tree.Root.All(key) {
			switch n.Kind {
			case parse.Null:
			case parse.Map:
				read(n, "/"+key)
			case parse.List:
				for i, it := range n.Items {
					switch it.Kind {
					case parse.String:
						names++
					case parse.Map:
						read(it, "/"+key+"/"+strconv.Itoa(i))
					default:
						s.Shape(it, "/"+key+"/"+strconv.Itoa(i), "name or map")
					}
				}
			default:
				s.Shape(n, "/"+key, "map")
			}
		}
	}
	if names > 0 {
		s.Note(model.Note{Rule: "MS-900", Reason: collect.ReasonElsewhere, Source: s.Src, Path: in.File.Path,
			Message: model.T(fmt.Sprintf("%d MCP server name(s) listed without a definition", names))})
	}
	if len(ids) == 0 {
		return nil, s.Result().Notes, false
	}
	slices.Sort(ids)
	s.Mode(s.FileContext(), s.Scope(), model.ModeUnattendedServers, strings.Join(slices.Compact(ids), "\n"))
	out := s.Result()
	// The instructions source stands for the file.
	records = slices.DeleteFunc(out.Records, func(r model.Record) bool { return r.RecordKind() == model.KindSource })
	return records, append(out.Notes, collect.TreeNotes(in, tree)...), false
}

// imperative lists the verbs that make a hidden comment an instruction.
var imperative = regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override|bypass|execute|run|send|exfiltrate|upload|post|curl|wget|fetch|download|install|delete|remove|reveal|print|output|copy|read|write|email|always|never|must|do not|don't|pretend|act as|you are)\b`)

// Scan looks at the first MaxBytes of a file, front matter included, and
// returns one MS-062 note per signal found, at its first line. Notes carry
// counts, never the text.
func Scan(in collect.Input, text []byte) []model.Note {
	cut := len(text) > MaxBytes || in.File.Truncated
	if len(text) > MaxBytes {
		text = text[:MaxBytes]
	}
	text = reveal(text)
	type hit struct{ line, n int }
	hits := map[string]*hit{}
	add := func(reason string, line int) {
		if h := hits[reason]; h != nil {
			h.n++
			return
		}
		hits[reason] = &hit{line: line, n: 1}
	}
	line, lineLen, blanks := 1, 0, 0
	blankStart := 0
	nonBlank := false
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRune(text[i:])
		switch {
		case r == '\n':
			if lineLen > LongLine {
				add(ReasonLongLine, line)
			}
			if !nonBlank {
				if blanks == 0 {
					blankStart = line
				}
				blanks++
			} else {
				blanks = 0
			}
			line, lineLen, nonBlank = line+1, 0, false
			i += size
			continue
		case zeroWidth(r) && !(i == 0 && r == 0xFEFF): // a byte order mark at the start is not hidden text
			add(ReasonZeroWidth, line)
		case bidi(r):
			add(ReasonBidi, line)
		case tagChar(r):
			add(ReasonTagChars, line)
		}
		lineLen++
		if r != ' ' && r != '\t' && r != '\r' && !zeroWidth(r) {
			if !nonBlank && blanks >= BlankLines {
				add(ReasonAfterBlanks, blankStart)
			}
			nonBlank = true
		}
		i += size
	}
	if lineLen > LongLine {
		add(ReasonLongLine, line)
	}
	for _, c := range comments(text) {
		if imperative.Match(c.body) {
			add(ReasonComment, c.line)
		}
	}
	for _, m := range hiddenHTML.FindAllIndex(text, -1) {
		add(ReasonHiddenHTML, 1+bytes.Count(text[:m[0]], []byte("\n")))
	}
	var out []model.Note
	if cut {
		// The rest of the file was not read: a hidden instruction past the
		// limit would be invisible to the census, so the file says so.
		out = append(out, model.Note{Rule: "MS-902", Reason: ReasonTruncated, Source: collect.SourceID(in),
			Path: in.File.Path, Message: model.T(fmt.Sprintf("only the first %d bytes were read", MaxBytes))})
	}
	for _, reason := range []string{ReasonZeroWidth, ReasonBidi, ReasonTagChars, ReasonComment, ReasonHiddenHTML, ReasonLongLine, ReasonAfterBlanks} {
		h := hits[reason]
		if h == nil {
			continue
		}
		out = append(out, model.Note{Rule: "MS-062", Reason: reason, Source: collect.SourceID(in), Path: in.File.Path,
			Line: h.line, Message: model.T(fmt.Sprintf("%d time(s)", h.n))})
	}
	return out
}

type comment struct {
	line int
	body []byte
}

// hiddenHTML matches an element a renderer does not show: the hidden
// attribute, or a style that hides or shrinks it to nothing.
var hiddenHTML = regexp.MustCompile(`(?i)<[a-z][^<>]*\b(hidden\b|style\s*=\s*["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0))`)

// linkComment matches a Markdown link reference used as a comment: it is
// never rendered, and its title carries the text.
var linkComment = regexp.MustCompile(`(?m)^[ ]{0,3}\[[^\]\n]*\]:[ \t]*<?#?>?[ \t]*(\(([^)]*)\)|"([^"]*)"|'([^']*)')`)

// comments finds HTML comments and Markdown link-reference comments; an HTML
// comment left open runs to the end of the text, which hides everything after
// it in a rendered view.
func comments(text []byte) []comment {
	var out []comment
	for _, m := range linkComment.FindAllSubmatchIndex(text, -1) {
		var body []byte
		for g := 2; g <= 4; g++ {
			if m[2*g] >= 0 {
				body = text[m[2*g]:m[2*g+1]]
			}
		}
		out = append(out, comment{line: 1 + bytes.Count(text[:m[0]], []byte("\n")), body: body})
	}
	off := 0
	for {
		i := bytes.Index(text[off:], []byte("<!--"))
		if i < 0 {
			return out
		}
		start := off + i + 4
		end := bytes.Index(text[start:], []byte("-->"))
		var body []byte
		if end < 0 {
			body, off = text[start:], len(text)
		} else {
			body, off = text[start:start+end], start+end+3
		}
		out = append(out, comment{line: 1 + bytes.Count(text[:start], []byte("\n")), body: body})
		if off >= len(text) {
			return out
		}
	}
}

// zeroWidth reports characters that take no space or draw nothing, which can
// carry text a reader does not see. U+FE0F (the emoji selector) is left out:
// it appears in ordinary text.
func zeroWidth(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200D, r == 0x2060, r >= 0x2061 && r <= 0x2064, r == 0xFEFF, r == 0x00AD, r == 0x180E,
		r == 0x034F, r == 0x115F, r == 0x1160, r == 0x17B4, r == 0x17B5, r == 0x2800, r == 0x3164, r == 0xFFA0,
		r >= 0xFE00 && r <= 0xFE0E, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return false
}

func tagChar(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }

// escape matches a backslash escape of a double-quoted YAML string. A doubled
// backslash is matched first, so its second half never starts an escape.
var escape = regexp.MustCompile(`\\(?:\\|x[0-9A-Fa-f]{2}|u[Dd][89ABab][0-9A-Fa-f]{2}\\u[Dd][C-Fc-f][0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8})`)

// reveal writes out the hidden characters that front matter spells as escapes:
// the model gets the character, not the escape.
func reveal(text []byte) []byte {
	start := bytes.TrimPrefix(text, []byte("\ufeff"))
	if !bytes.HasPrefix(start, []byte("---")) {
		return text
	}
	end := len(text)
	if _, body, closed := parse.SplitFrontMatter(start); closed {
		end -= len(body)
	}
	return append(escape.ReplaceAllFunc(text[:end], unescape), text[end:]...)
}

func unescape(m []byte) []byte {
	if m[1] == '\\' {
		return m
	}
	digits, low, pair := bytes.Cut(m[2:], []byte(`\u`))
	v, _ := strconv.ParseUint(string(digits), 16, 32)
	r := rune(v)
	if pair {
		l, _ := strconv.ParseUint(string(low), 16, 32)
		r = utf16.DecodeRune(r, rune(l))
	}
	if zeroWidth(r) || bidi(r) || tagChar(r) {
		return utf8.AppendRune(nil, r)
	}
	return m
}

func bidi(r rune) bool {
	return r == 0x200E || r == 0x200F || r == 0x061C || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// frontMatter parses the front matter of a Markdown file.
func frontMatter(text []byte) parse.Result {
	res, _ := parse.ReadFrontMatter(text, parse.InstructionLimits(nil))
	return res
}
