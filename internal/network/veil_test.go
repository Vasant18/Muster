package network

import (
	"fmt"
	"strings"
	"testing"
)

func veilLineJSON(action string, h, m, s int, extra string) string {
	ms := time2027(h, m, s).UnixMilli()
	return fmt.Sprintf(`{"ts_ms":%d,"action":%q%s}`, ms, action, extra) + "\n"
}

func TestVeilAuditFieldsRead(t *testing.T) {
	content := veilLineJSON("forwarded", 10, 0, 0, `,"format":"anthropic","model":"claude-sonnet-4-5","agent":"Ci-Bot","findings":[{"kind":"email","count":2},{"kind":"AWS_KEY","count":1}]`) +
		veilLineJSON("redacted", 10, 0, 1, `,"format":"anthropic","model":"claude-sonnet-4-5","agent":"ci-bot","findings":[{"kind":"email","count":1}]`) +
		veilLineJSON("refused", 10, 0, 2, `,"kind":"mcp","server":"github","agent":"ci-bot"`) +
		veilLineJSON("would_refuse", 10, 0, 3, `,"format":"openai","model":"gpt-x","agent":"ci-bot"`) +
		veilLineJSON("forwarded", 10, 0, 4, `,"agent":"\u001b[31mbad"`)
	imp, _ := mustRead(t, []File{textFile(VeilAudit, content)}, opts(t, "veil:ci-runners"))
	if len(imp.Clients) != 1 || imp.Clients[0].Key != "plane:ci-runners" {
		t.Fatalf("clients %+v", imp.Clients)
	}
	byAgent := map[string]Governed{}
	for _, g := range imp.Governed {
		byAgent[g.Agent] = g
	}
	g := byAgent["ci-bot"]
	if g.Calls != 4 || g.Refused != 1 || g.Redacted != 1 || g.MonitorOnly != 1 {
		t.Errorf("counts %+v", g)
	}
	if strings.Join(g.Formats, ",") != "anthropic,openai" || strings.Join(g.Models, ",") != "claude-sonnet-4-5,gpt-x" || strings.Join(g.Servers, ",") != "github" {
		t.Errorf("formats %v models %v servers %v", g.Formats, g.Models, g.Servers)
	}
	if len(g.FindingKinds) != 2 || g.FindingKinds[0] != (FindingKind{"aws_key", 1}) || g.FindingKinds[1] != (FindingKind{"email", 3}) {
		t.Errorf("findings %+v", g.FindingKinds)
	}
	if _, ok := byAgent[""]; !ok {
		t.Error("an agent name with an escape is dropped to empty, and its call still counts")
	}
	if len(imp.RulesNotEvaluated) != 1 || imp.RulesNotEvaluated[0].Rule != "MS-040" {
		t.Errorf("rules not evaluated %+v", imp.RulesNotEvaluated)
	}
	if imp.AIDomainsVersion != "" {
		t.Error("a VEIL audit uses no domain list")
	}
}

func TestVeilAuditNeverReadsPathsOrArgs(t *testing.T) {
	canary := "CANARY" + "-9f3a"
	content := veilLineJSON("forwarded", 10, 0, 0, fmt.Sprintf(`,"key":"%s","path":"/v1/%s","args":{"x":"%s"},"note":"%s","rule":"%s","decided_by":"%s"`, canary, canary, canary, canary, canary, canary))
	imp, _ := mustRead(t, []File{textFile(VeilAudit, content)}, opts(t, "veil:ci"))
	b, _ := marshal(imp)
	if strings.Contains(string(b), canary) {
		t.Errorf("a canary from a field that is not read is in the import: %s", b)
	}
	un := strings.Join(imp.Files[0].UnreadFields, " ")
	for _, n := range []string{"key", "path", "args", "note", "rule", "decided_by"} {
		if !strings.Contains(un, n) {
			t.Errorf("%s is not listed as unread: %v", n, imp.Files[0].UnreadFields)
		}
	}
}

func TestVeilAuditDroppedLinesPartial(t *testing.T) {
	o := opts(t, "veil:ci")
	dropped := veilLineJSON("forwarded", 10, 0, 0, `,"audit_dropped":3`)
	refusedWith(t, []File{textFile(VeilAudit, dropped)}, o, CodePartial)
	o.Partial = true
	imp, _ := mustRead(t, []File{textFile(VeilAudit, dropped)}, o)
	if !slicesContains(imp.PartialReasons, PartialVeilDropped) {
		t.Errorf("%v", imp.PartialReasons)
	}
	for _, n := range []int{VeilDefaultLimit, VeilMaxLimit} {
		var b strings.Builder
		for i := range n {
			b.WriteString(veilLineJSON("forwarded", 10, i/60%60, i%60, ""))
		}
		o.Partial = false
		refusedWith(t, []File{textFile(VeilAudit, b.String())}, o, CodePartial)
	}
	var b strings.Builder
	for i := range VeilDefaultLimit + 1 {
		b.WriteString(veilLineJSON("forwarded", 10, i/60%60, i%60, ""))
	}
	if _, err := tryVeil(b.String(), o); err != nil {
		t.Errorf("1,001 lines are not a sign of a limit: %v", err)
	}
}

func tryVeil(s string, o Options) (*Import, error) {
	imp, _, err := Read([]File{textFile(VeilAudit, s)}, o)
	return imp, err
}

func TestVeilAuditMonitorModeNotCounted(t *testing.T) {
	content := veilLineJSON("would_refuse", 10, 0, 0, "") + veilLineJSON("would_redact", 10, 0, 1, "") + veilLineJSON("forwarded", 10, 0, 2, "")
	imp, _ := mustRead(t, []File{textFile(VeilAudit, content)}, opts(t, "veil:ci"))
	g := imp.Governed[0]
	if g.Calls != 3 || g.MonitorOnly != 2 || g.Refused != 0 || g.Redacted != 0 {
		t.Errorf("%+v", g)
	}
}

func TestVeilAuditBadLinesDropped(t *testing.T) {
	ok := veilLineJSON("forwarded", 10, 0, 0, "")
	content := ok + ok + ok + "not json\n[1,2]\n" + `{"action":"forwarded"}` + "\n" + `{"ts_ms":1,"action":"x"}` + "\n" + `{"ts_ms":` + fmt.Sprint(time2027(10, 0, 0).UnixMilli()) + "}\n"
	imp, _ := mustRead(t, []File{textFile(VeilAudit, content)}, opts(t, "veil:ci"))
	d := imp.Files[0].Dropped
	if d[DropBadJSON] != 3 || d[DropBadTime] != 2 {
		t.Errorf("dropped %v", d)
	}
	refusedWith(t, []File{textFile(VeilAudit, "plain text\nmore text\n")}, opts(t, "veil:ci"), CodeWrongKind)
}
