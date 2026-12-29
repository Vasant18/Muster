package lowcode

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
)

var (
	now   = time.Date(2027, 1, 20, 12, 0, 0, 0, time.UTC)
	older = now.Add(-48 * time.Hour)
)

func cat(t testing.TB) *catalog.Catalog {
	t.Helper()
	c, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

var testKey = func() redact.Key {
	k, err := redact.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		panic(err)
	}
	return k
}()

func opts(platform, account string) Options {
	return Options{Tenant: "acme", Platform: platform, Account: account, Now: now, Key: testKey}
}

func js(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func rd0(t testing.TB, o Options, files ...File) (*Import, []string) {
	t.Helper()
	imp, notices, err := Read(files, o)
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	return imp, notices
}

func refusedWith(t testing.TB, err error, want string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || !errors.Is(err, ErrRefused) {
		t.Fatalf("want a refusal containing %q, got %v", want, err)
	}
	if !strings.Contains(re.Reason, want) {
		t.Fatalf("refusal %q does not contain %q", re.Reason, want)
	}
}

// stored returns the bytes the store would hold, uncompressed.
func stored(t testing.TB, imp *Import) string {
	t.Helper()
	eng, err := redact.Default()
	if err != nil {
		t.Fatal(err)
	}
	gz, _, err := Encode(imp, eng, testKey)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	return string(b)
}

type m = map[string]any

func nodeOf(name, typ string, params m) m {
	n := m{"id": "id-" + name, "name": name, "type": typ, "typeVersion": 1, "position": []int{0, 0}}
	if params != nil {
		n["parameters"] = params
	}
	return n
}

func wfOf(id, name string, active bool, nodes ...m) m {
	ns := make([]any, len(nodes))
	for i, n := range nodes {
		ns[i] = n
	}
	return m{"id": id, "name": name, "active": active, "nodes": ns, "connections": m{}}
}

func tool(from, to string) m {
	return m{from: m{"ai_tool": []any{[]any{m{"node": to, "type": "ai_tool", "index": 0}}}}}
}

func n8nFile(wfs ...m) File {
	l := make([]any, len(wfs))
	for i, w := range wfs {
		l[i] = w
	}
	return File{Name: "n8n-workflows.json", Kind: N8nWorkflows, Data: js(l), ModTime: older}
}

func n8nRead(t testing.TB, wfs ...m) *Import {
	t.Helper()
	imp, _ := rd0(t, opts(N8n, "main"), n8nFile(wfs...))
	return imp
}

const (
	typWebhook  = "n8n-nodes-base.webhook"
	typAgent    = "@n8n/n8n-nodes-langchain.agent"
	typGmail    = "n8n-nodes-base.gmail"
	typCode     = "@n8n/n8n-nodes-langchain.toolCode"
	typCodeMain = "n8n-nodes-base.code"
	typN8n      = "n8n-nodes-base.n8n"
	typCall     = "@n8n/n8n-nodes-langchain.toolWorkflow"
	typMCP      = "@n8n/n8n-nodes-langchain.mcpClientTool"
	typMCPTrig  = "@n8n/n8n-nodes-langchain.mcpTrigger"
	typHTTP     = "n8n-nodes-base.httpRequest"
)

func trig(imp *Import, agent string) *Trigger {
	for i := range imp.Rows.Triggers {
		if imp.Rows.Triggers[i].Agent == agent {
			return &imp.Rows.Triggers[i]
		}
	}
	return nil
}
