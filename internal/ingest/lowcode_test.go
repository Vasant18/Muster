package ingest_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/ingest"
	"github.com/Vasant18/muster/internal/lowcode"
	"github.com/Vasant18/muster/internal/redact"
)

func lowcodeImport(t *testing.T, tn, body string, partial bool) ingest.LowCodeImport {
	t.Helper()
	key, err := redact.NewKey(bytes.Repeat([]byte{5}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if partial {
		body = `{"data":` + body + `,"nextCursor":"next"}`
	}
	imp, _, err := lowcode.Read([]lowcode.File{{Name: "wf.json", Kind: lowcode.N8nWorkflows, Data: []byte(body), ModTime: at}},
		lowcode.Options{Tenant: tn, Platform: "n8n", Account: "auto", Now: at, Key: key, Partial: partial})
	if err != nil {
		t.Fatal(err)
	}
	return ingest.LowCodeImport{Name: "x.json.gz", SHA256: strings.Repeat("a", 64), Imp: imp}
}

const lowcodeOne = `[{"id":"wf-1","name":"Intake","active":true,"nodes":[{"id":"a","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent","typeVersion":1}],"connections":{}}]`

func lowcodeOpt(t *testing.T, tn string) ingest.Options {
	t.Helper()
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	return ingest.Options{Tenant: tn, Catalog: cat}
}

func TestLowcodeImportForAnotherTenantRefused(t *testing.T) {
	_, err := ingest.LowCode(lowcodeOpt(t, "other"), lowcodeImport(t, tenant, lowcodeOne, false), nil)
	if !errors.Is(err, ingest.ErrRefused) {
		t.Fatalf("err %v", err)
	}
}

func TestLowcodePartialWithoutEarlierCompleteSaysSo(t *testing.T) {
	b, err := ingest.LowCode(lowcodeOpt(t, tenant), lowcodeImport(t, tenant, lowcodeOne, true), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.LowCode != "n8n:auto" || b.Host != "" {
		t.Fatalf("bundle %+v", b)
	}
	found := false
	for _, n := range b.Notices {
		if n.Reason == census.NoticeLowCodePartial && strings.Contains(n.Message, "nothing was carried over") {
			found = true
		}
	}
	if !found {
		t.Errorf("notices %+v", b.Notices)
	}
}

func TestLowcodePartialCarriesWhatAnEarlierCompleteImportHad(t *testing.T) {
	two := `[{"id":"wf-1","name":"Intake","active":true,"nodes":[{"id":"a","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent","typeVersion":1}],"connections":{}},` +
		`{"id":"wf-2","name":"Billing","active":true,"nodes":[{"id":"a","name":"Agent","type":"@n8n/n8n-nodes-langchain.agent","typeVersion":1}],"connections":{}}]`
	full := lowcodeImport(t, tenant, two, false)
	part := lowcodeImport(t, tenant, lowcodeOne, true)
	without, err := ingest.LowCode(lowcodeOpt(t, tenant), part, nil)
	if err != nil {
		t.Fatal(err)
	}
	with, err := ingest.LowCode(lowcodeOpt(t, tenant), part, &full)
	if err != nil {
		t.Fatal(err)
	}
	if len(with.Records) <= len(without.Records) {
		t.Errorf("nothing was carried: %d records, %d without", len(with.Records), len(without.Records))
	}
}
