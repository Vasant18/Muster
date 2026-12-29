package catalog

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/schemacheck"
)

func TestCloudCatalogFollowsItsSchema(t *testing.T) {
	sb, err := os.ReadFile("../../docs/architecture/formats/cloud-catalog.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	s, err := schemacheck.Compile(sb)
	if err != nil {
		t.Fatal(err)
	}
	b, err := data.ReadFile("data/cloud-permissions.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(b); err != nil {
		t.Fatal(err)
	}
	c := mustBuiltin(t)
	if len(c.CloudPermissions) < 80 || len(c.CloudSignals) < 10 {
		t.Fatalf("cloud catalogue too small: %d permissions, %d signals", len(c.CloudPermissions), len(c.CloudSignals))
	}
	for _, p := range c.CloudPermissions {
		if !strings.HasPrefix(p.Source, "https://") {
			t.Errorf("%s %s has no vendor page", p.Provider, p.Action)
		}
	}
}

func TestCloudLookup(t *testing.T) {
	c := mustBuiltin(t)
	cases := []struct {
		name, provider, action string
		known, unknown         bool
		admin, secrets         bool
		classes                []model.Class
	}{
		{"aws exact", "aws", "s3:GetObject", true, false, false, false, []model.Class{model.ReadPrivateData}},
		{"aws names compare without case", "aws", "S3:getobject", true, false, false, false, []model.Class{model.ReadPrivateData}},
		{"aws prefix wildcard covers its entries", "aws", "s3:Get*", true, false, false, false, []model.Class{model.ReadPrivateData}},
		{"aws service wildcard is also unknown", "aws", "s3:*", true, true, false, false,
			[]model.Class{model.ReadPrivateData, model.WriteData}},
		{"aws all actions covers every entry", "aws", "*", true, false, true, true,
			[]model.Class{model.CommunicateOut, model.ReadPrivateData, model.WriteData, model.ExecuteCode, model.ManageIdentity}},
		{"aws iam wildcard is administrator", "aws", "iam:*", true, false, true, false, []model.Class{model.ManageIdentity, model.WriteData}},
		{"aws secret read", "aws", "secretsmanager:GetSecretValue", true, false, false, true, []model.Class{model.ReadPrivateData}},
		{"aws secret wildcard", "aws", "secretsmanager:Get*", true, false, false, true, []model.Class{model.ReadPrivateData}},
		{"aws no class is known", "aws", "bedrock:InvokeModel", true, false, false, false, nil},
		{"aws unlisted action", "aws", "ec2:RunInstances", false, true, false, false, nil},
		{"aws wildcard with no entry", "aws", "ec2:Describe*", false, true, false, false, nil},
		{"azure role", "azure", "Key Vault Secrets User", true, false, false, true, []model.Class{model.ReadPrivateData}},
		{"azure role without class", "azure", "Key Vault Reader", true, false, false, false, nil},
		{"azure owner", "azure", "Owner", true, false, true, false, []model.Class{model.ManageIdentity, model.WriteData}},
		{"azure unlisted role", "azure", "Some Custom Role", false, true, false, false, nil},
		{"gcp owner", "gcp", "roles/owner", true, false, true, false, []model.Class{model.ManageIdentity, model.WriteData}},
		{"gcp viewer", "gcp", "roles/viewer", true, false, false, false, nil},
		{"gcp unlisted role", "gcp", "roles/run.admin", false, true, false, false, nil},
		{"k8s everything", "kubernetes", "* *", true, false, true, false, []model.Class{model.ManageIdentity, model.WriteData}},
		{"k8s list secrets", "kubernetes", "list secrets", true, false, false, true, []model.Class{model.ReadPrivateData}},
		{"k8s all verbs on secrets", "kubernetes", "* secrets", true, false, false, true, []model.Class{model.ReadPrivateData, model.WriteData}},
		{"k8s create pods", "kubernetes", "create pods", true, false, false, false, []model.Class{model.ExecuteCode}},
		{"k8s write falls back to write-data", "kubernetes", "update services", true, false, false, false, []model.Class{model.WriteData}},
		{"k8s escalate on roles", "kubernetes", "escalate clusterroles", true, false, true, false, []model.Class{model.ManageIdentity, model.WriteData}},
		{"k8s plain read has no entry", "kubernetes", "get services", false, true, false, false, nil},
		{"k8s privileged", "kubernetes", "pod.privileged", true, false, true, false, []model.Class{model.ExecuteCode, model.ManageIdentity, model.WriteData}},
	}
	for _, tc := range cases {
		g := c.CloudLookup(tc.provider, tc.action)
		classes := slices.Clone(g.Classes)
		slices.Sort(classes)
		want := slices.Clone(tc.classes)
		slices.Sort(want)
		if g.Known != tc.known || g.Unknown != tc.unknown || g.Admin != tc.admin || g.Secrets != tc.secrets || !slices.Equal(classes, want) {
			t.Errorf("%s: %+v", tc.name, g)
		}
	}
	if g := c.CloudLookup("aws", "s3:GetObject"); len(g.Classes) != 1 {
		t.Error("lookup shared its class list")
	}
}

func TestCloudSignals(t *testing.T) {
	c := mustBuiltin(t)
	got := c.CloudSignalsIn([]string{"python", "LangGraph"}, []string{"CREWAI_STORAGE_DIR", "PATH"})
	if !slices.Contains(got, "word:langchain") || !slices.Contains(got, "env:crewai") || len(got) != 2 {
		t.Errorf("signals %v", got)
	}
	if got := c.CloudSignalsIn([]string{"nginx"}, []string{"OPENAI_API_KEY"}); len(got) != 0 {
		t.Errorf("a model key alone matched: %v", got)
	}
}

func TestCloudImagesMatchInEveryForm(t *testing.T) {
	c := mustBuiltin(t)
	for _, ref := range []string{"n8nio/n8n", "n8nio/n8n:1.80.0", "docker.io/n8nio/n8n@sha256:" + strings.Repeat("a", 64),
		"index.docker.io/n8nio/n8n:latest", "N8NIO/N8N:latest"} {
		if i, ok := c.MatchImage(ref); !ok || i.Tool != "n8n" || i.Kind != model.WorkflowAgent {
			t.Errorf("%q: %+v %v", ref, i, ok)
		}
	}
	for _, ref := range []string{"langflowai/langflow:1.2", "ghcr.io/openhands/agent-canvas", "significantgravitas/autogpt", "letta/letta:latest"} {
		if _, ok := c.MatchImage(ref); !ok {
			t.Errorf("%q not matched", ref)
		}
	}
	if _, ok := c.MatchImage("registry.example/n8nio/n8n"); ok {
		t.Error("another registry's image matched")
	}
}

func TestParseCloudRefusals(t *testing.T) {
	entry := `{"provider":"aws","action":"S3:getobject","classes":[],"admin":false,"secrets":false,"source":"https://example.com/x"}`
	good := `{"schema":"muster.cloud-catalog/1.0","permissions":[{"provider":"aws","action":"s3:GetObject","classes":["read-private-data"],"admin":false,"secrets":false,"source":"https://example.com/x"}],"signals":[]}`
	if _, err := ParseCloud([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"provider":  strings.Replace(good, `"aws"`, `"oracle"`, 1),
		"class":     strings.Replace(good, `read-private-data`, `read-all`, 1),
		"no source": strings.Replace(good, `https://example.com/x`, `example.com`, 1),
		"duplicate": strings.Replace(good, `"permissions":[`, `"permissions":[`+entry+`,`, 1),
		"schema":    strings.Replace(good, `/1.0`, `/2.0`, 1),
	} {
		if _, err := ParseCloud([]byte(bad)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
