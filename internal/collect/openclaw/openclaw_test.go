package openclaw_test

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/collect/openclaw"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

const fixtureDir = "../../../testdata/fixtures/openclaw/2026.x"

func fixture(t *testing.T, name string) collect.Result {
	t.Helper()
	ins := collecttest.Fixture(t, fixtureDir, nil)
	return collectOne(t, collecttest.Of(t, fixtureDir, ins, name))
}

func collectOne(t *testing.T, in collect.Input) collect.Result {
	t.Helper()
	res := collect.Run(openclaw.Collector{}, in)
	collecttest.Check(t, res.Records, res.Notes)
	return res
}

func config(t *testing.T, body string) collect.Result {
	t.Helper()
	return collectOne(t, collecttest.Input(t, collecttest.Spec{Path: "/Users/fixture/.openclaw/openclaw.json",
		Kind: openclaw.KindConfig, Scope: "user", User: "fixture"}, []byte(body)))
}

func agent(t *testing.T, res collect.Result) *model.Agent {
	t.Helper()
	as := collecttest.Kinds[*model.Agent](res.Records)
	if len(as) != 1 {
		t.Fatalf("%d agents", len(as))
	}
	return as[0]
}

func modes(t *testing.T, res collect.Result) map[string]string {
	t.Helper()
	out := map[string]string{}
	for k, v := range agent(t, res).Modes {
		out[k] = v.Raw()
	}
	return out
}

func creds(res collect.Result) map[string]*model.Credential {
	out := map[string]*model.Credential{}
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		out[c.Evidence[0].Pointer.Raw()] = c
	}
	return out
}

func notes(res collect.Result, reason string) []model.Note {
	var out []model.Note
	for _, n := range res.Notes {
		if n.Reason == reason {
			out = append(out, n)
		}
	}
	return out
}

func noteAt(res collect.Result, reason, ptr string) bool {
	return slices.ContainsFunc(notes(res, reason), func(n model.Note) bool { return n.Pointer.Raw() == ptr })
}

func says(res collect.Result, text string) bool {
	return slices.ContainsFunc(res.Notes, func(n model.Note) bool { return strings.Contains(n.Message.Raw(), text) })
}

// channelCaps lists "name:class" for each capability the file gives.
func channelCaps(res collect.Result) []string {
	var out []string
	for _, c := range collecttest.Kinds[*model.Capability](res.Records) {
		if c.Autonomy != model.Autonomous || c.Reach != model.ReachInternet {
			out = append(out, "bad:"+string(c.Class))
		}
		p := c.Evidence[0].Pointer.Raw()
		out = append(out, p[strings.LastIndexByte(p, '/')+1:]+":"+string(c.Class))
	}
	slices.Sort(out)
	return out
}

func TestClaims(t *testing.T) {
	for kind, want := range map[string]bool{openclaw.KindConfig: true, openclaw.KindSkill: true,
		"openclaw/instructions": false, "codex/skill": false, "": false} {
		if got := (openclaw.Collector{}).Claims(collect.File{Kind: kind}); got != want {
			t.Errorf("%s claimed %v", kind, got)
		}
	}
}

func TestAgent(t *testing.T) {
	a := agent(t, fixture(t, "exposed-config.json5"))
	if a.Tool != "openclaw" || a.AgentKind != model.LocalAssistant {
		t.Errorf("agent %s %s", a.Tool, a.AgentKind)
	}
}

func TestGatewayOfTheFixtures(t *testing.T) {
	exposed := modes(t, fixture(t, "exposed-config.json5"))
	if exposed["user.gateway_bind"] != "0.0.0.0:18789" || exposed["user.gateway_auth"] != "present" {
		t.Errorf("exposed modes %v", exposed)
	}
	local := modes(t, fixture(t, "loopback-config.json5"))
	if local["user.gateway_bind"] != "127.0.0.1:18789" || local["user.gateway_auth"] != "present" {
		t.Errorf("loopback modes %v", local)
	}
}

func TestGatewayReadings(t *testing.T) {
	for _, tc := range []struct{ body, bind, auth, note string }{
		{`{gateway:{bind:"loopback"}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"lan",port:18789,auth:{token:"env:GW"}}}`, "0.0.0.0:18789", "present", ""},
		{`{gateway:{bind:"tailnet"}}`, "tailnet", "absent", ""},
		{`{gateway:{bind:"auto",port:1}}`, "auto:1", "absent", ""},
		{`{gateway:{bind:"custom",customBindHost:"10.0.0.5",port:1}}`, "10.0.0.5:1", "absent", ""},
		{`{gateway:{bind:"custom"}}`, "unknown", "absent", ""},
		{`{gateway:{bind:"::",port:1}}`, "[::]:1", "absent", ""},
		{`{gateway:{bind:"[::1]",port:1}}`, "[::1]:1", "absent", ""},
		{`{gateway:{bind:"0.0.0.0:9000",port:1}}`, "0.0.0.0:9000", "absent", ""},
		{`{gateway:{bind:"localhost",port:7}}`, "localhost:7", "absent", ""},
		{`{gateway:{}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{port:5}}`, "127.0.0.1:5", "absent", ""},
		{`{gateway:{bind:5}}`, "unknown", "absent", "/gateway/bind"},
		{`{gateway:{bind:["lan"]}}`, "unknown", "absent", "/gateway/bind"},
		{`{gateway:{bind:"loopback",port:"x"}}`, "127.0.0.1", "absent", "/gateway/port"},
		{`{gateway:{bind:"loopback",port:99999}}`, "127.0.0.1", "absent", "/gateway/port"},
		{`{gateway:"lan"}`, "unknown", "absent", "/gateway"},
		{`{gateway:[1]}`, "unknown", "absent", "/gateway"},
		{`{gateway:{bind:"loopback",auth:{mode:"none",token:"env:GW"}}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:{mode:"off",password:"env:GW"}}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:{password:"env:GW"}}}`, "127.0.0.1", "present", ""},
		{`{gateway:{bind:"loopback",auth:{mode:"token",token:""}}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:""}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:"  "}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"localhost",bind:"10.0.0.1"}}`, "10.0.0.1", "absent", ""},
		{`{gateway:{bind:"api.localhost",bind:"10.0.0.1"}}`, "10.0.0.1", "absent", ""},
		{`{gateway:{bind:"10.0.0.1",bind:"localhost"}}`, "10.0.0.1", "absent", ""},
		{`{gateway:{bind:"localhost"},gateway:{bind:"lan"}}`, "0.0.0.0", "absent", ""},
		{`{gateway:{bind:"127.0.0.1",port:80},gateway:{bind:"[::1]",port:80}}`, "127.0.0.1:80", "absent", ""},
		{`{gateway:{bind:"loopback",auth:{mode:"token"}}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:{}}}`, "127.0.0.1", "absent", ""},
		{`{gateway:{bind:"loopback",auth:"env:GW"}}`, "127.0.0.1", "present", ""},
		{`{gateway:{bind:"loopback",auth:3}}`, "127.0.0.1", "absent", "/gateway/auth"},
		{`{gateway:{bind:"loopback",auth:{token:4}}}`, "127.0.0.1", "present", ""},
		{`{gateway:{bind:"loopback",auth:{token:["x"]}}}`, "127.0.0.1", "absent", "/gateway/auth/token"},
		{`{gateway:{bind:"loopback",auth:{token:"env:GW"}},gateway:{bind:"lan"}}`, "0.0.0.0", "absent", ""},
		{`{gateway:{bind:"lan"},gateway:{bind:"loopback",auth:{token:"env:GW"}}}`, "0.0.0.0", "absent", ""},
		{`{gateway:{bind:"loopback",bind:"lan"}}`, "0.0.0.0", "absent", ""},
	} {
		res := config(t, tc.body)
		m := modes(t, res)
		if m["user.gateway_bind"] != tc.bind || m["user.gateway_auth"] != tc.auth {
			t.Errorf("%s: bind %q auth %q, want %q %q", tc.body, m["user.gateway_bind"], m["user.gateway_auth"], tc.bind, tc.auth)
		}
		if tc.note != "" && !noteAt(res, collect.ReasonShape, tc.note) && !noteAt(res, collect.ReasonUnknownValue, tc.note) {
			t.Errorf("%s: no note at %s: %+v", tc.body, tc.note, res.Notes)
		}
	}
}

func TestNoGatewaySection(t *testing.T) {
	for _, body := range []string{`{}`, `{gateway:null}`, `{channels:{}}`} {
		res := config(t, body)
		m := modes(t, res)
		if _, ok := m["user.gateway_bind"]; ok {
			t.Errorf("%s: modes %v", body, m)
		}
		if !says(res, "gateway") {
			t.Errorf("%s: the missing section is not said", body)
		}
	}
}

func TestChannels(t *testing.T) {
	res := fixture(t, "exposed-config.json5")
	want := []string{"discord:communicate-out", "discord:ingest-untrusted", "telegram:communicate-out",
		"telegram:ingest-untrusted", "whatsapp:communicate-out", "whatsapp:ingest-untrusted"}
	if got := channelCaps(res); !slices.Equal(got, want) {
		t.Errorf("capabilities %v, want %v", got, want)
	}
	cs := collecttest.Kinds[*model.Capability](res.Records)
	ctxs := collecttest.Kinds[*model.Context](res.Records)
	if len(ctxs) != 1 || cs[0].Context != ctxs[0].ID {
		t.Errorf("capabilities are not in the user context")
	}
}

func TestChannelsOfAnyKindStillCount(t *testing.T) {
	for body, want := range map[string][]string{
		`{channels:{telegram:"yes"}}`:                        {"telegram:communicate-out", "telegram:ingest-untrusted"},
		`{channels:{telegram:true}}`:                         {"telegram:communicate-out", "telegram:ingest-untrusted"},
		`{channels:{telegram:{enabled:"no"}}}`:               {"telegram:communicate-out", "telegram:ingest-untrusted"},
		`{channels:{telegram:{enabled:false}}}`:              nil,
		`{channels:{telegram:{enabled:false,enabled:true}}}`: {"telegram:communicate-out", "telegram:ingest-untrusted"},
		`{channels:{telegram:null}}`:                         nil,
		`{channels:{defaults:{}}}`:                           nil,
	} {
		if got := channelCaps(config(t, body)); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", body, got, want)
		}
	}
	for body, ptr := range map[string]string{
		`{channels:[1]}`:                       "/channels",
		`{channels:{telegram:"yes"}}`:          "/channels/telegram",
		`{channels:{telegram:{enabled:"no"}}}`: "/channels/telegram/enabled",
	} {
		if res := config(t, body); !noteAt(res, collect.ReasonShape, ptr) {
			t.Errorf("%s: no shape note at %s", body, ptr)
		}
	}
}

func TestManyChannelsAreCounted(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{channels:{`)
	for i := 0; i < 600; i++ {
		b.WriteString("c" + strconv.Itoa(i) + ":{},")
	}
	b.WriteString(`}}`)
	res := config(t, b.String())
	if n := len(collecttest.Kinds[*model.Capability](res.Records)); n >= 600*2 {
		t.Errorf("%d capabilities", n)
	}
	if !says(res, "channels past the limit") {
		t.Errorf("notes %+v", res.Notes)
	}
	if got := channelCaps(res); !slices.Contains(got, "c0:ingest-untrusted") {
		t.Errorf("the first channel is missing: %v", got[:2])
	}
}

func TestCredentials(t *testing.T) {
	got := creds(fixture(t, "exposed-config.json5"))
	for ptr, place := range map[string]model.Place{
		"/gateway/auth/token":                           model.PlaceConfigLiteral,
		"/models/providers/anthropic/apiKey":            model.PlaceConfigLiteral,
		"/models/providers/openai/apiKey":               model.PlaceEnvReference,
		"/models/providers/local/apiKey":                model.PlaceEnvReference,
		"/channels/telegram/botToken":                   model.PlaceConfigLiteral,
		"/channels/discord/token":                       model.PlaceEnvReference,
		"/channels/slack/botToken":                      model.PlaceConfigLiteral,
		"/skills/entries/release-notes/apiKey":          model.PlaceConfigLiteral,
		"/skills/entries/release-notes/env/NOTES_TOKEN": model.PlaceEnvLiteral,
		"/env/vars/GROQ_API_KEY":                        model.PlaceEnvLiteral,
	} {
		c := got[ptr]
		if c == nil {
			t.Errorf("no credential at %s", ptr)
		} else if c.Place != place {
			t.Errorf("%s is %s, want %s", ptr, c.Place, place)
		}
	}
	for _, ptr := range []string{"/skills/entries/release-notes/env/REGION", "/models/providers/anthropic/baseUrl", "/gateway/port"} {
		if _, ok := got[ptr]; ok {
			t.Errorf("%s is not a credential", ptr)
		}
	}
	for ptr, c := range got {
		if c.Place.Literal() && c.Fingerprint == "" {
			t.Errorf("%s: a literal with no fingerprint", ptr)
		}
	}
}

func TestEachSecretIsOneCredential(t *testing.T) {
	res := fixture(t, "exposed-config.json5")
	seen := map[string]int{}
	for _, c := range collecttest.Kinds[*model.Credential](res.Records) {
		seen[c.Evidence[0].Pointer.Raw()]++
	}
	for ptr, n := range seen {
		if n != 1 {
			t.Errorf("%s: %d credentials", ptr, n)
		}
	}
}

func TestSecretsOfNumbersAndLists(t *testing.T) {
	res := config(t, `{channels:{telegram:{botToken:12345678,allowFrom:["1"]},x:{tokens:["MUSTER-REDACTED-l16-0123456789ab","env:Y_TOKEN"]}}}`)
	got := creds(res)
	if c := got["/channels/telegram/botToken"]; c == nil || !c.Place.Literal() {
		t.Errorf("a number under a secret key: %+v", c)
	}
	if c := got["/channels/x/tokens/0"]; c == nil || !c.Place.Literal() {
		t.Errorf("a list of tokens: %+v", c)
	}
	if c := got["/channels/x/tokens/1"]; c == nil || c.Place != model.PlaceEnvReference {
		t.Errorf("a reference in a list: %+v", c)
	}
	if _, ok := got["/channels/telegram/allowFrom/0"]; ok {
		t.Error("an allow list is not a secret")
	}
}

func TestSecretAsMapKey(t *testing.T) {
	ph := "MUSTER-REDACTED-l32-0123456789ab"
	res := config(t, `{channels:{"`+ph+`":{}},other:{"`+ph+`":1}}`)
	n := 0
	for _, c := range creds(res) {
		if c.Place == model.PlaceConfigLiteral {
			n++
		}
	}
	if n < 2 {
		t.Errorf("%d literal credentials for two secret keys", n)
	}
}

func TestSecretInUnknownPlace(t *testing.T) {
	res := config(t, `{anything:{here:"MUSTER-REDACTED-l16-0123456789ab"}}`)
	if c := creds(res)["/anything/here"]; c == nil || c.Place != model.PlaceConfigLiteral {
		t.Errorf("credential %+v", c)
	}
}

func TestExtraSkillDirectoriesAreCounted(t *testing.T) {
	res := fixture(t, "exposed-config.json5")
	if !says(res, "2 extra skill directories") {
		t.Errorf("notes %+v", res.Notes)
	}
	for body, ptr := range map[string]string{
		`{skills:{load:{extraDirs:"x"}}}`: "/skills/load/extraDirs",
		`{skills:{load:{extraDirs:[1]}}}`: "/skills/load/extraDirs/0",
		`{skills:{load:"x"}}`:             "/skills/load",
		`{skills:[]}`:                     "/skills",
	} {
		if res := config(t, body); !noteAt(res, collect.ReasonShape, ptr) {
			t.Errorf("%s: no shape note at %s: %+v", body, ptr, res.Notes)
		}
	}
}

func TestInstallPolicy(t *testing.T) {
	if got := modes(t, fixture(t, "exposed-config.json5"))["user.install_policy"]; got != "allowlist" {
		t.Errorf("install policy %q", got)
	}
	res := config(t, `{security:{installPolicy:3}}`)
	if _, ok := modes(t, res)["user.install_policy"]; ok || !noteAt(res, collect.ReasonShape, "/security/installPolicy") {
		t.Errorf("modes %v notes %+v", modes(t, res), res.Notes)
	}
	if res := config(t, `{security:"strict"}`); !noteAt(res, collect.ReasonShape, "/security") {
		t.Error("a security section of the wrong kind is not noted")
	}
}

func TestUnknownKeysAreNamedNotCopied(t *testing.T) {
	var keys []string
	for _, n := range notes(fixture(t, "exposed-config.json5"), collect.ReasonUnknownKeys) {
		for _, k := range n.Keys {
			keys = append(keys, k.Raw())
		}
	}
	if !slices.Equal(keys, []string{"futureSetting"}) {
		t.Errorf("unknown keys %v", keys)
	}
}

func TestLimitsAreSaid(t *testing.T) {
	if res := fixture(t, "exposed-config.json5"); !says(res, "environment") {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestSkill(t *testing.T) {
	res := fixture(t, "skill-SKILL.md")
	sk := collecttest.Kinds[*model.Skill](res.Records)
	if len(sk) != 1 || sk[0].Name.Raw() != "release-notes" || sk[0].HasScripts {
		t.Fatalf("skills %+v", sk)
	}
	cfg := agent(t, fixture(t, "exposed-config.json5"))
	if a := agent(t, res); a.ID != cfg.ID || a.Tool != "openclaw" {
		t.Errorf("the skill belongs to %s, the config to %s", a.ID, cfg.ID)
	}
	if sk[0].Agent != cfg.ID {
		t.Error("the skill is not tied to the assistant")
	}
}

func TestBadFileIsRefusedNotLost(t *testing.T) {
	res := config(t, `{gateway: `)
	srcs := collecttest.Kinds[*model.Source](res.Records)
	if len(srcs) != 1 || srcs[0].Parse != model.ParseRefused || len(res.Notes) == 0 {
		t.Errorf("sources %+v notes %+v", srcs, res.Notes)
	}
	agent(t, res)
}

func TestTopLevelOfAnotherKind(t *testing.T) {
	if res := config(t, `[1]`); !noteAt(res, collect.ReasonShape, "") {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestCredentialsPastTheLimitAreCounted(t *testing.T) {
	var b strings.Builder
	b.WriteString(`{x:{token:[`)
	for i := 0; i < 6000; i++ {
		b.WriteString(`"v` + strconv.Itoa(i) + `abcdefgh",`)
	}
	b.WriteString(`]}}`)
	res := config(t, b.String())
	if n := len(creds(res)); n != 5000 {
		t.Errorf("%d credentials", n)
	}
	if !says(res, "1000 credentials past the limit") {
		t.Errorf("notes %+v", res.Notes)
	}
}

func TestLongValuesAreNotCopied(t *testing.T) {
	long := strings.Repeat("a", 300)
	res := config(t, `{gateway:{bind:"`+long+`"},security:{installPolicy:"`+long+`"}}`)
	m := modes(t, res)
	if m["user.gateway_bind"] != "unknown" {
		t.Errorf("bind %q", m["user.gateway_bind"])
	}
	if _, ok := m["user.install_policy"]; ok {
		t.Error("a long policy is recorded")
	}
	if !noteAt(res, collect.ReasonUnknownValue, "/gateway/bind") || !noteAt(res, collect.ReasonUnknownValue, "/security/installPolicy") {
		t.Errorf("notes %+v", res.Notes)
	}
}
