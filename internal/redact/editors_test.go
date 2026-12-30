package redact

import (
	"strings"
	"testing"
)

// The member and variable names that the editor architecture page calls secret.
var editorSecretNames = []string{
	"oauthClientSecret", "OauthClientSecret", "oauthclientsecret", "OAUTH_CLIENT_SECRET", "oauth_client_secret", "oauth-client-secret", "oauth.client.secret",
	"apiKey", "api_key", "API_KEY", "token", "auth", "Authorization", "authorization", "key", "passphrase", "password",
	"SECURITY_PROMPT_CLASSIFIER_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "GOOGLE_API_KEY", "AZURE_OPENAI_API_KEY",
	"GITHUB_PERSONAL_ACCESS_TOKEN", "AWS_SECRET_ACCESS_KEY", "accessToken", "refreshToken", "clientSecret", "bottoken",
}

// Names next to them that carry no secret and must stay readable.
var editorPlainNames = []string{
	"oauthClientId", "oauthScopes", "oauthResource", "oauth_client_id", "env_keys", "enterprise_host", "account_id",
	"baseUrl", "apiBase", "tokenSource", "public_key", "provider", "model", "timeout", "disabledTools", "autoApprove",
}

func TestEditorSecretKeyNamesAreSecret(t *testing.T) {
	e := mustEngine(t)
	for _, n := range editorSecretNames {
		if !e.IsSecretKey(n) {
			t.Errorf("IsSecretKey(%q) = false", n)
		}
	}
	for _, n := range editorPlainNames {
		if e.IsSecretKey(n) {
			t.Errorf("IsSecretKey(%q) = true", n)
		}
	}
}

// Every name is redacted when it is written as a JSON member, a YAML key, an
// environment line and a map key under env, in the textual pass.
func TestEditorSecretKeyNamesAreRedactedInText(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	value := fill(24, fillAlpha, 3)
	for _, n := range editorSecretNames {
		for _, form := range []string{`{"` + n + `": "VALUE"}`, n + ": VALUE", n + "=VALUE", `{"env": {"` + n + `": "VALUE"}}`, `"headers": {"` + n + `":"VALUE"}`} {
			in := strings.ReplaceAll(form, "VALUE", value)
			r := e.Textual([]byte(in), k)
			if strings.Contains(string(r.Text), value) || r.Redactions == 0 {
				t.Errorf("%q: the value survived: %q", form, r.Text)
			}
		}
	}
	for _, n := range editorPlainNames {
		in := `{"` + n + `": "` + value + `"}`
		if r := e.Textual([]byte(in), k); string(r.Text) != in {
			t.Errorf("%q was changed to %q", in, r.Text)
		}
	}
}

// The reference forms of these editors are kept as written under a secret key.
func TestEditorReferenceFormsSurviveRedaction(t *testing.T) {
	e := mustEngine(t)
	k := testKey(t)
	for _, v := range []string{"${file:/home/u/.secrets/x}", "${{ inputs.API_KEY }}", "${{ secrets.API_KEY }}", "${env:OPENAI_API_KEY}"} {
		in := `"oauthClientSecret": "` + v + `"`
		if got := string(e.Textual([]byte(in), k).Text); got != in {
			t.Errorf("%q was changed to %q", in, got)
		}
	}
}
