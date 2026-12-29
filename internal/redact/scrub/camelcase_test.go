package scrub

import (
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

// Assistants write their secrets under camelCase names (botToken, apiKey,
// clientSecret); a value under one must not reach a bundle.
func TestCamelCaseSecretKeysAreRedacted(t *testing.T) {
	keys := []string{"botToken", "appToken", "accessToken", "refreshToken", "clientSecret", "signingSecret", "privateKey", "secretAccessKey"}
	var body strings.Builder
	body.WriteString("{\n  // channels\n  channels: {\n")
	secrets := map[string]string{}
	for i, k := range keys {
		v := tokens.Fill(24, tokens.Alpha, i+1)
		secrets[k] = v
		body.WriteString("    " + k + ": \"" + v + "\",\n")
	}
	body.WriteString("    botTokenLimit: \"plain-value\",\n  },\n}\n")
	out := File(engine(t), []byte(body.String()), "json5", key(t), parse.Limits{})
	if out.Drop != "" {
		t.Fatalf("dropped: %s", out.Drop)
	}
	for k, v := range secrets {
		if strings.Contains(string(out.Text), v) {
			t.Errorf("%s: the value is still there", k)
		}
	}
	if !strings.Contains(string(out.Text), "plain-value") {
		t.Error("a key that only starts with a secret name lost its value")
	}
}
