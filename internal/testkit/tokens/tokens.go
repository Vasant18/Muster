// Package tokens builds test tokens for every token shape from a prefix and
// filler at run time, so no complete token is ever written into the
// repository. Only tests import it.
package tokens

import "strings"

// Alpha is the default filler alphabet.
const Alpha = "Ab3dE5gH7jK9mN1pQ2sT4vW6yZ8cF0"

// Fill returns n filler bytes drawn from alphabet, starting at a seed offset.
func Fill(n int, alphabet string, seed int) string {
	var b strings.Builder
	for i := range n {
		b.WriteByte(alphabet[(i*7+seed)%len(alphabet)])
	}
	return b.String()
}

const (
	hexAlphabet   = "0123456789abcdef"
	upperAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
)

// Recipe builds tokens of one shape from a seed.
type Recipe struct {
	// Good is a token of exactly the minimum length.
	Good func(seed int) string
	// Short is one byte shorter, which the shape must not catch.
	Short func(seed int) string
}

func pf(prefix string, n int, alphabet string) Recipe {
	return Recipe{
		Good:  func(s int) string { return prefix + Fill(n, alphabet, s) },
		Short: func(s int) string { return prefix + Fill(n-1, alphabet, s) },
	}
}

// Shapes holds one recipe per token shape in the catalogue.
var Shapes = map[string]Recipe{
	"anthropic":      pf("sk-"+"ant-", 20, Alpha),
	"openrouter":     pf("sk-"+"or-v1-", 64, hexAlphabet),
	"openai-project": pf("sk-"+"proj-", 20, Alpha),
	"openai-legacy":  pf("sk"+"-", 32, Alpha),
	"github-classic": pf("gh"+"p_", 36, Alpha),
	"github-fine":    pf("github"+"_pat_", 22, Alpha),
	"gitlab":         pf("gl"+"pat-", 20, Alpha),
	"aws-key-id":     pf("AK"+"IA", 16, upperAlphabet),
	"google-api":     pf("AI"+"za", 35, Alpha),
	"google-access":  pf("ya"+"29.", 20, Alpha),
	"google-refresh": pf("1/"+"/", 30, Alpha),
	"slack-token":    pf("xo"+"xb-", 10, Alpha),
	"slack-webhook":  pf("https://hooks.slack.com/"+"services/", 20, Alpha),
	"stripe":         pf("sk"+"_live_", 16, Alpha),
	"huggingface":    pf("hf"+"_", 30, Alpha),
	"npm":            pf("np"+"m_", 36, Alpha),
	"groq":           pf("gs"+"k_", 40, Alpha),
	"xai":            pf("xa"+"i-", 40, Alpha),
	"jwt": {
		Good: func(s int) string {
			return "ey" + "J" + Fill(10, Alpha, s) + "." + Fill(10, Alpha, s+1) + "." + Fill(10, Alpha, s+2)
		},
		Short: func(s int) string {
			return "ey" + "J" + Fill(10, Alpha, s) + "." + Fill(10, Alpha, s+1) + "." + Fill(9, Alpha, s+2)
		},
	},
	"bearer": pf("Bear"+"er ", 16, Alpha),
	"url-userinfo": {
		Good:  func(s int) string { return "://" + Fill(5, Alpha, s) + ":" + Fill(1, Alpha, s+1) + "@" },
		Short: func(s int) string { return "://" + Fill(5, Alpha, s) + ":@" },
	},
	"query-secret": pf("?tok"+"en=", 4, Alpha),
}

// Begin and End are private key block markers; kind is "" or a type with a
// trailing space, such as "RSA ". Built here so secret scanners reading the
// source never see a whole block.
func Begin(kind string) string { return "-----BEGIN " + kind + "PRIVATE" + " KEY-----" }

// End closes a block opened by Begin.
func End(kind string) string { return "-----END " + kind + "PRIVATE" + " KEY-----" }
