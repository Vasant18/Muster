package scrub

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/procs"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/testkit/tokens"
)

func listFile(t *testing.T, text string) Outcome {
	t.Helper()
	out := File(engine(t), []byte(text), "process-list", key(t), parse.Limits{})
	if out.Drop != "" {
		t.Fatalf("dropped: %s", out.Drop)
	}
	return out
}

// secretLists holds each secret in a place a command line or a JSON record
// can put it. The secrets are built when the test runs.
func secretLists() (lists map[string]string, secrets []string) {
	gh := tokens.Shapes["github-classic"].Good(1)
	ant := tokens.Shapes["anthropic"].Good(2)
	flagVal := "pw" + tokens.Fill(18, tokens.Alpha, 3)
	envVal := "ev" + tokens.Fill(18, tokens.Alpha, 4)
	keyName := tokens.Shapes["openai-project"].Good(5)
	jsonFlag := "jf" + tokens.Fill(18, tokens.Alpha, 6)
	cmdFlag := "cf" + tokens.Fill(18, tokens.Alpha, 7)
	eq := "eq" + tokens.Fill(18, tokens.Alpha, 8)
	lists = map[string]string{
		"a token as a word":              "10 alice /bin/run " + gh + "\n",
		"a flag and its value":           "11 alice /bin/run --password " + flagVal + "\n",
		"a flag with equals":             "12 alice /bin/run --api-key=" + eq + "\n",
		"a variable word":                "13 alice /usr/bin/env MY_SECRET_TOKEN=" + envVal + " /bin/run\n",
		"a token in JSON args":           `{"pid":14,"user":"alice","args":["/bin/run","` + ant + `"]}` + "\n",
		"a flag in JSON args":            `{"pid":15,"user":"alice","args":["/bin/run","--client-secret","` + jsonFlag + `"]}` + "\n",
		"a flag in a cmdline":            `{"pid":16,"user":"alice","cmdline":"C:\\run.exe --password ` + cmdFlag + `"}` + "\n",
		"a secret as a JSON key":         `{"pid":17,"user":"alice","exe":"/bin/run","` + keyName + `":1}` + "\n",
		"a token written with an escape": `{"pid":18,"user":"alice","args":["/bin/run","\u0067` + gh[1:] + `"]}` + "\n",
	}
	return lists, []string{gh, ant, flagVal, envVal, keyName, jsonFlag, cmdFlag, eq}
}

func TestProcessListSecretsAreRedacted(t *testing.T) {
	lists, secrets := secretLists()
	for name, text := range lists {
		out := listFile(t, text)
		for _, s := range secrets {
			probe := s[len(s)/2:]
			if bytes.Contains(out.Text, []byte(probe)) {
				t.Errorf("%s: a secret is still in %q", name, out.Text)
			}
		}
		if !bytes.Contains(out.Text, []byte(redact.PlaceholderPrefix)) {
			t.Errorf("%s: no placeholder in %q", name, out.Text)
		}
		again := listFile(t, string(out.Text))
		if !bytes.Equal(again.Text, out.Text) {
			t.Errorf("%s: redaction is not idempotent:\n%q\n%q", name, out.Text, again.Text)
		}
	}
}

func TestRedactingAListKeepsItsRecords(t *testing.T) {
	lists, _ := secretLists()
	var all strings.Builder
	for _, text := range lists {
		all.WriteString(text)
	}
	before := procs.Parse([]byte(all.String()))
	out := listFile(t, all.String())
	after := procs.Parse(out.Text)
	if len(before.Entries) != len(lists) || len(after.Entries) != len(before.Entries) || after.Counts != before.Counts {
		t.Fatalf("records %d -> %d, counts %+v -> %+v\n%s", len(before.Entries), len(after.Entries), before.Counts, after.Counts, out.Text)
	}
	for i := range before.Entries {
		if before.Entries[i].PID != after.Entries[i].PID || before.Entries[i].Line != after.Entries[i].Line {
			t.Errorf("record %d changed", i)
		}
	}
}

func TestAListWithoutSecretsIsLeftAlone(t *testing.T) {
	const text = "1 root /sbin/init splash\n2 alice node /srv/app.js --port 8080 --token ${TOKEN}\n" +
		`{"pid":3,"user":"alice","exe":"/bin/x","args":["x","--name","report"]}` + "\n\n"
	out := listFile(t, text)
	if string(out.Text) != text || out.Textual != 0 || out.Structural != 0 {
		t.Fatalf("%q %+v", out.Text, out)
	}
}

func TestAListThatHidesASecretFromThePassIsNotKept(t *testing.T) {
	// the value sits where no line of the list shows it as written
	v := tokens.Fill(20, tokens.Alpha, 9)
	text := `{"pid":1,"user":"u","args":["x","--password","` + v + `"],"k":"` + v[:10] + `\u` + "0041" + v[10:] + `"}` + "\n"
	out := File(engine(t), []byte(text), "process-list", key(t), parse.Limits{})
	if out.Drop == "" && bytes.Contains(out.Text, []byte(v)) {
		t.Fatalf("kept the secret: %q", out.Text)
	}
	// a command line with a secret written as an escape is the same
	text = `{"pid":2,"user":"u","cmdline":"run --password \u0070` + v[1:] + `"}` + "\n"
	if out := File(engine(t), []byte(text), "process-list", key(t), parse.Limits{}); out.Drop != DropUnresolved {
		t.Fatalf("drop %q", out.Drop)
	}
}

func TestAVariableWordIsRedactedWhateverItsValueHolds(t *testing.T) {
	v := "ev" + tokens.Fill(16, tokens.Alpha, 10)
	for _, val := range []string{v, v + ",x", "é" + v, "{" + v + "}", "'" + v + "'"} {
		out := listFile(t, "1 alice /usr/bin/env MY_SECRET_TOKEN="+val+" /bin/run\n")
		if bytes.Contains(out.Text, []byte(val)) {
			t.Errorf("%q: %q", val, out.Text)
		}
	}
}

func FuzzProcessListRedaction(f *testing.F) {
	lists, _ := secretLists()
	for _, l := range lists {
		f.Add([]byte(l))
	}
	f.Add([]byte("{\"pid\":1,\"args\":[\"--token\",\n"))
	f.Add([]byte("1 u /x --password\n2 u /y\n"))
	e, err := redact.Default()
	if err != nil {
		f.Fatal(err)
	}
	k, err := redact.NewKey(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		f.Fatal(err)
	}
	tok := tokens.Shapes["github-classic"].Good(31)
	f.Fuzz(func(t *testing.T, data []byte) {
		in := append([]byte("1 u /x "+tok+"\n"), data...)
		out := File(e, in, "process-list", k, parse.Limits{})
		if out.Drop != "" {
			if out.Text != nil {
				t.Fatalf("a dropped list has text")
			}
			return
		}
		if bytes.Contains(out.Text, []byte(tok)) {
			t.Fatalf("the token survived: %q", out.Text)
		}
		again := File(e, out.Text, "process-list", k, parse.Limits{})
		if again.Drop != "" || !bytes.Equal(again.Text, out.Text) {
			t.Fatalf("not idempotent:\n%q\n%q (%s)", out.Text, again.Text, again.Drop)
		}
	})
}
