package census

import (
	"errors"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

const weightsHead = "schema = \"muster.weights/1.0\"\n"

func TestParseWeights(t *testing.T) {
	w, err := ParseWeights([]byte(weightsHead + "[points]\n\"MS-001.critical\" = 55\n\"MS-020.stdio\" = 2.5\n" +
		"[modifiers]\nautonomous_outbound = 1.5\n"))
	if err != nil {
		t.Fatal(err)
	}
	def := analysis.DefaultWeights()
	if w.Points["MS-001/critical"] != 55 || w.Points["MS-020/stdio"] != 2.5 {
		t.Fatalf("points = %v", w.Points)
	}
	if w.Points["MS-001/high"] != def.Points["MS-001/high"] || w.AutonomousOutbound != 1.5 ||
		w.SandboxedNoNetwork != def.SandboxedNoNetwork {
		t.Fatal("missing entries must keep the built-in values")
	}
	if analysis.DefaultWeights().Points["MS-001/critical"] != 40 {
		t.Fatal("the built-in table was changed")
	}
	if w, err := ParseWeights([]byte(weightsHead)); err != nil || len(w.Points) != len(def.Points) {
		t.Fatalf("empty file: %v", err)
	}
}

func TestParseWeightsRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"not toml":       "schema = ",
		"no schema":      "[points]\n",
		"unknown key":    weightsHead + "other = 1\n",
		"bad point key":  weightsHead + "[points]\n\"MS-1.critical\" = 1\n",
		"point too high": weightsHead + "[points]\n\"MS-001.critical\" = 101\n",
		"negative":       weightsHead + "[points]\n\"MS-001.critical\" = -1\n",
		"not a number":   weightsHead + "[points]\n\"MS-001.critical\" = \"40\"\n",
		"nan":            weightsHead + "[points]\n\"MS-001.critical\" = nan\n",
		"bad modifier":   weightsHead + "[modifiers]\nother = 1\n",
		"modifier range": weightsHead + "[modifiers]\nsandboxed_no_network = 1.5\n",
		"points a value": weightsHead + "points = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseWeights([]byte(body)); !errors.Is(err, ErrWeights) {
				t.Errorf("err = %v", err)
			}
		})
	}
	if _, err := ParseWeights([]byte("schema = \"muster.weights/2.0\"\n")); !errors.Is(err, model.ErrNewerSchema) {
		t.Errorf("newer schema: %v", err)
	}
}

func TestParseOwners(t *testing.T) {
	owners, notes, err := ParseOwners([]byte("Username,email,department,is_shared,cost\n" +
		"alice,alice@example.com,Finance,,10\n" +
		"ci,=cmd(),,true,11\n" +
		",nobody@example.com,,,\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(owners) != 2 {
		t.Fatalf("owners = %+v", owners)
	}
	a, ci := owners[0], owners[1]
	if a.Account != "alice" || a.Principal.Raw() != "alice@example.com" || a.Team.Raw() != "Finance" || a.Shared {
		t.Errorf("alice = %+v", a)
	}
	if !ci.Shared || ci.Principal.Raw() != "=cmd()" {
		t.Errorf("ci = %+v", ci)
	}
	all := strings.Join(notes, "\n")
	for _, want := range []string{"column cost is ignored", "line 3", "line 4"} {
		if !strings.Contains(all, want) {
			t.Errorf("notes %q lack %q", all, want)
		}
	}
	if strings.Contains(all, "cmd()") {
		t.Error("a note quotes a cell")
	}
}

func TestParseOwnersRefuses(t *testing.T) {
	for name, body := range map[string]string{
		"empty":          "",
		"no account":     "owner\nx@example.com\n",
		"no owner":       "account\nalice\n",
		"two accounts":   "account,user,owner\na,b,c\n",
		"stray quote":    "account,owner\na\"b,c\n",
		"repeated owner": "account,owner,owner\na,b,c\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseOwners([]byte(body)); !errors.Is(err, ErrOwners) {
				t.Errorf("err = %v", err)
			}
		})
	}
	if owners, _, err := ParseOwners([]byte("account,owner\n")); err != nil || len(owners) != 0 {
		t.Errorf("header only: %v %v", owners, err)
	}
}
