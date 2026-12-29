package export

import "testing"

func TestRuleNamesAreUnique(t *testing.T) {
	u := ruleNames{}
	sv := &seedServer{tag: "0123abcd"}
	seen := map[string]bool{}
	for range 4 {
		n := u.name("allow", sv)
		if seen[n] {
			t.Fatalf("name %q handed out twice", n)
		}
		seen[n] = true
	}
	if u.name("deny", sv) != "deny-0123abcd" {
		t.Error("a name of another kind is renamed")
	}
}
