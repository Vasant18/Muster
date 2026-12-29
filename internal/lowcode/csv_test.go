package lowcode

import (
	"strings"
	"testing"
)

func connFile(csv string) []File {
	z := zap("1", "Zap", "on", step("a", "Gmail", "trigger", "New Email", nil), step("b", "AI by Zapier", "action", "Run", nil))
	return []File{zapFile(z), {Name: "c.csv", Kind: ZapierConnections, Data: []byte(csv), ModTime: older}}
}

func TestLowcodeCSVHeaders(t *testing.T) {
	_, _, err := Read(connFile("connection_id,app,app,title\nc1,Gmail,Slack,T\n"), zapOpts(true))
	refusedWith(t, err, "duplicate-header")
	_, _, err = Read(connFile("title,owner_email\nT,a@example.com\n"), zapOpts(true))
	refusedWith(t, err, "missing-field")
	if !strings.Contains(err.Error(), "connection_id") {
		t.Fatalf("the refusal does not name the field: %v", err)
	}
	o := zapOpts(true)
	o.Columns = map[string]string{"id": "Conn Key", "app": "Application Name"}
	imp, _, err := Read(connFile("Conn Key,Application Name,title\nc1,Gmail,T\n"), o)
	if err != nil || len(imp.Rows.Connections) != 1 || imp.Rows.Connections[0].ID != "c1" {
		t.Fatalf("--column: %v %+v", err, imp)
	}
	o.Columns["owner_email"] = "No Such Header"
	_, _, err = Read(connFile("Conn Key,Application Name,title\nc1,Gmail,T\n"), o)
	refusedWith(t, err, "--column")
}

func TestLowcodeCSVFormulasAreText(t *testing.T) {
	csv := "connection_id,app,title,owner_email\n=1+1,+cmd|' /C calc'!A0,@SUM(A1),-evil@example.com\n"
	imp, notices, err := Read(connFile(csv), zapOpts(true))
	if err != nil {
		t.Fatal(err)
	}
	c := imp.Rows.Connections[0]
	if c.ID != "=1+1" || c.Title != "@SUM(A1)" {
		t.Fatalf("a formula cell was altered or dropped: %+v", c)
	}
	if !strings.Contains(strings.Join(notices, "\n"), "formula") {
		t.Fatalf("no notice for formulas: %v", notices)
	}
}

func TestLowcodeCSVTwoNamesForOneField(t *testing.T) {
	_, _, err := Read(connFile("connection_id,id,app\nc1,c2,Gmail\n"), zapOpts(true))
	if err == nil {
		t.Fatal("two columns that name the same field with different values were accepted")
	}
	refusedWith(t, err, "duplicate")
}
