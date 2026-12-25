package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestVersion(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"version"}, &out, &errb); code != exitOK || !strings.HasPrefix(out.String(), "muster ") || !strings.Contains(out.String(), "catalog 1") {
		t.Fatalf("%d %q %q", code, out.String(), errb.String())
	}
	if code := run([]string{"nope"}, &out, &errb); code != exitUsage {
		t.Fatalf("usage exit %d", code)
	}
}
