//go:build unix

package mcpconf_test

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/collect/mcpconf"
)

// A named pipe blocks whoever opens it, so a reader that followed a file
// reference would hang here.
func TestFileReferenceIsNeverOpened(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "secret")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		v := "${file:" + fifo + "}"
		mcpconf.Classify("API_KEY", v)
		mcpconf.ReferenceKind(v)
		mcpconf.FileReference(v)
		servers(t, `{"mcpServers": {"a": {"command": "x", "args": ["`+v+`"], "env": {"API_KEY": "`+v+`"}}}}`)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the reader opened the file a reference names")
	}
}
