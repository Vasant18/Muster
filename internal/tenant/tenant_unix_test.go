//go:build unix

package tenant

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestTenantFIFORefused(t *testing.T) {
	h, dir := home(t)
	a := create(t, h, "acme")
	if err := syscall.Mkfifo(filepath.Join(dir, "tenants", "acme", "owners.csv"), 0o600); err != nil {
		t.Skip(err)
	}
	done := make(chan error, 1)
	go func() { _, err := a.ReadFile("owners.csv", 1<<20); done <- err }()
	select {
	case err := <-done:
		if reasonOf(err) != ReasonNotRegular {
			t.Errorf("FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO hung")
	}
}
