//go:build unix

package walk

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestWalkFIFORefusedWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Skip("no FIFO support:", err)
	}
	w := open(t, dir, Limits{})
	done := make(chan error, 1)
	go func() { _, _, err := w.ReadFile("pipe", 0); done <- err }()
	select {
	case err := <-done:
		if reason(err) != ReasonNotRegular {
			t.Errorf("FIFO: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO hung")
	}
	n := 0
	if err := w.Walk(".", func(e Entry) error {
		if e.Type != TypeOther {
			t.Errorf("FIFO type %v", e.Type)
		}
		n++
		return nil
	}); err != nil || n != 1 {
		t.Errorf("walk: %v, %d entries", err, n)
	}
}
