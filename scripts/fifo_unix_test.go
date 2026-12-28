//go:build unix

package scripts

import (
	"syscall"
	"testing"
)

// mkfifo makes a named pipe and says whether the system has them.
func mkfifo(t testing.TB, path string) bool {
	t.Helper()
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return true
}
