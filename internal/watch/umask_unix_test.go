//go:build unix

package watch

import "syscall"

// A scheduler's umask is often 022: the folder and the files must still be
// private, so the tests run with it.
func init() { syscall.Umask(0o022) }
