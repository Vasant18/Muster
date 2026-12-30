//go:build !windows && !darwin && !linux && !freebsd && !netbsd && !openbsd && !dragonfly

package watch

import (
	"errors"
	"os"
)

// Lock is not available on this system.
type Lock struct{}

// Acquire refuses to run: without a lock two runs could overlap.
func Acquire(*os.Root) (*Lock, error) {
	return nil, errors.New("watch: locking is not supported on this system")
}

// Release does nothing.
func (*Lock) Release() error { return nil }
