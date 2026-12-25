//go:build unix

package tenant

import (
	"os"
	"syscall"
)

const openFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// RestrictUmask sets the process umask to 077 so every file Muster creates
// is private, and returns the old value.
func RestrictUmask() int { return syscall.Umask(0o077) }
