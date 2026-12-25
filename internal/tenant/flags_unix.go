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

// hardLinked reports whether a file has more than one name.
func hardLinked(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink > 1
}
