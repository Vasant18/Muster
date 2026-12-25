//go:build !unix

package tenant

import "os"

const openFlags = os.O_RDONLY

// RestrictUmask does nothing where there is no umask.
func RestrictUmask() int { return 0 }

func hardLinked(os.FileInfo) bool { return false }
