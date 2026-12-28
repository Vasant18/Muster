//go:build windows

package walk

import (
	"io/fs"
	"os"
)

// Windows has no O_NOFOLLOW; the identity check after the open refuses a
// swapped-in link.
const openFlags = os.O_RDONLY

// Windows exposes no owner uid through FileInfo; Walker.Owners checks SIDs.
func owner(fs.FileInfo) (uid int, nlink uint64) { return -1, 0 }
