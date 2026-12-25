//go:build !unix && !windows

package walk

import (
	"io/fs"
	"os"
)

const openFlags = os.O_RDONLY

func owner(fs.FileInfo) (uid int, nlink uint64) { return -1, 0 }
