//go:build unix

package walk

import (
	"io/fs"
	"os"
	"syscall"
)

// openFlags never blocks on a FIFO and asks not to follow a final link. Root
// follows a final link that stays inside it anyway, so the identity check
// after the open is what actually refuses a swapped-in link.
const openFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func owner(fi fs.FileInfo) (uid int, nlink uint64) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(st.Uid), uint64(st.Nlink)
	}
	return -1, 0
}
