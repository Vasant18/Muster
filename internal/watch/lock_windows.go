//go:build windows

package watch

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

const fileFlagOpenReparsePoint = 0x00200000

const errSharingViolation = syscall.Errno(32)

// Lock is held until Release or until the process ends.
type Lock struct{ h syscall.Handle }

// Acquire takes the tenant's lock without waiting: it opens the lock file
// with no sharing, so a second open fails while the first is held. A link is
// opened as itself and not followed.
func Acquire(root *os.Root) (*Lock, error) {
	name, err := syscall.UTF16PtrFromString(filepath.Join(root.Name(), lockName))
	if err != nil {
		return nil, err
	}
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, 0, nil, syscall.OPEN_ALWAYS,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint, 0)
	if err != nil {
		if errors.Is(err, errSharingViolation) {
			return nil, ErrBusy
		}
		return nil, err
	}
	var info syscall.ByHandleFileInformation
	if err := syscall.GetFileInformationByHandle(h, &info); err != nil ||
		info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		syscall.CloseHandle(h)
		return nil, refused(ReasonNotRegular)
	}
	return &Lock{h: h}, nil
}

// Release gives the lock up. It may be called more than once.
func (l *Lock) Release() error {
	if l == nil || l.h == 0 {
		return nil
	}
	h := l.h
	l.h = 0
	return syscall.CloseHandle(h)
}
