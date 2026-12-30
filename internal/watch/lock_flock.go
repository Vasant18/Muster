//go:build darwin || linux || freebsd || netbsd || openbsd || dragonfly

package watch

import (
	"errors"
	"os"
	"syscall"
)

// Lock is held until Release or until the process ends, so a run that was
// killed does not leave the tenant locked.
type Lock struct{ f *os.File }

// Acquire takes the tenant's lock without waiting. root is the tenant's watch
// folder; the lock file in it is empty and is never removed.
func Acquire(root *os.Root) (*Lock, error) {
	// os.Root follows a link inside its folder whatever the open flags say.
	if fi, err := root.Lstat(lockName); err == nil && !fi.Mode().IsRegular() {
		return nil, refused(ReasonNotRegular)
	}
	if hooks.beforeLock != nil {
		hooks.beforeLock()
	}
	f, err := root.OpenFile(lockName, os.O_RDWR|os.O_CREATE|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	named, lerr := root.Lstat(lockName)
	if err != nil || lerr != nil || !named.Mode().IsRegular() || !os.SameFile(opened, named) {
		f.Close()
		return nil, refused(ReasonNotRegular)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrBusy
		}
		return nil, err
	}
	return &Lock{f: f}, nil
}

// Release gives the lock up. It may be called more than once.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	return f.Close()
}
