//go:build windows

package walk

import (
	"os"
	"syscall"
	"unsafe"
)

// The standard library has no call that names a file's owner, so this file
// alone uses unsafe.
var getSecurityInfo = syscall.NewLazyDLL("advapi32.dll").NewProc("GetSecurityInfo")

// fileOwner is the SID that owns the open file.
func fileOwner(f *os.File) (string, error) {
	const fileObject, ownerInformation = 1, 1
	var sid *syscall.SID
	var descriptor uintptr
	r, _, _ := getSecurityInfo.Call(f.Fd(), fileObject, ownerInformation,
		uintptr(unsafe.Pointer(&sid)), 0, 0, 0, uintptr(unsafe.Pointer(&descriptor)))
	if r != 0 {
		return "", syscall.Errno(r)
	}
	defer syscall.LocalFree(syscall.Handle(descriptor))
	return sid.String()
}
