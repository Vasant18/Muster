//go:build windows

package main

import "syscall"

// effectiveUID is 0, as for root, when the token is elevated.
func effectiveUID() int {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return -1
	}
	defer t.Close()
	var elevated [4]byte
	var n uint32
	if err := syscall.GetTokenInformation(t, syscall.TokenElevation, &elevated[0], uint32(len(elevated)), &n); err != nil || elevated == [4]byte{} {
		return -1
	}
	return 0
}
