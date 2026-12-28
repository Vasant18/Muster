//go:build windows

package main

import (
	"os"
	"regexp"
	"syscall"

	"github.com/Vasant18/muster/internal/walk"
)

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

// profile is one entry of the profile list: whose a home folder is.
type profile struct{ sid, path string }

const profileList = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`

var (
	accountSID = regexp.MustCompile(`^S-1-[0-9-]+$`)
	variable   = regexp.MustCompile(`%[^%]+%`)
)

func openKey(path string) (syscall.Handle, error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var key syscall.Handle
	err = syscall.RegOpenKeyEx(syscall.HKEY_LOCAL_MACHINE, name, 0, syscall.KEY_READ, &key)
	return key, err
}

// profiles reads the profile list. What cannot be read is left out, and the
// folder's own owner then decides.
func profiles() []profile {
	key, err := openKey(profileList)
	if err != nil {
		return nil
	}
	defer syscall.RegCloseKey(key)
	var out []profile
	for i := uint32(0); i < 10000; i++ {
		var name [256]uint16
		n := uint32(len(name))
		if syscall.RegEnumKeyEx(key, i, &name[0], &n, nil, nil, nil, nil) != nil {
			break
		}
		sid := syscall.UTF16ToString(name[:n])
		if !accountSID.MatchString(sid) {
			continue
		}
		if path := profilePath(sid); path != "" {
			out = append(out, profile{sid: sid, path: path})
		}
	}
	return out
}

func profilePath(sid string) string {
	key, err := openKey(profileList + `\` + sid)
	if err != nil {
		return ""
	}
	defer syscall.RegCloseKey(key)
	name, err := syscall.UTF16PtrFromString("ProfileImagePath")
	if err != nil {
		return ""
	}
	var raw [2048]byte
	var kind uint32
	n := uint32(len(raw))
	if syscall.RegQueryValueEx(key, name, nil, &kind, &raw[0], &n) != nil || kind != syscall.REG_SZ && kind != syscall.REG_EXPAND_SZ {
		return ""
	}
	units := make([]uint16, n/2)
	for i := range units {
		units[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return variable.ReplaceAllStringFunc(syscall.UTF16ToString(units), func(v string) string {
		return os.Getenv(v[1 : len(v)-1])
	})
}

// homeOwners is who may own the files of the home at dir: the accounts the
// profile list gives it to, or else whoever owns the folder.
func homeOwners(w *walk.Walker, dir string) ([]string, error) {
	home, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	var sids []string
	for _, p := range profiles() {
		if fi, err := os.Stat(p.path); err == nil && os.SameFile(home, fi) {
			sids = append(sids, p.sid)
		}
	}
	if len(sids) > 0 {
		return sids, nil
	}
	sid, err := w.Owner()
	if err != nil {
		return nil, err
	}
	return []string{sid}, nil
}
