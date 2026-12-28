package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// notHomes are folders beside the user homes that belong to no one user.
var notHomes = []string{"Shared", "Guest", ".localized", "lost+found", "Public", "Default", "Default User", "All Users"}

func homeBases(goos string) []string {
	if goos == "windows" {
		return []string{`C:\Users`}
	}
	return []string{"/Users", "/home"}
}

// knownHomes is every folder that is some user's home: the homes of this run,
// and the machine's, links to folders included.
func (a *app) knownHomes(run []string) []fs.FileInfo {
	dirs := slices.Clone(run)
	if a.fixedRoot == "" { // as for the machine id, nothing of this machine
		for _, b := range homeBases(a.goos) {
			ents, _ := os.ReadDir(b)
			for _, e := range ents {
				if !slices.Contains(notHomes, e.Name()) {
					dirs = append(dirs, filepath.Join(b, e.Name()))
				}
			}
		}
		if a.goos != "windows" {
			dirs = append(dirs, "/root", "/var/root")
		}
		for _, p := range profiles() {
			dirs = append(dirs, p.path)
		}
	}
	var out []fs.FileInfo
	for _, d := range dirs {
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			out = append(out, fi)
		}
	}
	return out
}

// elsewhere reports whether the folder at dir, its links resolved, lies in a
// user's home other than own. A folder that cannot be resolved counts as one.
func elsewhere(dir, own string, known []fs.FileInfo) bool {
	// On Windows a colon names a stream, another spelling of the same folder.
	if filepath.Separator == '\\' && strings.Contains(dir[len(filepath.VolumeName(dir)):], ":") {
		return true
	}
	// Only a folder that would be read is judged; the rest are reported as unreadable.
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() {
		return false
	}
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	f.Close()
	p, err := resolve(dir)
	if err != nil {
		return true
	}
	mine, err := os.Stat(own)
	if err != nil {
		return true
	}
	for ; filepath.Dir(p) != p; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return true
		}
		if os.SameFile(fi, mine) {
			return false
		}
		if slices.ContainsFunc(known, func(h fs.FileInfo) bool { return os.SameFile(fi, h) }) {
			return true
		}
	}
	return false
}

// resolve follows every link in the absolute path p, junctions too, which
// filepath.EvalSymlinks leaves as they are.
func resolve(p string) (string, error) {
	const sep = string(filepath.Separator)
	if filepath.Separator == '\\' {
		p = filepath.Clean(p) // Windows takes ".." out before it follows any link
	}
	vol := filepath.VolumeName(p)
	done, rest := vol+sep, strings.Split(filepath.FromSlash(p[len(vol):]), sep)
	for hops := 0; len(rest) > 0; {
		next := filepath.Join(done, rest[0])
		rest = rest[1:]
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			to, err := os.Readlink(next)
			if err == nil {
				if hops++; hops > 255 {
					return "", errors.New("too many links")
				}
				if v := filepath.VolumeName(to); filepath.IsAbs(to) {
					done, to = v+sep, to[len(v):]
				} else if strings.HasPrefix(filepath.FromSlash(to), sep) {
					done = filepath.VolumeName(done) + sep
				}
				rest = append(strings.Split(filepath.FromSlash(to), sep), rest...)
				continue
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				return "", err
			}
		}
		done = next
	}
	return done, nil
}
