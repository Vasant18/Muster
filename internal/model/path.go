package model

import "strings"

// CanonicalPath writes a path the way IDs and reports use it: forward slashes;
// the user's home replaced by "~user/"; no trailing slash; a Windows drive
// letter lowercased. Nothing else is normalised: a ".." stays, so two spellings
// of one place are two locations.
//
// home is the home directory as the collector saw it (may be empty) and user
// the OS account it belongs to.
func CanonicalPath(p, home, user string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	home = strings.TrimRight(strings.ReplaceAll(home, `\`, "/"), "/")
	p = lowerDrive(p)
	home = lowerDrive(home)
	if home != "" && user != "" {
		switch {
		case p == home:
			p = "~" + user
		case strings.HasPrefix(p, home+"/"):
			p = "~" + user + p[len(home):]
		}
	}
	for len(p) > 1 && strings.HasSuffix(p, "/") && !isDriveRoot(p) {
		p = p[:len(p)-1]
	}
	return p
}

func lowerDrive(p string) string {
	if len(p) >= 2 && p[1] == ':' && isLetter(p[0]) {
		return strings.ToLower(p[:1]) + p[1:]
	}
	return p
}

func isDriveRoot(p string) bool {
	return len(p) == 3 && p[1] == ':' && p[2] == '/' && isLetter(p[0])
}

func isLetter(b byte) bool { return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') }
