package saas

import (
	"strconv"
	"strings"
)

// The app list column names are the ones the Admin console shows; Google does
// not document them, so they are unconfirmed until checked on a real export.
var googleAppFields = []field{
	f("clientId", true, "ID", "Client ID", "OAuth client ID"),
	f("name", true, "App name", "Name"),
	f("scopes", true, "API scopes", "Scopes"),
	f("access", false, "Access", "Access level"),
	f("users", false, "Number of users", "Users"),
}

var googleSpecs = map[Kind][]field{
	GoogleAppsConfigured: googleAppFields,
	GoogleAppsAccessed:   googleAppFields,
	GoogleTokens: {f("clientId", true, "clientId"), f("scopes", true, "scopes"), f("userKey", true, "userKey"),
		f("displayText", false, "displayText"), f("anonymous", false, "anonymous"), f("nativeApp", false, "nativeApp")},
	GoogleUsers: {f("id", true, "id"), f("primaryEmail", true, "primaryEmail"),
		f("suspended", false, "suspended"), f("archived", false, "archived")},
}

// The separator inside a scopes cell is not documented, so every likely one is
// accepted.
const googleSeps = " \t\r\n,;"

func readGoogle(k Kind, b *binding, file int, rows *Rows) {
	for _, rw := range b.t.rows {
		var un unreadable
		switch k {
		case GoogleAppsConfigured, GoogleAppsAccessed:
			a := GoogleApp{ClientID: b.str(rw, "clientId", &un), Name: b.str(rw, "name", &un), Access: b.str(rw, "access", &un),
				Scopes: b.list(rw, "scopes", googleSeps, &un), List: "configured"}
			if k == GoogleAppsAccessed {
				a.List = "accessed"
			}
			if len(a.Scopes) == 0 {
				un.add("scopes") // a blank cell means Google did not say, not that there is no access
			}
			if s := b.str(rw, "users", &un); s != "" {
				if n, err := strconv.Atoi(strings.ReplaceAll(s, ",", "")); err == nil && n >= 0 {
					a.Users = &n
				} else {
					un.add("users")
				}
			}
			a.Where = Where{File: file, Line: rw.line, Unreadable: un}
			rows.GoogleApps = append(rows.GoogleApps, a)
		case GoogleTokens:
			t := Token{ClientID: b.str(rw, "clientId", &un), Name: b.str(rw, "displayText", &un), UserKey: b.str(rw, "userKey", &un),
				Scopes: b.list(rw, "scopes", googleSeps, &un), NativeApp: b.tri(rw, "nativeApp", &un), Anonymous: b.tri(rw, "anonymous", &un)}
			if len(t.Scopes) == 0 {
				un.add("scopes")
			}
			t.Where = Where{File: file, Line: rw.line, Unreadable: un}
			rows.Tokens = append(rows.Tokens, t)
		case GoogleUsers:
			u := User{ID: b.str(rw, "id", &un), Login: b.str(rw, "primaryEmail", &un)}
			susp, arch := b.tri(rw, "suspended", &un), b.tri(rw, "archived", &un)
			switch {
			case susp == Yes || arch == Yes:
				u.State = "disabled"
			case susp == No || arch == No:
				u.State = "active"
			default:
				u.State = "unknown"
			}
			u.Where = Where{File: file, Line: rw.line, Unreadable: un}
			rows.Users = append(rows.Users, u)
		}
	}
}
