package saas

import (
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// The members are those of the Okta API responses. Members that are not named
// here are dropped while the file is read: an app's credentials, settings and
// profile can hold a client secret, a password or a user name.
var oktaSpecs = map[Kind][]field{
	OktaApps: {
		f("id", true, "id"), f("label", true, "label"), f("status", true, "status"),
		f("orn", false, "orn"), f("name", false, "name"), f("signOnMode", false, "signOnMode"),
		f("created", false, "created"), f("updated", false, "lastUpdated"),
		f("credentials", false, "credentials"), f("settings", false, "settings"), f("links", false, "_links"),
		f("clientID", false, "credentials.oauthClient.client_id"),
		f("applicationType", false, "settings.oauthClient.application_type"),
		f("grantTypes", false, "settings.oauthClient.grant_types"),
	},
	OktaGrants: {
		f("clientId", true, "clientId"), f("scopeId", true, "scopeId"), f("status", true, "status"),
		f("id", false, "id"), f("source", false, "source"), f("userId", false, "userId"),
		f("createdBy", false, "createdBy"), f("created", false, "created"), f("links", false, "_links"),
	},
	OktaUsers: {
		f("id", true, "id"), f("status", true, "status"), f("profile", false, "profile"), f("links", false, "_links"),
		f("login", false, "profile.login"), f("email", false, "profile.email"),
	},
	OktaOwners: {
		f("orn", true, "parentResourceOrn"), f("principals", true, "principals"), f("links", false, "_links"),
	},
	OktaAIAgents: {
		f("id", true, "id"), f("profile", true, "profile"),
		f("status", false, "status"), f("source", false, "source"),
		f("oauthClient", false, "oauthClient"), f("signOn", false, "signOnProvider"), f("links", false, "_links"),
	},
}

func readOkta(k Kind, b *binding, file int, rows *Rows) {
	for _, l := range b.t.links {
		if !b.checkHost(l, 1) {
			return
		}
	}
	for _, rw := range b.t.rows {
		var un unreadable
		if !b.oktaHost(rw, &un) {
			return
		}
		where := func() Where { return Where{File: file, Line: rw.line, Unreadable: un} }
		switch k {
		case OktaApps:
			a := OktaApp{ID: b.str(rw, "id", &un), ORN: b.str(rw, "orn", &un), Name: b.str(rw, "name", &un), Label: b.str(rw, "label", &un),
				Status: b.str(rw, "status", &un), SignOnMode: b.str(rw, "signOnMode", &un), Created: b.str(rw, "created", &un),
				Updated: b.str(rw, "updated", &un)}
			a.ClientID = firstText(b.nested(rw, "credentials", &un, "oauthClient", "client_id"), b.str(rw, "clientID", &un))
			a.ApplicationType = firstText(b.nested(rw, "settings", &un, "oauthClient", "application_type"), b.str(rw, "applicationType", &un))
			if g := at(b.get(rw, "settings"), "oauthClient", "grant_types"); g != nil {
				a.GrantTypes = textList(g, "settings", &un)
			} else {
				a.GrantTypes = b.list(rw, "grantTypes", " ,", &un)
			}
			a.Where = where()
			rows.OktaApps = append(rows.OktaApps, a)
		case OktaGrants:
			g := OktaGrant{ID: b.str(rw, "id", &un), AppID: b.str(rw, "clientId", &un), ScopeID: b.str(rw, "scopeId", &un),
				Status: b.str(rw, "status", &un), Source: b.str(rw, "source", &un), UserID: b.str(rw, "userId", &un),
				Created: b.str(rw, "created", &un)}
			if n := b.get(rw, "createdBy"); n != nil && n.Kind == parse.Map {
				g.CreatedBy = strAt(n, "createdBy", &un, "id")
			} else {
				g.CreatedBy = b.str(rw, "createdBy", &un)
			}
			if strings.EqualFold(g.Status, "ACTIVE") && !strings.EqualFold(g.Source, "ADMIN") && !strings.EqualFold(g.Source, "END_USER") {
				un.add("source") // read as an admin grant, the riskier reading
			}
			g.Where = where()
			rows.OktaGrants = append(rows.OktaGrants, g)
		case OktaUsers:
			u := User{ID: b.str(rw, "id", &un)}
			u.Login = firstText(b.nested(rw, "profile", &un, "login"), b.str(rw, "login", &un))
			u.Mail = firstText(b.nested(rw, "profile", &un, "email"), b.str(rw, "email", &un))
			switch strings.ToUpper(b.str(rw, "status", &un)) {
			case "SUSPENDED":
				u.State = "disabled"
			case "DEPROVISIONED":
				u.State = "departed"
			case "STAGED", "PROVISIONED", "ACTIVE", "RECOVERY", "PASSWORD_EXPIRED", "LOCKED_OUT":
				u.State = "active"
			default:
				u.State = "unknown"
				un.add("status")
			}
			u.Where = where()
			rows.Users = append(rows.Users, u)
		case OktaOwners:
			orn := b.str(rw, "orn", &un)
			ps := b.get(rw, "principals")
			if ps == nil || blank(ps) {
				continue
			}
			if ps.Kind != parse.List {
				un.add("principals")
				ps = nil
			}
			if ps == nil {
				rows.OktaOwners = append(rows.OktaOwners, OktaOwner{Where: where(), App: orn, PrincipalType: "unknown"})
				continue
			}
			for _, p := range ps.Items {
				var pu unreadable
				o := OktaOwner{App: orn}
				if p.Kind != parse.Map {
					pu.add("principals")
					o.PrincipalType = "unknown"
				} else {
					o.PrincipalID = strAt(p, "principals", &pu, "id")
					o.PrincipalType = strings.ToLower(strAt(p, "principals", &pu, "type"))
					o.Email = strAt(p, "principals", &pu, "profile", "email")
					o.Name = strAt(p, "principals", &pu, "profile", "name")
				}
				if o.PrincipalType == "" {
					o.PrincipalType = "unknown"
				}
				o.Where = Where{File: file, Line: rw.line, Unreadable: append(append(unreadable{}, un...), pu...)}
				rows.OktaOwners = append(rows.OktaOwners, o)
			}
		case OktaAIAgents:
			a := OktaAIAgent{ID: b.str(rw, "id", &un), Status: b.str(rw, "status", &un), Source: b.str(rw, "source", &un)}
			a.Name = b.nested(rw, "profile", &un, "name")
			a.Platform = b.nested(rw, "profile", &un, "platform")
			a.ClientID = b.nested(rw, "oauthClient", &un, "clientId")
			a.AppInstanceID = b.nested(rw, "signOn", &un, "appInstanceId")
			a.Where = where()
			rows.OktaAIAgents = append(rows.OktaAIAgents, a)
		}
	}
	if n := len(b.t.rows); n > 0 && n%200 == 0 {
		b.notices = append(b.notices, sprintf("%s: the file holds %d rows, a multiple of 200 (the users default limit); a page may be missing and Okta responses carry no marker for it", k, n))
	}
}

func firstText(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// textList reads a JSON list of texts; anything else is unreadable.
func textList(n *parse.Node, name string, un *unreadable) []string {
	if n.Kind == parse.Null {
		return nil
	}
	if n.Kind != parse.List {
		un.add(name)
		return nil
	}
	var out []string
	for _, it := range n.Items {
		if v, ok := scalar(it); ok && v != "" && it.Kind != parse.Null {
			out = append(out, v)
		} else {
			un.add(name)
		}
	}
	return out
}

// oktaHost refuses the set when a row's own link names another Okta org. Only
// the self link is compared: an app's logo links point to a static host.
func (b *binding) oktaHost(rw row, un *unreadable) bool {
	n := b.get(rw, "links")
	if n == nil || n.Kind != parse.Map {
		return true
	}
	self := at(n, "self", "href")
	if self == nil || self.Kind != parse.String {
		return true
	}
	return b.checkHost(self.Value, rw.line)
}

// checkHost refuses a link to another Okta org. A link that is not an absolute
// URL says nothing.
func (b *binding) checkHost(href string, line int) bool {
	host := hostOf(href)
	if host == "" {
		return true
	}
	b.hosts++
	if !strings.EqualFold(host, b.account) {
		b.err = refuse(b.file, line, "line %d: the link host is %s and the account is %s; this export is from another Okta org", line, quote(host), quote(b.account))
		return false
	}
	return true
}

// hostOf returns the host name of an absolute http or https URL, without the
// port, or "" for anything else. It parses text only and never fetches it.
func hostOf(u string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(u), "https://")
	if !ok {
		if rest, ok = strings.CutPrefix(strings.TrimSpace(u), "http://"); !ok {
			return ""
		}
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.LastIndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(rest)
}
