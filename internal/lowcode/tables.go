package lowcode

import (
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

var zapConnectionFields = []field{fd("id", true, "connection_id", "connection id", "id"), fd("app", true, "app", "application"),
	fd("title", false, "title"), fd("label", false, "label"), fd("owner_email", false, "owner_email"), fd("owner_name", false, "owner_name"),
	fd("managed", false, "is_managed"), fd("shared", false, "is_shared"), fd("shared_with", false, "shared_with"), fd("status", false, "status"),
	fd("created", false, "created"), fd("updated", false, "last_updated")}

var zapMemberFields = []field{fd("mail", true, "email", "member email", "member", "user", "email address", "user email", "memberemail")}

// userRows turns the rows of a users file into User rows with get.
func (r *rd) userRows(i int, x *read, get func(b *binding, rw row, un *unreadable) User) {
	for _, rw := range x.t.rows {
		var un unreadable
		u := get(x.b, rw, &un)
		u.Where = Where{File: i, Line: rw.line, Unreadable: un}
		r.imp.Rows.Users = append(r.imp.Rows.Users, u)
	}
	r.files[i].rows = len(x.t.rows)
}

func n8nUser(b *binding, rw row, un *unreadable) User {
	u := User{ID: b.str(rw, "id", un), Mail: b.str(rw, "mail", un), State: "active"}
	switch {
	case b.tri(rw, "disabled", un) == Yes:
		u.State = "disabled"
	case b.tri(rw, "pending", un) == Yes:
		u.State = "pending"
	}
	return u
}

func zapMember(b *binding, rw row, un *unreadable) User {
	m := b.str(rw, "mail", un)
	return User{ID: m, Login: m, Mail: m, State: "active"}
}

func sfUser(b *binding, rw row, un *unreadable) User {
	name := b.str(rw, "username", un)
	u := User{ID: name, Login: name, Profile: b.str(rw, "profile", un), State: "unknown"}
	switch b.tri(rw, "active", un) {
	case Yes:
		u.State = "active"
	case No:
		u.State = "disabled"
	}
	return u
}

func (r *rd) zapierConnections(i int, x *read) error {
	domains := map[string]int{}
	for _, rw := range x.t.rows {
		var un unreadable
		b := x.b
		c := Connection{ID: b.str(rw, "id", &un), App: b.str(rw, "app", &un), Title: b.str(rw, "title", &un),
			OwnerEmail: strings.ToLower(b.str(rw, "owner_email", &un)), OwnerName: b.str(rw, "owner_name", &un),
			Managed: b.tri(rw, "managed", &un), Shared: b.tri(rw, "shared", &un), SharedWith: b.list(rw, "shared_with", ",;\n", &un),
			Created: b.str(rw, "created", &un), Updated: b.str(rw, "updated", &un), Status: "unknown"}
		if c.Title == "" {
			c.Title = b.str(rw, "label", &un)
		}
		switch strings.ToLower(b.str(rw, "status", &un)) {
		case "active":
			c.Status = "active"
		case "expired":
			c.Status = "expired"
		}
		c.Where = Where{File: i, Line: rw.line, Unreadable: un}
		if _, d, ok := strings.Cut(c.OwnerEmail, "@"); ok && d != "" {
			domains[d]++
		}
		r.imp.Rows.Connections = append(r.imp.Rows.Connections, c)
	}
	if len(r.imp.Rows.Connections) > MaxRows {
		return refuse(x.file, 0, catTooLarge, "more than %d connections; the limit is %d", MaxRows, MaxRows)
	}
	r.files[i].rows = len(x.t.rows)
	if len(domains) > 1 {
		top, topN := "", 0
		for d, n := range domains {
			if n > topN || n == topN && d < top {
				top, topN = d, n
			}
		}
		out := 0
		for d, n := range domains {
			if d != top {
				out += n
			}
		}
		r.notef("%d connection owner addresses are outside the main domain of the owners (an account can hold several domains)", out)
	}
	return nil
}

// truthy reads a cell that holds a boolean as text or as JSON.
func truthy(n *parse.Node) bool {
	if n == nil {
		return false
	}
	switch n.Kind {
	case parse.Bool:
		return n.Value == "true"
	case parse.String:
		switch strings.ToLower(strings.TrimSpace(n.Value)) {
		case "true", "yes", "1":
			return true
		}
	}
	return false
}
