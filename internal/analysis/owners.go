package analysis

import (
	"cmp"
	"slices"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// sharedAccounts are system and service accounts: never an owner.
var sharedAccounts = map[string]bool{"root": true, "admin": true, "administrator": true, "ubuntu": true, "ec2-user": true,
	"runner": true, "build": true, "ci": true, "jenkins": true, "docker": true, "nobody": true, "www-data": true}

// personLike: an account name that could be a person's, not a shared or
// service account.
func personLike(acct string) bool {
	a := strings.ToLower(strings.TrimSpace(acct))
	if a == "" || len(a) > 64 || strings.HasPrefix(a, "_") || strings.HasPrefix(a, "svc") ||
		strings.Contains(a, "[bot]") || strings.HasSuffix(a, "bot") || strings.HasPrefix(a, "github-actions") ||
		strings.Contains(a, "noreply") || strings.Contains(a, "no-reply") {
		return false
	}
	local, _, _ := strings.Cut(a, "@")
	if sharedAccounts[local] {
		return false
	}
	for _, r := range a {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("._-@+", r)) {
			return false
		}
	}
	return true
}

// attributeOwners sets each agent's owner, in order: an owner the SaaS export
// declared, the config file's OS user (through owners.csv), the most frequent
// commit author of a repository agent's file. An agent with none raises MS-100.
func (w *world) attributeOwners() {
	for _, a := range w.agents {
		if isSaaS(a) {
			w.saasOwner(a)
			continue
		}
		if isLowCode(a) {
			w.lowcodeOwner(a)
			continue
		}
		if isObserved(a) {
			continue
		}
		if a.OwnerSource == model.OwnerSaaSDeclared && a.Owner != "" {
			continue
		}
		a.Owner, a.OwnerSource = "", model.OwnerNone
		if isCloud(a) {
			if w.cloudOwner(a) {
				continue
			}
		}
		if o, ok := w.byAccount(a.OSUser.Raw()); ok {
			w.setOwner(a, o, model.OwnerFileOwner)
			continue
		}
		if author := w.topAuthor(a); author != "" {
			if o, ok := w.byAccount(author); ok {
				w.setOwner(a, o, model.OwnerCommitAuthor)
				continue
			}
		}
		note := ""
		if isCloud(a) {
			note = cloudOwnerNote(a)
		}
		w.emit("MS-100", a.ID, model.Medium, "", "no owner found for agent "+a.Name.Raw()+note, a.Evidence)
	}
	// Observations come last: they take the owners their host's agents have.
	for _, a := range w.agents {
		if isObserved(a) {
			w.networkOwner(a)
		}
	}
}

func (w *world) setOwner(a *model.Agent, o model.Owner, src model.OwnerSource) {
	a.Owner, a.OwnerSource = o.ID, src
	w.newOwner = append(w.newOwner, o)
}

// byAccount maps an OS account or e-mail to an owner. owners.csv wins; a
// shared account is never an owner, whether listed as shared or not.
func (w *world) byAccount(acct string) (model.Owner, bool) {
	acct = strings.TrimSpace(acct)
	if acct == "" {
		return model.Owner{}, false
	}
	if !personLike(acct) {
		return model.Owner{}, false
	}
	for _, e := range w.in.Owners {
		if !strings.EqualFold(strings.TrimSpace(e.Account), acct) {
			continue
		}
		if e.Shared {
			return model.Owner{}, false
		}
		principal := e.Principal.Raw()
		if principal == "" {
			principal = "account:" + strings.ToLower(acct)
		}
		return w.owner(principal, e.Name, e.Team), true
	}
	return w.owner("account:"+strings.ToLower(acct), model.T(acct), model.Text{}), true
}

func (w *world) owner(principal string, name, team model.Text) model.Owner {
	return model.Owner{Common: model.Common{ID: model.OwnerID(w.tenant, principal), Kind: model.KindOwner, Tenant: w.tenant,
		Confidence: model.Inferred, Evidence: []model.Evidence{{Pointer: model.T("owner attribution")}}},
		Principal: model.T(principal), Name: name, Team: team}
}

const maxCommitCount = 1_000_000

// topAuthor is the most frequent person author of the files an agent was
// found in (ties go to the alphabetically first address).
func (w *world) topAuthor(a *model.Agent) string {
	files := map[string]bool{}
	for _, e := range a.Evidence {
		if p := strings.TrimPrefix(strings.ReplaceAll(e.Path.Raw(), `\`, "/"), "./"); p != "" {
			files[p] = true
		}
	}
	authors := w.in.Authors
	if own, ok := w.in.AgentAuthors[a.ID]; ok {
		authors = own
	}
	count := map[string]int{}
	for _, c := range authors {
		if !personLike(c.Email) {
			continue
		}
		for _, f := range c.Files {
			if files[strings.TrimPrefix(f, "./")] {
				count[strings.ToLower(c.Email)] += min(max(c.Count, 1), maxCommitCount)
				break
			}
		}
	}
	var names []string
	for k := range count {
		names = append(names, k)
	}
	slices.SortFunc(names, func(x, y string) int { return cmp.Or(cmp.Compare(count[y], count[x]), cmp.Compare(x, y)) })
	if len(names) == 0 {
		return ""
	}
	return names[0]
}
