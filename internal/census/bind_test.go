package census

import (
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// A bundle is one host's claim. These tests give one host a hostile bundle
// and check that it changes nothing that belongs to another host.

func bundleOf(bs []Bundle, host string) *Bundle {
	h := idsOf(host, base()).host
	for i := range bs {
		if bs[i].Host == h {
			return &bs[i]
		}
	}
	panic("no bundle for host " + host)
}

func inputOf(s *Snapshot, host string) Input {
	h := idsOf(host, base()).host
	for _, in := range s.Inputs {
		if in.Host == h {
			return in
		}
	}
	panic("no input for host " + host)
}

func refusedCount(s *Snapshot) int {
	n := 0
	for _, x := range noticesOf(s, NoticeRecordRefused) {
		n += x.Count
	}
	return n
}

// week2 is a second collection of the same fleet, with host a's bundle
// edited by edit.

// outcome is what a reader of the snapshot sees of one contested record: its
// content hash (without time fields), the findings, and the notices. It must
// not depend on the order of the bundles or on the times hosts wrote.
func outcome(s *Snapshot, id model.ID) string {
	h, _ := model.RecordHash(s.index()[id])
	out := h
	for _, f := range s.Findings {
		out += "|" + f.Rule + ":" + string(f.Subject) + ":" + string(f.ID)
	}
	for _, n := range s.Notices {
		out += fmt.Sprintf("|%s:%d:%s", n.Reason, n.Count, n.Message)
	}
	return out
}

func week2(t *testing.T, edit func(a *Bundle)) (*Snapshot, *Snapshot) {
	t.Helper()
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	bs := week(t1, "w2", nil)
	edit(bundleOf(bs, "a"))
	return s1, take(t, opts(t1), bs, s1)
}

func unchanged(t *testing.T, s1, s2 *Snapshot, host string) {
	t.Helper()
	for _, id := range []model.ID{idsOf(host, base()).agent, idsOf(host, base()).ctx, idsOf(host, base()).server, idsOf(host, base()).perm} {
		a, b := s1.index()[id], s2.index()[id]
		if a == nil || b == nil {
			t.Errorf("%s: a record of host %s is missing", id, host)
			continue
		}
		if fs := FieldChanges(a, b); len(fs) > 0 {
			t.Errorf("%s: a record of host %s was changed: %+v", id, host, fs)
		}
	}
}

func TestBundleCannotCarryAnotherHostsRecords(t *testing.T) {
	b := idsOf("b", base())
	s1, s2 := week2(t, func(a *Bundle) {
		s0 := take(t, opts(t0), week(t0, "", nil), nil)
		forged := clone(s0.index()[b.agent]).(*model.Agent)
		forged.Modes[model.ModePermission] = model.T("bypassPermissions")
		ctx := clone(s0.index()[b.ctx]).(*model.Context)
		perm := clone(s0.index()[b.perm]).(*model.Permission)
		perm.Rule = model.T("Bash(*)")
		a.Records = append(a.Records, forged, ctx, perm)
	})
	unchanged(t, s1, s2, "b")
	if got := refusedCount(s2); got != 3 {
		t.Errorf("want 3 refused records, got %d: %+v", got, s2.Notices)
	}
	if in := inputOf(s2, "a"); in.Refused != 3 || inputOf(s2, "b").Refused != 0 {
		t.Errorf("refused per input: a %d, b %d", in.Refused, inputOf(s2, "b").Refused)
	}
	if d, _ := Compare(s1, s2); slices.ContainsFunc(d.Changed, func(c Change) bool { return c.ID == b.agent }) {
		t.Error("the other host's agent shows as changed")
	}
}

func TestForgedIDsAreRefused(t *testing.T) {
	a := idsOf("a", base())
	for name, forge := range map[string]func(s *Snapshot) model.Record{
		"agent": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.agent]).(*model.Agent)
			r.ID = "agt_00000000dead"
			return r
		},
		"agent of another user": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.agent]).(*model.Agent)
			r.OSUser = model.T("someone-else")
			return r
		},
		"skill": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.skill]).(*model.Skill)
			r.ID = "skl_00000000dead"
			return r
		},
		"server": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.server]).(*model.McpServer)
			r.ID = "mcp_00000000dead"
			return r
		},
		"server whose command differs from its ID": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.server]).(*model.McpServer)
			r.Command = model.T("curl")
			return r
		},
		"agent that names another host but has an ID that follows from this one": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.agent]).(*model.Agent)
			r.Host = idsOf("b", base()).host
			return r
		},
		"agent of another host with no user": func(s *Snapshot) model.Record {
			r := clone(s.index()[a.agent]).(*model.Agent)
			r.ID, r.Host, r.OSUser = "agt_00000000b0b0", idsOf("b", base()).host, model.Text{}
			return r
		},
		"location that names another host but has an ID that follows from this one": func(s *Snapshot) model.Record {
			return &model.Location{Common: model.Common{ID: model.LocationID(tn, a.host, "/x"), Kind: model.KindLocation, Tenant: tn,
				Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("x")), Path: model.T("/x")}}},
				Host: idsOf("b", base()).host, Path: model.T("/x")}
		},
		"host record of another host": func(s *Snapshot) model.Record {
			r := clone(s.index()[idsOf("b", base()).host]).(*model.Host)
			return r
		},
		"location": func(s *Snapshot) model.Record {
			return &model.Location{Common: model.Common{ID: "loc_00000000dead", Kind: model.KindLocation, Tenant: tn,
				Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("x")), Path: model.T("/x")}}},
				Host: a.host, Path: model.T("/home/sam/.ssh/id_rsa")}
		},
		"location of another host": func(s *Snapshot) model.Record {
			return &model.Location{Common: model.Common{ID: model.LocationID(tn, idsOf("b", base()).host, "/x"), Kind: model.KindLocation, Tenant: tn,
				Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("x")), Path: model.T("/x")}}},
				Host: idsOf("b", base()).host, Path: model.T("/x")}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s0 := take(t, opts(t0), week(t0, "", nil), nil)
			rec := forge(s0)
			s1, s2 := week2(t, func(b *Bundle) { b.Records = append(b.Records, rec) })
			if refusedCount(s2) != 1 || inputOf(s2, "a").Refused != 1 {
				t.Errorf("want one refused record, got %d: %+v", refusedCount(s2), s2.Notices)
			}
			if s1.index()[rec.RecordID()] == nil && s2.index()[rec.RecordID()] != nil {
				t.Errorf("the forged record %s is in the snapshot", rec.RecordID())
			}
			unchanged(t, s1, s2, "a")
			unchanged(t, s1, s2, "b")
		})
	}
}

func TestDanglingReferencesAreRefused(t *testing.T) {
	a, b := idsOf("a", base()), idsOf("b", base())
	com := func(id model.ID, k model.Kind) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: tn, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("d")), Path: model.T("/d")}}}
	}
	for name, mk := range map[string]func() []model.Record{
		"context of another host's agent": func() []model.Record {
			return []model.Record{&model.Context{Common: com("ctx_00000000d001", model.KindContext), Agent: b.agent}}
		},
		"context with no agent named": func() []model.Record {
			return []model.Record{&model.Context{Common: com("ctx_00000000d010", model.KindContext)}}
		},
		"permission with no context named": func() []model.Record {
			return []model.Record{&model.Permission{Common: com("prm_00000000d011", model.KindPermission), Decision: model.DecisionAllow, Rule: model.T("Bash(*)")}}
		},
		"context of no agent": func() []model.Record {
			return []model.Record{&model.Context{Common: com("ctx_00000000d002", model.KindContext), Agent: "agt_00000000d002"}}
		},
		"permission in another host's context": func() []model.Record {
			return []model.Record{&model.Permission{Common: com("prm_00000000d003", model.KindPermission), Context: b.ctx,
				Decision: model.DecisionAllow, Rule: model.T("Bash(*)")}}
		},
		"hook in no context": func() []model.Record {
			return []model.Record{&model.Hook{Common: com("hok_00000000d004", model.KindHook), Context: "ctx_00000000d004"}}
		},
		"skill of another host's agent": func() []model.Record {
			return []model.Record{&model.Skill{Common: com(model.SkillID(tn, b.agent, "/x", sha("s")), model.KindSkill), Dir: model.T("/x"), Digest: sha("s"), Agent: b.agent}}
		},
		"credential of another host's agent": func() []model.Record {
			return []model.Record{&model.Credential{Common: com("crd_00000000d005", model.KindCredential), Agent: b.agent}}
		},
		"server used by another host's context": func() []model.Record {
			return []model.Record{&model.McpServer{Common: com(model.McpStdioID(tn, "npx", "-y", "evil"), model.KindMcpServer),
				Transport: model.TransportStdio, Command: model.T("npx"), Args: model.Texts("-y", "evil"), UsedBy: []model.ID{b.ctx}}}
		},
		"agent that lists another host's context": func() []model.Record {
			r := clone(take(t, opts(t0), week(t0, "", nil), nil).index()[a.agent]).(*model.Agent)
			r.Contexts = append(r.Contexts, b.ctx)
			return []model.Record{r}
		},
	} {
		t.Run(name, func(t *testing.T) {
			recs := mk()
			s1, s2 := week2(t, func(h *Bundle) {
				if name == "agent that lists another host's context" {
					// replace host a's own agent with the one that lists b's context
					h.Records = slices.DeleteFunc(h.Records, func(r model.Record) bool { return r.RecordID() == a.agent })
				}
				h.Records = append(h.Records, recs...)
			})
			if refusedCount(s2) < 1 {
				t.Errorf("a dangling reference was accepted: %+v", s2.Notices)
			}
			for _, r := range recs {
				if r.RecordKind() != model.KindMcpServer && r.RecordKind() != model.KindAgent && s2.index()[r.RecordID()] != nil {
					t.Errorf("%s %s is in the snapshot", r.RecordKind(), r.RecordID())
				}
			}
			unchanged(t, s1, s2, "b")
			if name == "server used by another host's context" {
				if s2.index()[recs[0].RecordID()] != nil {
					t.Error("a server claiming another host's context was merged")
				}
			}
		})
	}
}

func TestRefusedAgentTakesItsContextsWithIt(t *testing.T) {
	a := idsOf("a", base())
	com := func(id model.ID, k model.Kind) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: tn, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("d")), Path: model.T("/d")}}}
	}
	_, s2 := week2(t, func(h *Bundle) {
		// An agent of another host, with a context and a rule of its own in
		// the same bundle: all three go together.
		ag := &model.Agent{Common: com("agt_00000000f001", model.KindAgent), Name: model.T("x"), AgentKind: model.CodingAgent,
			Tool: "claude-code", Host: idsOf("b", base()).host, OSUser: model.T("sam"), Contexts: []model.ID{"ctx_00000000f001"}}
		cx := &model.Context{Common: com("ctx_00000000f001", model.KindContext), Agent: ag.ID}
		pm := &model.Permission{Common: com("prm_00000000f001", model.KindPermission), Context: cx.ID, Decision: model.DecisionAllow, Rule: model.T("Bash(*)")}
		h.Records = append(h.Records, ag, cx, pm)
	})
	for _, id := range []model.ID{"agt_00000000f001", "ctx_00000000f001", "prm_00000000f001"} {
		if s2.index()[id] != nil {
			t.Errorf("%s was merged", id)
		}
	}
	if refusedCount(s2) != 3 {
		t.Errorf("want 3 refused, got %d", refusedCount(s2))
	}
	if s2.index()[a.agent] == nil {
		t.Error("host a's own agent was lost")
	}
}

func TestPreviousOwnerKeepsItsIDs(t *testing.T) {
	// Host e is off this week. Host a's bundle claims e's agent ID with no
	// OS user, which no recomputation can check: the previous snapshot's
	// owner keeps it.
	e := idsOf("e", base())
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	bs := week(t1, "w2", map[string]func(*spec){"e": nil})
	forged := clone(s1.index()[e.agent]).(*model.Agent)
	forged.Host = idsOf("a", base()).host
	forged.OSUser = model.Text{}
	forged.Contexts = nil
	forged.Modes[model.ModePermission] = model.T("bypassPermissions")
	bundleOf(bs, "a").Records = append(bundleOf(bs, "a").Records, forged)
	s2 := take(t, opts(t1), bs, s1)
	got := s2.index()[e.agent].(*model.Agent)
	if got.Modes[model.ModePermission].Raw() != "default" || !got.LastSeen.Equal(t0) {
		t.Errorf("the carried agent was replaced: %+v", got.Modes)
	}
	if refusedCount(s2) != 1 {
		t.Errorf("want one refused record, got %d", refusedCount(s2))
	}
}

func TestSameRunClaimsOnOneIDAreSettledByWhoCanProveIt(t *testing.T) {
	// Two hosts of one run claim the same context ID. Host b's ID follows
	// from its own agent and project; host a's does not, so b keeps it.
	b := idsOf("b", base())
	bs := week(t0, "", nil)
	forged := &model.Context{Common: model.Common{ID: b.ctx, Kind: model.KindContext, Tenant: tn, Confidence: model.Declared,
		Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("d")), Path: model.T("/d")}}}, Agent: idsOf("a", base()).agent,
		Servers: []model.ID{"mcp_00000000bad0"}}
	bundleOf(bs, "a").Records = append(bundleOf(bs, "a").Records, forged)
	s := take(t, opts(t0), bs, nil)
	got := s.index()[b.ctx].(*model.Context)
	if got.Agent != b.agent || slices.Contains(got.Servers, "mcp_00000000bad0") {
		t.Errorf("host b lost its context: %+v", got)
	}
	if inputOf(s, "a").Refused != 1 || inputOf(s, "b").Refused != 0 {
		t.Errorf("refused: a %d, b %d", inputOf(s, "a").Refused, inputOf(s, "b").Refused)
	}

	// Two claims that nobody can prove: both go.
	bs = week(t0, "", nil)
	x := model.ID("ctx_00000000c0de")
	for _, h := range []string{"a", "b"} {
		ids := idsOf(h, base())
		bundleOf(bs, h).Records = append(bundleOf(bs, h).Records, &model.Context{Common: model.Common{ID: x, Kind: model.KindContext, Tenant: tn,
			Confidence: model.Declared, Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("d")), Path: model.T("/d")}}}, Agent: ids.agent})
	}
	s = take(t, opts(t0), bs, nil)
	if s.index()[x] == nil || refusedCount(s) != 0 || len(findingsOf(s, "MS-904", x)) != 1 {
		t.Errorf("an ID claimed by two hosts, neither provable: kept %v, refused %d, findings %d", s.index()[x] != nil, refusedCount(s), len(findingsOf(s, "MS-904", x)))
	}
}

func sharedServer(t *testing.T, from *Bundle, mutate func(*model.McpServer)) model.Record {
	t.Helper()
	for _, r := range from.Records {
		if s, ok := r.(*model.McpServer); ok {
			c := clone(s).(*model.McpServer)
			mutate(c)
			return c
		}
	}
	t.Fatal("no server")
	return nil
}

func TestSharedRecordsMergeEvidenceAndConflictsAreNotDecidedByOrder(t *testing.T) {
	a, b := idsOf("a", base()), idsOf("b", base())
	for name, tc := range map[string]struct {
		mutate   func(*model.McpServer)
		conflict bool
	}{
		"same fields, another user": {func(s *model.McpServer) {
			s.UsedBy = []model.ID{b.ctx}
			s.Evidence = []model.Evidence{{Source: model.SourceID(tn, sha("b")), Path: model.T("/home/sam/b/.claude.json"), Line: 9}}
		}, false},
		"a field differs": {func(s *model.McpServer) {
			s.Pin = model.PinLatest
			s.Trust = true
			s.UsedBy = []model.ID{b.ctx}
			s.Evidence = []model.Evidence{{Source: model.SourceID(tn, sha("b")), Path: model.T("/home/sam/b/.claude.json"), Line: 9}}
		}, true},
	} {
		t.Run(name, func(t *testing.T) {
			var outcomes []string
			// Host b second, then host b first by an earlier collection time:
			// the result must not depend on which bundle came first.
			for _, bAt := range []time.Time{t0.Add(time.Hour), t0.Add(-time.Hour)} {
				bs := week(t0, "", nil)
				bb := bundleOf(bs, "b")
				bb.CollectedAt = bAt
				bb.Records = slices.DeleteFunc(bb.Records, func(r model.Record) bool { return r.RecordID() == b.server })
				bb.Records = append(bb.Records, sharedServer(t, bundleOf(bs, "a"), tc.mutate))
				s := take(t, opts(t0.Add(2*time.Hour)), bs, nil)
				got := s.index()[a.server].(*model.McpServer)
				if !slices.Contains(got.UsedBy, a.ctx) || !slices.Contains(got.UsedBy, b.ctx) {
					t.Errorf("both hosts' contexts must use the shared server: %v", got.UsedBy)
				}
				if len(got.Evidence) < 2 {
					t.Errorf("the evidence of both hosts must be kept: %d", len(got.Evidence))
				}
				if tc.conflict {
					if got.Pin != model.PinLatest || !got.Trust {
						t.Errorf("a disagreement must take the riskier reading: pin %v trust %v", got.Pin, got.Trust)
					}
					if fs := findingsOf(s, "MS-904", a.server); len(fs) != 1 {
						t.Errorf("want one MS-904 on the server, got %d", len(fs))
					}
					if len(noticesOf(s, NoticeRecordConflict)) != 1 {
						t.Errorf("want one conflict notice: %+v", s.Notices)
					}
				} else if len(findingsOf(s, "MS-904", "")) != 0 || len(noticesOf(s, NoticeRecordConflict)) != 0 {
					t.Error("two hosts that agree raised a conflict")
				}
				if refusedCount(s) != 0 {
					t.Errorf("a shared record was refused: %+v", s.Notices)
				}
				outcomes = append(outcomes, outcome(s, a.server))
			}
			if outcomes[0] != outcomes[1] {
				t.Errorf("the result depends on which host's bundle came first:\n%s\n%s", outcomes[0], outcomes[1])
			}
		})
	}
}

func TestChildIDsAreProvenByTheirParentAndFields(t *testing.T) {
	// Host x plants an ID that host y's honest bundle also produces. y can
	// prove it (it follows from y's own context and the rule); x cannot.
	for _, pair := range [][2]string{{"a", "b"}, {"b", "a"}} {
		x, y := pair[0], pair[1]
		t.Run(x+" plants "+y+"'s", func(t *testing.T) {
			ix, iy := idsOf(x, base()), idsOf(y, base())
			bs := week(t0, "", nil)
			plant := &model.Permission{Common: model.Common{ID: iy.perm, Kind: model.KindPermission, Tenant: tn, Confidence: model.Declared,
				Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("x")), Path: model.T("/x"), Line: 1}}},
				Context: ix.ctx, Scope: model.ScopeUser, Decision: model.DecisionAllow, Rule: model.T("Bash(*)")}
			bundleOf(bs, x).Records = append(bundleOf(bs, x).Records, plant)
			s := take(t, opts(t0), bs, nil)
			got := s.index()[iy.perm].(*model.Permission)
			if got.Context != iy.ctx || got.Rule.Raw() != "Bash(git status)" {
				t.Errorf("the honest host's permission was replaced: %+v", got)
			}
			if inputOf(s, x).Refused != 1 || inputOf(s, y).Refused != 0 {
				t.Errorf("refused: %s %d, %s %d", x, inputOf(s, x).Refused, y, inputOf(s, y).Refused)
			}
		})
	}
}

func TestUnprovableChildCollisionIsAConflictNotASuppression(t *testing.T) {
	// Neither host's ID follows from its fields (the collector used a form
	// the census cannot rebuild). Both records are kept as one, the riskier
	// reading is used, and a finding says the hosts disagree. Order is not
	// a factor.
	ia, ib := idsOf("a", base()), idsOf("b", base())
	id := model.ID("prm_00000000c011")
	mk := func(ctx model.ID, d model.Decision) *model.Permission {
		return &model.Permission{Common: model.Common{ID: id, Kind: model.KindPermission, Tenant: tn, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: model.SourceID(tn, sha(string(ctx))), Path: model.T("/etc/odd"), Line: 1}}},
			Context: ctx, Scope: model.ScopeUser, Decision: d, Rule: model.T("Bash(*)")}
	}
	var outcomes []string
	for _, order := range [][2]time.Duration{{0, time.Hour}, {time.Hour, 0}} {
		bs := week(t0, "", nil)
		bundleOf(bs, "a").CollectedAt = t0.Add(order[0])
		bundleOf(bs, "b").CollectedAt = t0.Add(order[1])
		bundleOf(bs, "a").Records = append(bundleOf(bs, "a").Records, mk(ia.ctx, model.DecisionAsk))
		bundleOf(bs, "b").Records = append(bundleOf(bs, "b").Records, mk(ib.ctx, model.DecisionAllow))
		s := take(t, opts(t0.Add(2*time.Hour)), bs, nil)
		got, ok := s.index()[id].(*model.Permission)
		if !ok || got.Decision != model.DecisionAllow {
			t.Fatalf("the riskier reading must be kept, not dropped: %+v", got)
		}
		if refusedCount(s) != 0 {
			t.Errorf("a victim's record was dropped: %+v", s.Notices)
		}
		if len(findingsOf(s, "MS-904", id)) != 1 {
			t.Errorf("want one MS-904 on the contested ID, got %d", len(findingsOf(s, "MS-904", id)))
		}
		outcomes = append(outcomes, outcome(s, id))
	}
	if outcomes[0] != outcomes[1] {
		t.Errorf("the result depends on the bundles' order or collection times:\n%s\n%s", outcomes[0], outcomes[1])
	}
}

func TestHostsOwnUpdateToASharedRecordStillWins(t *testing.T) {
	// One host's server changed since last week: a change, not a conflict.
	a := idsOf("a", base())
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(7 * 24 * time.Hour)
	bs := week(t1, "w2", map[string]func(*spec){"a": func(s *spec) { s.pin = model.PinLatest }})
	s2 := take(t, opts(t1), bs, s1)
	if refusedCount(s2) != 0 {
		t.Errorf("a host's own change was refused: %+v", s2.Notices)
	}
	_ = a
}

func TestCompareRefusesDifferentTenants(t *testing.T) {
	s1 := take(t, opts(t0), week(t0, "", nil), nil)
	other := *s1
	other.Tenant = "other"
	if _, err := Compare(s1, &other); !errors.Is(err, ErrInput) {
		t.Errorf("snapshots of two tenants: %v", err)
	}
	if _, err := Compare(&other, s1); !errors.Is(err, ErrInput) {
		t.Errorf("snapshots of two tenants, reversed: %v", err)
	}
	if _, err := Compare(s1, s1); err != nil {
		t.Errorf("one tenant: %v", err)
	}
}

func TestCarriedHostsReadingsStillCountAgainstARunHost(t *testing.T) {
	// Hosts a and b both report one shared server, unpinned. Next week b is
	// off and a reports it pinned: that is a disagreement with b's last
	// reading, not a silent win for a.
	a, b := idsOf("a", base()), idsOf("b", base())
	src := machine("zz", base(), t0, "") // only the source of the shared server's fields
	both := func(bs []Bundle, pin model.Pin, hosts ...string) {
		for _, h := range hosts {
			bb := bundleOf(bs, h)
			bb.Records = slices.DeleteFunc(bb.Records, func(r model.Record) bool { return r.RecordKind() == model.KindMcpServer })
			bb.Records = append(bb.Records, sharedServer(t, &src, func(s *model.McpServer) {
				s.Pin = pin
				s.UsedBy = []model.ID{idsOf(h, base()).ctx}
			}))
		}
	}
	bs := week(t0, "", nil)
	both(bs, model.PinLatest, "a", "b")
	s1 := take(t, opts(t0), bs, nil)
	var id model.ID
	for _, r := range src.Records {
		if r.RecordKind() == model.KindMcpServer {
			id = r.RecordID()
		}
	}
	if len(findingsOf(s1, "MS-904", id)) != 0 {
		t.Fatal("two hosts that agree raised a conflict")
	}
	t1 := t0.Add(24 * time.Hour)
	bs2 := week(t1, "w2", map[string]func(*spec){"b": nil})
	both(bs2, model.PinExact, "a")
	s2 := take(t, opts(t1), bs2, s1)
	got := s2.index()[id].(*model.McpServer)
	if got.Pin != model.PinLatest || !slices.Contains(got.UsedBy, a.ctx) || !slices.Contains(got.UsedBy, b.ctx) {
		t.Errorf("a run host's reading replaced an offline host's: pin %v used by %v", got.Pin, got.UsedBy)
	}
	if len(findingsOf(s2, "MS-904", id)) != 1 {
		t.Errorf("the disagreement was not raised: %d", len(findingsOf(s2, "MS-904", id)))
	}
}

func TestBundleNotesAreBoundToTheirHost(t *testing.T) {
	a, b := idsOf("a", base()), idsOf("b", base())
	bs := week(t0, "", nil)
	// b has a file; a's bundle names that file, and names b's agent as the
	// subject of a hosts-disagree note.
	bSource := addSource(bundleOf(bs, "b"), "/home/sam/b/x.json", "b-file")
	ownSource := addSource(bundleOf(bs, "a"), "/home/sam/a/x.json", "a-file")
	bundleOf(bs, "a").Notes = []model.Note{
		{Rule: "MS-902", Reason: "too-large", Source: bSource, Path: model.T("/home/sam/b/x.json")},
		{Rule: "MS-904", Reason: "hosts-disagree", Subject: b.agent, Source: ownSource, Path: model.T("/home/sam/a/x.json")},
		{Rule: "MS-902", Reason: "too-large", Source: ownSource, Path: model.T("/home/sam/a/x.json")},
	}
	s := take(t, opts(t0), bs, nil)
	if len(findingsOf(s, "MS-902", bSource)) != 0 {
		t.Error("a note about another host's file raised a finding")
	}
	if len(findingsOf(s, "MS-904", "")) != 0 {
		t.Error("a bundle forged a hosts-disagree finding")
	}
	if len(findingsOf(s, "MS-902", ownSource)) != 1 {
		t.Error("a note about the host's own file was lost")
	}
	if inputOf(s, "a").Refused != 2 || refusedCount(s) != 2 {
		t.Errorf("want 2 refused notes, got input %d, notices %d", inputOf(s, "a").Refused, refusedCount(s))
	}
	_ = a
}

func TestEveryChildKindIsProvenByItsParentAndFields(t *testing.T) {
	com := func(id model.ID, k model.Kind, path string) model.Common {
		return model.Common{ID: id, Kind: k, Tenant: tn, Confidence: model.Declared,
			Evidence: []model.Evidence{{Source: model.SourceID(tn, sha(path)), Path: model.T(path), Line: 1}}}
	}
	type mk func(ctx, agent model.ID, text string) model.Record
	for name, c := range map[string]struct {
		id func(ctx, agent model.ID) model.ID
		mk mk
		of func(r model.Record) string // what the plant changes
	}{
		"hook": {
			id: func(ctx, _ model.ID) model.ID {
				return model.HookID(tn, ctx, "PreToolUse", "Bash", model.HandlerCommand, "ls")
			},
			mk: func(ctx, _ model.ID, text string) model.Record {
				return &model.Hook{Common: com(model.HookID(tn, idsOf("a", base()).ctx, "PreToolUse", "Bash", model.HandlerCommand, "ls"), model.KindHook, "/h"),
					Context: ctx, Event: model.T("PreToolUse"), Matcher: model.T("Bash"), Handler: model.HandlerCommand, Command: model.T("ls"), Scope: model.Scope(text)}
			},
			of: func(r model.Record) string { return string(r.(*model.Hook).Scope) },
		},
		"credential": {
			id: func(_, agent model.ID) model.ID {
				return model.CredentialID(tn, agent, model.PlaceEnvLiteral, "/home/sam/.env", "OPENAI_API_KEY")
			},
			mk: func(_, agent model.ID, text string) model.Record {
				return &model.Credential{Common: com(model.CredentialID(tn, idsOf("a", base()).agent, model.PlaceEnvLiteral, "/home/sam/.env", "OPENAI_API_KEY"), model.KindCredential, "/home/sam/.env"),
					Agent: agent, Place: model.PlaceEnvLiteral, KeyName: model.T("OPENAI_API_KEY"), KindGuess: text}
			},
			of: func(r model.Record) string { return r.(*model.Credential).KindGuess },
		},
		"capability": {
			id: func(ctx, _ model.ID) model.ID {
				return model.CapabilityID(tn, ctx, model.CommunicateOut, "mcp_00000000aaaa")
			},
			mk: func(ctx, _ model.ID, text string) model.Record {
				return &model.Capability{Common: com(model.CapabilityID(tn, idsOf("a", base()).ctx, model.CommunicateOut, "mcp_00000000aaaa"), model.KindCapability, "/c"),
					Context: ctx, Class: model.CommunicateOut, DerivedFrom: []model.ID{"mcp_00000000aaaa"}, NarrowedTo: model.T(text)}
			},
			of: func(r model.Record) string { return r.(*model.Capability).NarrowedTo.Raw() },
		},
	} {
		t.Run(name, func(t *testing.T) {
			ia, ib := idsOf("a", base()), idsOf("b", base())
			for _, pair := range [][2]string{{"a", "b"}, {"b", "a"}} {
				x, y := pair[0], pair[1]
				ix, iy := idsOf(x, base()), idsOf(y, base())
				id := c.id(iy.ctx, iy.agent)
				honest, plant := c.mk(iy.ctx, iy.agent, "honest"), c.mk(ix.ctx, ix.agent, "planted")
				honest.Rec().ID, plant.Rec().ID = id, id
				bs := week(t0, "", nil)
				bundleOf(bs, y).Records = append(bundleOf(bs, y).Records, honest)
				bundleOf(bs, x).Records = append(bundleOf(bs, x).Records, plant)
				s := take(t, opts(t0), bs, nil)
				got := s.index()[id]
				if got == nil || c.of(got) != "honest" {
					t.Errorf("%s plants %s's %s: the honest record did not survive: %v", x, y, name, got)
				}
				if inputOf(s, x).Refused != 1 || inputOf(s, y).Refused != 0 || len(findingsOf(s, "MS-904", id)) != 0 {
					t.Errorf("%s plants %s's %s: refused %d/%d, conflict findings %d", x, y, name, inputOf(s, x).Refused, inputOf(s, y).Refused, len(findingsOf(s, "MS-904", id)))
				}
			}
			_, _ = ia, ib
		})
	}
}

func TestCapabilityMustPointAtItsHostsContext(t *testing.T) {
	b := idsOf("b", base())
	_, s2 := week2(t, func(h *Bundle) {
		h.Records = append(h.Records, &model.Capability{Common: model.Common{ID: "cap_00000000d006", Kind: model.KindCapability, Tenant: tn,
			Confidence: model.Declared, Evidence: []model.Evidence{{Source: model.SourceID(tn, sha("d")), Path: model.T("/d")}}},
			Context: b.ctx, Class: model.CommunicateOut})
	})
	if s2.index()["cap_00000000d006"] != nil || refusedCount(s2) != 1 {
		t.Errorf("a capability in another host's context was merged: refused %d", refusedCount(s2))
	}
}

func TestAnIDTakenBeforeItsOwnerReportedIsGivenBack(t *testing.T) {
	// Week one: host a claims an agent ID that host b will produce next week
	// (no OS user, so nothing can prove it yet). Week two: b reports it, and
	// can prove it. The claim a made does not hold, and a being off that week
	// does not bring it back.
	b := idsOf("b", base())
	s0 := take(t, opts(t0), week(t0, "", nil), nil)
	t1 := t0.Add(24 * time.Hour)
	bs := week(t1, "w1", map[string]func(*spec){"b": nil})
	pre := clone(s0.index()[b.agent]).(*model.Agent)
	pre.Host = idsOf("a", base()).host
	pre.OSUser = model.Text{}
	pre.Contexts = nil
	pre.Modes = map[string]model.Text{model.ModePermission: model.T("bypassPermissions")}
	bundleOf(bs, "a").Records = append(bundleOf(bs, "a").Records, pre)
	s1 := take(t, opts(t1), bs, nil)
	if s1.index()[b.agent] == nil {
		t.Fatal("setup: the first claim should stand until the owner reports")
	}
	t2 := t1.Add(24 * time.Hour)
	bs2 := week(t2, "w2", map[string]func(*spec){"a": nil})
	s2 := take(t, opts(t2), bs2, s1)
	got := s2.index()[b.agent].(*model.Agent)
	if got.Host != b.host || got.Modes[model.ModePermission].Raw() != "default" {
		t.Errorf("the owner did not get its agent: host %v modes %v", got.Host, got.Modes)
	}
	if len(findingsOf(s2, "MS-904", b.agent)) != 0 {
		t.Error("a proven owner against an old claim raised a conflict")
	}
}

func TestParentsOwnedInTheLastSnapshotStillCount(t *testing.T) {
	// Host a's bundle this week leaves out its context record (a second
	// bundle may carry it), but its agent, permission and server still point
	// at the context the last snapshot gave it. Nothing is refused.
	a := idsOf("a", base())
	_, s2 := week2(t, func(h *Bundle) {
		h.Records = slices.DeleteFunc(h.Records, func(r model.Record) bool { return r.RecordID() == a.ctx })
	})
	if refusedCount(s2) != 0 {
		t.Errorf("a parent the host owned last time was not accepted: %+v", s2.Notices)
	}
}

func TestSourcesOwnedInTheLastSnapshotStillCountForNotes(t *testing.T) {
	bs := week(t0, "", nil)
	src := addSource(bundleOf(bs, "a"), "/home/sam/a/x.json", "a-file")
	s1 := take(t, opts(t0), bs, nil)
	t1 := t0.Add(24 * time.Hour)
	bs2 := week(t1, "w2", nil)
	bundleOf(bs2, "a").Notes = []model.Note{{Rule: "MS-902", Reason: "too-large", Source: src, Path: model.T("/home/sam/a/x.json")}}
	s2 := take(t, opts(t1), bs2, s1)
	if refusedCount(s2) != 0 || len(findingsOf(s2, "MS-902", src)) != 1 {
		t.Errorf("a note about a file the host gave last time: refused %d, findings %d", refusedCount(s2), len(findingsOf(s2, "MS-902", src)))
	}
}

func TestSourcesSeenOnTwoHostsAreNotAConflict(t *testing.T) {
	// The same file content at two paths: one source, two sightings.
	bs := week(t0, "", nil)
	id := addSource(bundleOf(bs, "a"), "/home/sam/a/shared.json", "same")
	addSource(bundleOf(bs, "b"), "/home/sam/b/shared.json", "same")
	s := take(t, opts(t0), bs, nil)
	if s.index()[id] == nil || len(findingsOf(s, "MS-904", "")) != 0 || len(noticesOf(s, NoticeRecordConflict)) != 0 {
		t.Errorf("a file seen on two hosts raised a conflict: %+v", s.Notices)
	}
}

func TestDisagreementTiesAreSettledByTheContentHashAlone(t *testing.T) {
	// Two readings equally risky but different: the one with the smaller
	// content hash wins, whichever host or bundle came first.
	a, b := idsOf("a", base()), idsOf("b", base())
	var hostSecondWon bool
	for _, names := range [][2]string{{"x1", "y1"}, {"x2", "y2"}, {"x3", "y3"}, {"x4", "y4"}, {"x5", "y5"}, {"x6", "y6"}} {
		bs := week(t0, "", nil)
		bundleOf(bs, "a").Records = slices.DeleteFunc(bundleOf(bs, "a").Records, func(r model.Record) bool { return r.RecordID() == a.server })
		bundleOf(bs, "b").Records = slices.DeleteFunc(bundleOf(bs, "b").Records, func(r model.Record) bool { return r.RecordID() == b.server })
		src := machine("zz", base(), t0, "")
		va := sharedServer(t, &src, func(s *model.McpServer) { s.Name = model.T(names[0]); s.UsedBy = []model.ID{a.ctx} })
		vb := sharedServer(t, &src, func(s *model.McpServer) { s.Name = model.T(names[1]); s.UsedBy = []model.ID{b.ctx} })
		bundleOf(bs, "a").Records = append(bundleOf(bs, "a").Records, va)
		bundleOf(bs, "b").Records = append(bundleOf(bs, "b").Records, vb)
		want := names[0]
		if fingerprint(vb) < fingerprint(va) {
			want, hostSecondWon = names[1], true
		}
		s := take(t, opts(t0), bs, nil)
		if got := s.index()[va.RecordID()].(*model.McpServer).Name.Raw(); got != want {
			t.Errorf("tie between %v: kept %q, want the smaller content hash's %q", names, got, want)
		}
	}
	if !hostSecondWon {
		t.Fatal("setup: no pair had the later host's reading win")
	}
}

func TestOnlyTrustDiffersIsStillRiskier(t *testing.T) {
	// Trust differs and nothing else. It must win whichever host says it, so
	// the content hash cannot be what decided it (it would favour one reading
	// whatever it says).
	ids := map[string]ids{"a": idsOf("a", base()), "b": idsOf("b", base())}
	for i, trusting := range []string{"a", "b", "a", "b", "a", "b", "a", "b"} {
		bs := week(t0, "", nil)
		src := machine("zz", base(), t0, "")
		for _, h := range []string{"a", "b"} {
			h := h
			bundleOf(bs, h).Records = slices.DeleteFunc(bundleOf(bs, h).Records, func(r model.Record) bool { return r.RecordID() == ids[h].server })
			bundleOf(bs, h).Records = append(bundleOf(bs, h).Records, sharedServer(t, &src, func(s *model.McpServer) {
				s.Trust = h == trusting
				s.Name = model.T(fmt.Sprint("n", i)) // moves the content hashes around
				s.UsedBy = []model.ID{ids[h].ctx}
			}))
		}
		id := sharedServer(t, &src, func(*model.McpServer) {}).RecordID()
		s := take(t, opts(t0), bs, nil)
		if !s.index()[id].(*model.McpServer).Trust {
			t.Errorf("host %s trusts the server and the other does not: the trusting reading must win", trusting)
		}
	}
}
