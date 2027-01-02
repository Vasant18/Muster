package analysis

import (
	"fmt"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/model"
)

// An agent has settings for each project, and each project asks for its own.
func TestReadingTheSettingsOfManyContextsIsNotQuadratic(t *testing.T) {
	const n = 20_000
	a := &model.Agent{Modes: map[string]model.Text{"user." + model.ModePermission: model.T("default")}}
	contexts := make([]*model.Context, n)
	for i := range contexts {
		contexts[i] = &model.Context{Common: model.Common{ID: model.NewID("acme", model.KindContext, fmt.Sprint(i))}}
		a.Modes["local."+model.ModePermission+"@"+string(contexts[i].ID)] = model.T("plan")
	}
	start := time.Now()
	for _, c := range contexts {
		if got := modes(a, c, model.ModePermission); len(got) != 2 {
			t.Fatalf("%+v", got)
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("%d contexts took %s", n, took)
	}
}

// A fleet has a user for each host, and each host has its own files.
func TestPlacingTheFilesOfManyUsersIsNotQuadratic(t *testing.T) {
	const hosts, files = 2000, 100
	var records []model.Record
	for i := range hosts {
		records = append(records, &model.Agent{Common: model.Common{ID: model.NewID("acme", model.KindAgent, fmt.Sprint(i)), Kind: model.KindAgent, Tenant: "acme"},
			OSUser: model.T(fmt.Sprintf("u%d", i))})
	}
	w := newWorld(&Input{}, records)
	start := time.Now()
	for i := range hosts {
		for j := range files {
			w.ofAProject(fmt.Sprintf("/Users/u%d/work/%d/CLAUDE.md", i, j))
			w.ofAProject(fmt.Sprintf("~/work/%d-%d/CLAUDE.md", i, j))
		}
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("%d users took %s", hosts, took)
	}
}
