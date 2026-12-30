package main

import (
	"errors"
	"flag"
	"os"
	"path/filepath"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/redact"
	"github.com/Vasant18/muster/internal/tenant"
)

const scanTenant = "local"

// scanCmd collects this machine into the tenant "local" and takes its census.
func (a *app) scanCmd(args []string) int {
	flags := flag.NewFlagSet("scan", flag.ContinueOnError)
	var failOn threshold
	flags.Var(&failOn, "fail-on", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 0 {
		return a.usage("scan")
	}
	tenant.RestrictUmask()
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	created, err := h.Create(scanTenant, "This machine", a.clock)
	switch {
	case err == nil:
		created.Close()
	case !errors.Is(err, tenant.ErrExists):
		return a.fail("tenant "+scanTenant, err)
	}
	t, code := a.openTenant(h, scanTenant)
	if code != exitOK {
		return code
	}
	defer t.Close()

	worst := a.collectInto(t)
	if worst != exitOK {
		return worst
	}
	snap, code := a.takeCensus(t)
	if snap == nil {
		return code
	}
	a.printFindings(snap.Findings)
	a.say("for the report: muster report --tenant %s", scanTenant)
	return max(code, failOn.code(snap.Findings))
}

// collectInto collects this machine with the tenant's key and imports the
// bundle.
func (a *app) collectInto(t *tenant.Tenant) int {
	al, err := catalog.AllowlistRules()
	if err != nil {
		return a.internal(err)
	}
	eng, err := redact.Default()
	if err != nil {
		return a.internal(err)
	}
	raw, err := t.Key()
	if err != nil {
		return a.unreadable("keys/collection.key", err)
	}
	keyID := tenant.KeyID(raw)
	key, err := redact.NewKey(raw)
	clear(raw)
	if err != nil {
		return a.unreadable("keys/collection.key", err)
	}
	homes, err := a.defaultHomes(a.euid == 0)
	if err != nil {
		return a.fail("homes", err)
	}
	b, code := a.gather(t.Slug, al, key, keyID, homes, nil)
	if code != exitOK {
		return code
	}
	a.sayNotRead(b)
	dir, err := os.MkdirTemp("", "muster-scan-*")
	if err != nil {
		return a.fail("temporary directory", err)
	}
	defer os.RemoveAll(dir)
	if err := bundle.Save(dir, b.name, b.data, b.sum); err != nil {
		return a.fail(b.name, err)
	}
	return a.importOne(t, eng, kindFormats(al), filepath.Join(dir, b.name), false)
}
