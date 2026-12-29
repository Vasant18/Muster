package main

import (
	"errors"
	"flag"
	"io/fs"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/msp"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
)

// Limits of one run; tests lower them.
var (
	mspMaxTenants        = msp.MaxTenants
	mspMaxSnapshot int64 = msp.MaxSnapshotBytes
)

const mspMaxName = 200

var reasonCodePattern = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// mspCmd prints one summary per tenant. Each is computed from that tenant's
// own latest censuses; the command writes nothing and merges nothing.
func (a *app) mspCmd(args []string) int {
	flags := flag.NewFlagSet("msp", flag.ContinueOnError)
	format := flags.String("format", "table", "")
	asJSON := flags.Bool("json", false, "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 0 || (*asJSON && *format != "table") {
		return a.usage("msp")
	}
	if *asJSON {
		*format = "json"
	}
	if !slices.Contains([]string{"table", "json", "md"}, *format) {
		return a.usage("msp")
	}
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	slugs, err := h.List()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return a.fail("tenants", err)
	}
	found := len(slugs)
	slugs = slugs[:min(len(slugs), mspMaxTenants)]
	var tenants []msp.Tenant
	var unread []msp.Unread
	for _, slug := range slugs {
		sum, reason := a.mspTenant(h, slug)
		if reason != "" {
			unread = append(unread, msp.Unread{Slug: slug, Reason: reason})
			continue
		}
		tenants = append(tenants, sum)
	}
	lim := msp.DefaultLimits(found)
	lim.MaxTenants, lim.MaxSnapshotBytes = mspMaxTenants, int(mspMaxSnapshot)
	r := msp.Assemble(a.clock.Now(), lim, tenants, unread)
	switch *format {
	case "json":
		a.stdout.Write(msp.JSON(r))
	case "md":
		a.stdout.Write(msp.Markdown(r))
	default:
		a.stdout.Write(msp.Table(r))
	}
	if len(unread) > 0 || r.Limits.TenantsSkipped > 0 {
		a.say("%d tenants not read, %d not opened", len(unread), r.Limits.TenantsSkipped)
		return exitRefused
	}
	return exitOK
}

// mspTenant summarises one tenant, or returns the reason code it could not.
func (a *app) mspTenant(h *tenant.Home, slug string) (msp.Tenant, string) {
	t, err := h.Open(slug)
	if err != nil {
		return msp.Tenant{}, reasonCode(err, "unreadable")
	}
	defer t.Close()
	set, err := t.Settings(toml.Unmarshal)
	if err != nil {
		return msp.Tenant{}, reasonCode(err, "settings-invalid")
	}
	root, err := t.Sub("snapshots")
	if err != nil {
		return msp.Tenant{}, reasonCode(err, "unreadable")
	}
	defer root.Close()
	st := store.New(root, t.Slug)
	names, err := st.List()
	if err != nil {
		return msp.Tenant{}, reasonCode(err, "unreadable")
	}
	if len(names) == 0 {
		return msp.Tenant{}, "no-snapshot"
	}
	latest, err := mspSnapshot(st, names[len(names)-1], t.Slug)
	if err != nil {
		return msp.Tenant{}, reasonCode(err, "unreadable")
	}
	in := msp.Input{Slug: t.Slug, Name: model.T(clipName(set.Name)), ShareNames: set.MSPShareNames,
		ShareHostnames: set.ShowHostnamesInMSP, Latest: latest}
	if len(names) > 1 {
		if in.Previous, err = mspSnapshot(st, names[len(names)-2], t.Slug); err != nil {
			in.Previous, in.PreviousUnreadable = nil, reasonCode(err, "unreadable")
		}
	}
	return msp.Summarize(in), ""
}

func mspSnapshot(st *store.Store, name, slug string) (*census.Snapshot, error) {
	data, err := st.ReadLimit(name, mspMaxSnapshot/4, mspMaxSnapshot)
	if err != nil {
		return nil, err
	}
	s, err := census.Decode(data)
	if err == nil && s.Tenant != slug {
		err = &store.RefusedError{Reason: store.ReasonTenant}
	}
	return s, err
}

// clipName cuts a tenant's display name to mspMaxName bytes, at a rune border.
func clipName(s string) string {
	if len(s) <= mspMaxName {
		return s
	}
	return strings.ToValidUTF8(s[:mspMaxName], "")
}

// reasonCode is a short fixed code for an error: it never carries a path or
// file content.
func reasonCode(err error, otherwise string) string {
	switch {
	case errors.Is(err, model.ErrNewerSchema):
		return "newer-schema"
	case errors.Is(err, fs.ErrNotExist):
		return "missing"
	}
	var te *tenant.RefusedError
	var se *store.RefusedError
	var code string
	switch {
	case errors.As(err, &te):
		code = te.Reason
	case errors.As(err, &se):
		code = se.Reason
	}
	if reasonCodePattern.MatchString(code) {
		return code
	}
	if errors.Is(err, census.ErrSnapshot) {
		return "invalid"
	}
	return otherwise
}
