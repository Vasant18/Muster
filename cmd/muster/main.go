// Command muster takes a census of the AI agents in an organisation from
// collected configuration files. It runs offline and starts no process.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/Vasant18/muster/internal/bundle"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/safeout"
	"github.com/Vasant18/muster/internal/seal"
	"github.com/Vasant18/muster/internal/store"
	"github.com/Vasant18/muster/internal/tenant"
	"github.com/Vasant18/muster/internal/walk"
	"github.com/Vasant18/muster/internal/watch"
)

// version is set at release with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

const (
	exitOK       = 0
	exitFindings = 1
	exitUsage    = 2
	exitRefused  = 3
	exitInternal = 4
	exitMissed   = 5 // watch only: the run was done, and an earlier run was missed
	exitBusy     = 6 // watch only: another run of the tenant was in progress
)

// app is everything a command may read from the outside world. Tests replace
// any of it; nothing else in the program reads the environment or the clock.
type app struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	clock          clock.Clock
	exe            func() (string, error)
	userHome       func() (string, error)
	hostname       func() (string, error)
	euid           int
	goos, goarch   string
	// fixedRoot replaces "/" (or a drive) under which fixed allowlist
	// paths are read; tests point it at a fixture.
	fixedRoot string
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	return newApp(stdout, stderr).run(args)
}

func newApp(stdout, stderr io.Writer) *app {
	return &app{
		stdout: stdout, stderr: stderr,
		getenv:   os.Getenv,
		clock:    clock.System{},
		exe:      os.Executable,
		userHome: os.UserHomeDir,
		hostname: os.Hostname,
		euid:     effectiveUID(),
		goos:     runtime.GOOS, goarch: runtime.GOARCH,
	}
}

// command is one top-level command. New commands add a row here.
type command struct {
	name, usage string
	run         func(a *app, args []string) int
}

func commands() []command {
	return []command{
		{"accept", "accept RULE SUBJECT --reason TEXT --by EMAIL --days N [--tenant SLUG]", (*app).acceptCmd},
		{"census", "census [--fail-on LEVEL] [--tenant SLUG]", (*app).censusCmd},
		{"collect", "collect [--key FILE] [--out DIR] [--home DIR]... [--projects DIR]... [--tenant SLUG] [--processes FILE] [--list]", (*app).collect},
		{"diff", "diff [--json] [--out FILE] [--tenant SLUG] [OLD] [NEW]", (*app).diffCmd},
		{"eval", "eval WORLD [--out FILE]", (*app).evalCmd},
		{"export", "export agentshield-plan|veil-policy|siem-jsonl|siem-cef|tickets-csv [--include accepted,closed] [--limit N] [--tenant SLUG]", (*app).exportCmd},
		{"import", "import [--tenant SLUG] BUNDLE...", (*app).importBundles},
		{"import-network", "import-network --source ID KIND=FILE... [--tenant SLUG] [--tz ZONE] [--covers FROM..TO] [--filter-scope] [--partial] [--column FIELD=HEADER]...", (*app).networkCmd},
		{"import-cloud", "import-cloud PROVIDER --account ID KIND=FILE... [--tenant SLUG] [--location PLACE]... [--exported-at TIME] [--partial]", (*app).cloudCmd},
		{"import-saas", "import-saas VENDOR --account ID KIND=FILE... [--tenant SLUG] [--exported-at TIME] [--partial] [--column FIELD=HEADER]...", (*app).saasCmd},
		{"msp", "msp [--format table|json|md | --json]", (*app).mspCmd},
		{"import-lowcode", "import-lowcode PLATFORM --account ID KIND=PATH... [--tenant SLUG] [--exported-at TIME] [--partial] [--complete] [--column FIELD=HEADER]...", (*app).lowcodeCmd},
		{"registry", "registry [--tenant SLUG] FILE", (*app).registryCmd},
		{"scan", "scan [--fail-on LEVEL]", (*app).scanCmd},
		{"sim", "sim WORLD --out DIR", (*app).simCmd},
		{"tenant", "tenant init SLUG --name NAME | tenant kit [--out DIR] | tenant rotate-key", (*app).tenantCmd},
		{"repo", "repo PATH [--authors FILE] [--fail-on LEVEL] [--tenant SLUG]", (*app).repoCmd},
		{"report", "report [--format html,md,json,csv,client] [--fail-on LEVEL] [--tenant SLUG]", (*app).reportCmd},
		{"rules", "rules [--json] [ID]", (*app).rulesCmd},
		{"verify", "verify [--json] BUNDLE", (*app).verifyCmd},
		{"version", "version [--json]", (*app).versionCmd},
		{"watch", "watch --out DIR [--expect-every DURATION] [--format md,json] [--collect] [--inbox DIR] [--tenant SLUG] [BUNDLE...]", (*app).watchCmd},
	}
}

func (a *app) run(args []string) int {
	if len(args) == 1 && (args[0] == "--version" || args[0] == "-version") {
		fmt.Fprintf(a.stdout, "muster %s (%s, %s)\n", version, revision(), buildDate())
		return exitOK
	}
	if len(args) > 0 {
		for _, c := range commands() {
			if c.name == args[0] {
				return c.run(a, args[1:])
			}
		}
	}
	return a.usage("")
}

func (a *app) usage(cmd string) int {
	var lines []string
	for _, c := range commands() {
		if cmd == "" || c.name == cmd {
			lines = append(lines, "muster "+c.usage)
		}
	}
	fmt.Fprintln(a.stderr, "usage:\n  "+strings.Join(lines, "\n  "))
	return exitUsage
}

// say writes one line of progress to stderr. Hostile text goes through
// safeout; format strings are ours.
func (a *app) say(format string, args ...any) {
	fmt.Fprintf(a.stderr, "muster: "+format+"\n", args...)
}

func term(s string) string { return safeout.Term(model.T(s)) }

// fail prints why something stopped and maps it to an exit code. Refusals
// name their reason; nothing here carries file content.
func (a *app) fail(what string, err error) int {
	if refusedErr(err) {
		a.say("%s: refused: %s%s", term(what), term(reasonOf(err)), term(detailOf(err)))
		return exitRefused
	}
	var pe *os.PathError
	if errors.As(err, &pe) {
		a.say("%s: %s %s: %s", term(what), pe.Op, term(pe.Path), term(pe.Err.Error()))
		return exitRefused
	}
	return a.internal(fmt.Errorf("%s: %w", what, err))
}

func (a *app) internal(err error) int {
	a.say("internal error: %s; please report it with the output of muster version", term(err.Error()))
	return exitInternal
}

func refusedErr(err error) bool {
	return errors.Is(err, tenant.ErrRefused) || errors.Is(err, bundle.ErrRefused) ||
		errors.Is(err, walk.ErrRefused) || errors.Is(err, store.ErrRefused) || errors.Is(err, watch.ErrRefused) ||
		errors.Is(err, model.ErrNewerSchema) || errors.Is(err, errRefused) || errors.Is(err, seal.ErrRefused)
}

// detailOf is the numbers behind a refusal, in brackets, or nothing.
func detailOf(err error) string {
	var te *tenant.RefusedError
	var be *bundle.RefusedError
	var sl *seal.RefusedError
	d := ""
	switch {
	case errors.As(err, &sl):
		d = sl.Detail
	case errors.As(err, &te):
		d = te.Detail
	case errors.As(err, &be):
		d = be.Detail
	}
	if d == "" {
		return ""
	}
	return " (" + d + ")"
}

func reasonOf(err error) string {
	var te *tenant.RefusedError
	var be *bundle.RefusedError
	var we *walk.RefusedError
	var se *store.RefusedError
	var wa *watch.RefusedError
	var sl *seal.RefusedError
	var ce *cliRefusal
	switch {
	case errors.As(err, &ce):
		return ce.reason
	case errors.As(err, &sl):
		return sl.Reason
	case errors.As(err, &te):
		return te.Reason
	case errors.As(err, &be):
		return be.Reason
	case errors.As(err, &we):
		return we.Reason
	case errors.As(err, &se):
		return se.Reason
	case errors.As(err, &wa):
		return wa.Reason
	case errors.Is(err, model.ErrNewerSchema):
		return "newer schema than this build reads"
	}
	return "refused"
}

var errRefused = errors.New("refused")

// cliRefusal is a refusal the command makes itself.
type cliRefusal struct{ reason string }

func (e *cliRefusal) Error() string { return "refused: " + e.reason }
func (e *cliRefusal) Unwrap() error { return errRefused }

func refuse(reason string) error { return &cliRefusal{reason} }

// multi is a repeatable string flag.
type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(s string) error { *m = append(*m, s); return nil }

// parseArgs parses flags that may come before, between or after positional
// arguments, and returns the positionals.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		if args[0] == "--" {
			return append(pos, args[1:]...), nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// home opens MUSTER_HOME.
func (a *app) home() (*tenant.Home, error) {
	dir, err := a.homeDir()
	if err != nil {
		return nil, err
	}
	return tenant.OpenHome(dir)
}

func (a *app) homeDir() (string, error) {
	if dir := a.getenv("MUSTER_HOME"); dir != "" {
		return dir, nil
	}
	h, err := a.userHome()
	if err != nil {
		return "", err
	}
	if a.goos == "windows" {
		if l := a.getenv("LOCALAPPDATA"); l != "" {
			return filepath.Join(l, "muster"), nil
		}
	}
	return filepath.Join(h, ".muster"), nil
}

// openTenant picks the tenant from --tenant, MUSTER_TENANT, or the only one.
func (a *app) openTenant(h *tenant.Home, slug string) (*tenant.Tenant, int) {
	if slug == "" {
		slug = a.getenv("MUSTER_TENANT")
	}
	if slug == "" {
		list, err := h.List()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, a.fail("tenants", err)
		}
		sort.Strings(list)
		if len(list) != 1 {
			a.say("name a tenant with --tenant SLUG or MUSTER_TENANT (%d tenants)", len(list))
			return nil, exitUsage
		}
		slug = list[0]
	}
	if !model.ValidSlug(slug) {
		a.say("a tenant slug is 1 to 40 of a-z, 0-9 and -")
		return nil, exitUsage
	}
	t, err := h.Open(slug)
	if err != nil {
		return nil, a.fail("tenant "+slug, err)
	}
	return t, exitOK
}
