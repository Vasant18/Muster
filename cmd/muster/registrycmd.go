package main

import (
	"flag"
	"fmt"
	"time"
)

func (a *app) registryCmd(args []string) int {
	flags := flag.NewFlagSet("registry", flag.ContinueOnError)
	slug := flags.String("tenant", "", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 {
		return a.usage("registry")
	}
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	t, code := a.openTenant(h, *slug)
	if code != exitOK {
		return code
	}
	defer t.Close()

	export, err := readAll(rest[0])
	if err != nil {
		return a.fail(rest[0], err)
	}
	now := a.clock.Now().UTC().Truncate(time.Second)
	reg, code := a.loadRegistry(t, "the registry export", export, now)
	if code != exitOK {
		return code
	}
	// The export goes first: a stop in between leaves it looking older, not newer.
	if err := t.WriteFile(registryFile, export); err != nil {
		return a.fail(registryFile, err)
	}
	if err := t.WriteFile(registryTimeFile, []byte(now.Format(time.RFC3339)+"\n")); err != nil {
		return a.fail(registryTimeFile, err)
	}
	for _, p := range reg.Problems {
		a.say("%s", term(p.Message))
	}
	fmt.Fprintf(a.stdout, "registry: %d agent(s)\n", len(reg.Entries))
	return exitOK
}
