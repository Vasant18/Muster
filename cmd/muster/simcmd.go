package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/sim"
	"github.com/Vasant18/muster/internal/sim/worlds"
)

const worldSeed = 1

// diskFS writes a world under a directory.
type diskFS string

func (d diskFS) path(name string) (string, error) {
	p := filepath.Join(string(d), filepath.FromSlash(name))
	return p, os.MkdirAll(filepath.Dir(p), 0o700)
}

func (d diskFS) WriteFile(name string, data []byte, mode fs.FileMode) error {
	p, err := d.path(name)
	if err != nil {
		return err
	}
	if err := os.WriteFile(p, data, mode.Perm()); err != nil {
		return err
	}
	return os.Chmod(p, mode.Perm())
}

func (d diskFS) Symlink(target, name string) error {
	p, err := d.path(name)
	if err != nil {
		return err
	}
	return os.Symlink(target, p)
}

// emptyDir makes dir, or accepts it when it is there and holds nothing.
func emptyDir(dir string) error {
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return os.MkdirAll(dir, 0o700)
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return refuse("not-a-directory")
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) != 0 {
		err = refuse("not-empty")
	}
	return err
}

// setTimes dates every file and directory; a link would date its target.
func setTimes(root string, at time.Time) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		return os.Chtimes(p, at, at)
	})
}

func (a *app) simCmd(args []string) int {
	flags := flag.NewFlagSet("sim", flag.ContinueOnError)
	out := flags.String("out", "", "")
	rest, err := parseArgs(flags, args)
	if err != nil || len(rest) != 1 || *out == "" {
		return a.usage("sim")
	}
	w, err := worlds.Build(rest[0], worldSeed)
	if err != nil {
		a.say("%s", term(err.Error()))
		return exitUsage
	}
	var at time.Time
	if epoch := a.getenv("SOURCE_DATE_EPOCH"); epoch != "" {
		sec, err := strconv.ParseInt(epoch, 10, 64)
		if err != nil {
			a.say("SOURCE_DATE_EPOCH is not a number of seconds")
			return exitUsage
		}
		at = clock.FromEpoch(sec).Now()
	}
	if err := emptyDir(*out); err != nil {
		return a.fail(*out, err)
	}
	if err := sim.Write(w, diskFS(*out)); err != nil {
		return a.fail(*out, err)
	}
	if !at.IsZero() {
		if err := setTimes(*out, at); err != nil {
			return a.fail(*out, err)
		}
	}
	hosts := map[string]bool{}
	for _, t := range w.Tenants {
		for _, week := range t.Weeks {
			for _, h := range week.Hosts {
				hosts[t.Slug+"/"+h.Name] = true
			}
		}
	}
	fmt.Fprintf(a.stdout, "world %s, seed %d: %d tenant(s), %d week(s), %d host(s)\nwritten to %s\n",
		term(w.Name), w.Seed, len(w.Tenants), w.Weeks, len(hosts), term(*out))
	return exitOK
}
