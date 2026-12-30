package main

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/Vasant18/muster/internal/seal"
	"github.com/Vasant18/muster/internal/tenant"
)

//go:embed kit/collect-unix.sh kit/collect-windows.ps1
var kitScripts embed.FS

// releaseNames are the binaries a kit carries, looked for next to muster.
var releaseNames = []string{"muster-darwin-arm64", "muster-darwin-amd64", "muster-linux-amd64", "muster-linux-arm64", "muster-windows-amd64.exe"}

const maxBinary = 256 << 20

func (a *app) tenantCmd(args []string) int {
	if len(args) == 0 {
		return a.usage("tenant")
	}
	switch args[0] {
	case "init":
		return a.tenantInit(args[1:])
	case "kit":
		return a.tenantKit(args[1:])
	case "rotate-key":
		return a.tenantRotate(args[1:])
	}
	return a.usage("tenant")
}

func (a *app) tenantInit(args []string) int {
	fs := flag.NewFlagSet("tenant init", flag.ContinueOnError)
	name := fs.String("name", "", "")
	pos, err := parseArgs(fs, args)
	if err != nil || len(pos) != 1 || *name == "" {
		return a.usage("tenant")
	}
	tenant.RestrictUmask()
	h, err := a.home()
	if err != nil {
		return a.fail("MUSTER_HOME", err)
	}
	defer h.Close()
	t, err := h.Create(pos[0], *name, a.clock)
	if errors.Is(err, tenant.ErrExists) {
		a.say("tenant %s already exists", term(pos[0]))
		return exitRefused
	}
	if err != nil {
		return a.fail("tenant "+pos[0], err)
	}
	defer t.Close()
	k, err := t.Key()
	if err != nil {
		return a.internal(err)
	}
	fmt.Fprintf(a.stdout, "tenant %s created; collection key %s\n", t.Slug, tenant.KeyID(k))
	clear(k)
	return exitOK
}

func (a *app) tenantRotate(args []string) int {
	fs := flag.NewFlagSet("tenant rotate-key", flag.ContinueOnError)
	slug := fs.String("tenant", "", "")
	if pos, err := parseArgs(fs, args); err != nil || len(pos) != 0 {
		return a.usage("tenant")
	}
	tenant.RestrictUmask()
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
	id, err := t.RotateKey(a.clock)
	if err != nil {
		return a.fail("rotate-key", err)
	}
	fmt.Fprintf(a.stdout, "collection key %s\n", id)
	a.say("bundles made with the old key after now are refused; build a new kit with muster tenant kit (a kit made with --signed needs a new one too)")
	return exitOK
}

func (a *app) tenantKit(args []string) int {
	fs := flag.NewFlagSet("tenant kit", flag.ContinueOnError)
	slug := fs.String("tenant", "", "")
	out := fs.String("out", ".", "")
	signed := fs.Bool("signed", false, "")
	if pos, err := parseArgs(fs, args); err != nil || len(pos) != 0 {
		return a.usage("tenant")
	}
	tenant.RestrictUmask()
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
	key, err := t.Key()
	if err != nil {
		return a.fail("tenant key", err)
	}
	defer clear(key)
	bins, err := a.releaseBinaries()
	if err != nil {
		return a.fail("release binaries", err)
	}
	members := map[string][]byte{"collect.key": key}
	modes := map[string]os.FileMode{}
	for n, b := range bins {
		members[n], modes[n] = b, 0o700
	}
	for _, n := range []string{"collect-unix.sh", "collect-windows.ps1"} {
		b, err := kitScripts.ReadFile("kit/" + n)
		if err != nil {
			return a.internal(err)
		}
		members[n], modes[n] = b, 0o700
	}
	if *signed {
		pub, err := t.EnsureRecipientKey()
		if err != nil {
			return a.fail("bundle recipient key", err)
		}
		signer, err := t.NewKitSigner()
		if err != nil {
			return a.fail("kit signing key", err)
		}
		members[recipientPubName] = seal.EncodeRecipientPublic(pub)
		members[signingKeyName] = seal.EncodeKitSigning(signer)
		a.say("this kit signs its bundles with key %s and encrypts them to key %s", signer.Public().ID(), pub.ID())
	}
	dir := "kit-" + t.Slug + "-" + a.clock.Now().UTC().Format("20060102T150405Z")
	members["README.txt"] = kitReadme(t.Slug, dir, slices.Sorted(mapKeys(bins)), *signed)
	members["SHA256SUMS"] = sums(members)
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return a.fail("--out", err)
	}
	r, err := os.OpenRoot(*out)
	if err != nil {
		return a.fail("--out", err)
	}
	defer r.Close()
	if err := r.Mkdir(dir, 0o700); err != nil {
		return a.fail(dir, err)
	}
	for _, n := range slices.Sorted(mapKeys(members)) {
		mode := modes[n]
		if mode == 0 {
			mode = 0o600
		}
		if err := createIn(r, dir+"/"+n, members[n], mode); err != nil {
			return a.fail(dir+"/"+n, err)
		}
	}
	fmt.Fprintln(a.stdout, term(filepath.Join(*out, dir)))
	a.say("the kit holds this tenant's collection key: hand it over privately and ask for it to be deleted after collection")
	return exitOK
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

func sums(members map[string][]byte) []byte {
	var lines []string
	for n, b := range members {
		d := sha256.Sum256(b)
		lines = append(lines, hex.EncodeToString(d[:])+"  "+n)
	}
	sort.Strings(lines)
	return []byte(strings.Join(lines, "\n") + "\n")
}

func createIn(r *os.Root, name string, b []byte, mode os.FileMode) error {
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// releaseBinaries reads the release binaries next to the running muster.
// A development build without them puts itself in the kit under its own
// platform's name.
func (a *app) releaseBinaries() (map[string][]byte, error) {
	exe, err := a.exe()
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, n := range releaseNames {
		b, err := readRegular(filepath.Join(filepath.Dir(exe), n), maxBinary)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[n] = b
	}
	if len(out) > 0 {
		for _, n := range releaseNames {
			if out[n] == nil {
				a.say("no %s next to muster; the kit does without it", n)
			}
		}
		return out, nil
	}
	self := "muster-" + a.goos + "-" + a.goarch
	if a.goos == "windows" {
		self += ".exe"
	}
	if !slices.Contains(releaseNames, self) {
		return nil, refuse("no-release-binaries")
	}
	b, err := readRegular(exe, maxBinary)
	if err != nil {
		return nil, err
	}
	a.say("no release binaries next to muster; the kit carries this build as %s only", self)
	out[self] = b
	return out, nil
}

func readRegular(p string, max int64) ([]byte, error) {
	lfi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, refuse("not-regular")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if ofi, err := f.Stat(); err != nil || !os.SameFile(lfi, ofi) {
		return nil, refuse("changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, refuse("too-large")
	}
	return b, nil
}

func kitReadme(slug, dir string, bins []string, signed bool) []byte {
	var b strings.Builder
	b.WriteString(`Muster collection kit for tenant ` + slug + `

What this does
  muster collect reads the configuration files of AI agent tools (Claude
  Code, Claude Desktop, Cursor, VS Code and Copilot, Codex, Gemini CLI,
  OpenClaw) and the service files that start them, for the user running it
  (or every user, run as root or Administrator). Run "collect --list" first
  to see every path it would read; it reads nothing then.

  Secrets are replaced before anything is written. Auth files such as
  ~/.codex/auth.json are never copied: only their size, mode, time and
  top-level key names are recorded. Nothing is sent anywhere; muster has no
  network code and starts no other program.

What it writes
  One file, <tenant>-<host>-<time>.muster.tgz, and its .sha256, in the
  current directory (or --out DIR), readable by you only.

How to run it (from this directory)
`)
	for _, n := range bins {
		run := "./" + n
		if strings.HasSuffix(n, ".exe") {
			run = `.\` + n
		}
		fmt.Fprintf(&b, "  %s collect --list --tenant %s\n  %s collect --tenant %s\n", run, slug, run, slug)
	}
	b.WriteString(`
  The binary finds collect.key next to itself. A key is never typed on the
  command line; to keep it elsewhere, use --key FILE or set
  MUSTER_COLLECT_KEY to the file's path.

  Where the binary cannot run, collect-unix.sh (macOS, Linux) or
  collect-windows.ps1 (Windows) writes the same kind of bundle:
    sh collect-unix.sh
    pwsh -File collect-windows.ps1
  Add --list to either to see what it would read. A script cannot redact as thoroughly as the binary, so use the binary if
  you can.
`)
	if signed {
		b.WriteString(`
Signed and encrypted bundles
  This kit also holds bundle-signing.key and bundle-recipient.pub. The
  binary finds them next to itself, signs the bundle with the first, encrypts
  it to the second, and writes <tenant>-<host>-<time>.muster.sealed and its
  .sha256 in place of the .muster.tgz. Send that file back. Only the binary
  can do this: the two scripts write a plain bundle, which a tenant that
  requires signed bundles refuses. A bundle is never written unsigned when one
  of the two files is missing or cannot be used; the binary stops instead.
  bundle-signing.key is private like collect.key: keep it out of the bundle's
  way and delete this directory afterwards.
`)
	}
	b.WriteString(`
Sending the bundle back
  Send the .muster.tgz to your provider. Give them the digest in the
  .sha256 file by a different channel (a call or a message), so they can
  check the bundle was not changed on the way.

Afterwards
  Delete this directory (` + dir + `): it holds your organisation's
  collection key. SHA256SUMS lists the digest of every file in it.
`)
	return []byte(b.String())
}
