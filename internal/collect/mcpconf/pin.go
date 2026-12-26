package mcpconf

import (
	"regexp"
	"strings"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/model"
)

// Launch is what a stdio command line starts: a package from a registry, an
// image, or a local program.
type Launch struct {
	Package string // as written, version or digest kept
	Pin     model.Pin
	By      catalog.MatchKind // registry of Package; empty for a local program
}

var exactSemver = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$`)

// Launcher reads a stdio command line. It never runs anything: the command
// is text.
func Launcher(command string, args []string) Launch {
	base := baseName(command)
	switch base {
	case "npx", "bunx":
		return npmLaunch(args, []string{"-p", "--package"})
	case "pnpm", "yarn", "bun", "npm":
		if len(args) > 0 && (args[0] == "dlx" || args[0] == "exec" || args[0] == "x") {
			return npmLaunch(args[1:], []string{"-p", "--package"})
		}
	case "uvx":
		return pyLaunch(args, []string{"--from"})
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pyLaunch(args[2:], []string{"--from"})
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pyLaunch(args[1:], []string{"--spec"})
		}
	case "docker", "podman", "nerdctl":
		return dockerLaunch(args)
	}
	return Launch{Pin: model.PinNotApplicable}
}

// firstOperand returns the first argument that is not a flag, and the value
// of a package-naming flag when one comes first. Flags that take a value are
// skipped with it when they are written separately.
func firstOperand(args []string, pkgFlags, valueFlags []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", false
		}
		if name, val, eq := strings.Cut(a, "="); eq && contains(pkgFlags, name) {
			return val, true
		}
		if contains(pkgFlags, a) && i+1 < len(args) {
			return args[i+1], true
		}
		if strings.HasPrefix(a, "-") {
			if contains(valueFlags, a) {
				i++
			}
			continue
		}
		return a, true
	}
	return "", false
}

func npmLaunch(args, pkgFlags []string) Launch {
	spec, ok := firstOperand(args, pkgFlags, []string{"--registry", "--cache", "--userconfig", "-c", "--call"})
	if !ok || spec == "" {
		return Launch{Pin: model.PinNone, By: catalog.ByNPM}
	}
	return Launch{Package: spec, Pin: npmPin(spec), By: catalog.ByNPM}
}

// npmPin reads "name", "@scope/name", "name@1.2.3", "name@^1", "name@latest".
func npmPin(spec string) model.Pin {
	at := strings.LastIndexByte(spec, '@')
	if at <= 0 {
		return model.PinNone
	}
	v := spec[at+1:]
	switch {
	case v == "":
		return model.PinNone
	case exactSemver.MatchString(v):
		return model.PinExact
	case strings.ContainsAny(v, "^~*<>=| ") || v == "x" || v == "X" || xRange.MatchString(v):
		return model.PinRange
	}
	return model.PinLatest // a dist-tag such as latest or next moves
}

// xRange is a version with missing or wildcard parts: 1, 1.2, 1.x, 1.2.x.
var xRange = regexp.MustCompile(`^v?[0-9]+(\.([0-9]+|[xX*]))*$`)

var partialVersion = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)?$`)

var gitSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

func isPartialVersion(v string) bool { return partialVersion.MatchString(v) }

func pyLaunch(args, pkgFlags []string) Launch {
	spec, ok := firstOperand(args, pkgFlags, []string{"--python", "--with", "--index-url", "-i", "--pip-args"})
	if !ok || spec == "" {
		return Launch{Pin: model.PinNone, By: catalog.ByPyPI}
	}
	return Launch{Package: spec, Pin: pyPin(spec), By: catalog.ByPyPI}
}

// pyPin reads "name", "name==1.2.3", "name>=1", "name@1.2.3", "name@latest",
// "git+https://...@ref".
func pyPin(spec string) model.Pin {
	switch {
	case strings.Contains(spec, "==="):
		return model.PinExact
	case strings.Contains(spec, "==") && !strings.ContainsAny(strings.SplitN(spec, "==", 2)[1], "*,"):
		return model.PinExact
	case strings.ContainsAny(spec, "<>~!=,"):
		return model.PinRange
	}
	if at := strings.LastIndexByte(spec, '@'); at > 0 {
		v := spec[at+1:]
		switch {
		case v == "latest" || v == "":
			return model.PinLatest
		case exactSemver.MatchString(v) || gitSHA.MatchString(v):
			return model.PinExact
		case isPartialVersion(v):
			return model.PinRange
		}
		return model.PinLatest // a branch or tag name moves
	}
	return model.PinNone
}

// docker run flags that take a value when written separately.
var dockerValueFlags = []string{"-e", "--env", "--env-file", "-v", "--volume", "--mount", "--name", "-p", "--publish",
	"--network", "--net", "-u", "--user", "-w", "--workdir", "--entrypoint", "-l", "--label", "--platform",
	"--add-host", "--cap-add", "--cap-drop", "--device", "--dns", "-h", "--hostname", "--memory", "-m",
	"--cpus", "--pull", "--restart", "--runtime", "--security-opt", "--tmpfs", "--ulimit", "--gpus", "--log-driver", "--log-opt"}

func dockerLaunch(args []string) Launch {
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++ // global flags before the subcommand
	}
	if i >= len(args) || (args[i] != "run" && args[i] != "create") {
		if i+1 < len(args) && args[i] == "container" && args[i+1] == "run" {
			i++
		} else {
			return Launch{Pin: model.PinNotApplicable}
		}
	}
	img, ok := firstOperand(args[i+1:], nil, dockerValueFlags)
	if !ok || img == "" {
		return Launch{Pin: model.PinNone, By: catalog.ByDocker}
	}
	return Launch{Package: img, Pin: imagePin(img), By: catalog.ByDocker}
}

// imagePin: a digest is fixed; a tag other than latest is taken as exact
// (tags can move, but that is the registry's promise, not the config's).
func imagePin(img string) model.Pin {
	if strings.Contains(img, "@sha256:") {
		return model.PinDigest
	}
	last := img
	if i := strings.LastIndexByte(img, '/'); i >= 0 {
		last = img[i+1:]
	}
	tag := ""
	if i := strings.LastIndexByte(last, ':'); i >= 0 {
		tag = last[i+1:]
	}
	if tag == "" || tag == "latest" {
		return model.PinLatest
	}
	return model.PinExact
}

// BasePackage strips a version, tag or digest, for catalogue matching.
func BasePackage(p string) string {
	p = strings.TrimSpace(p)
	if i := strings.Index(p, "@sha256:"); i > 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, '@'); i > 0 {
		p = p[:i]
	}
	if i := strings.IndexAny(p, "=<>~![ "); i > 0 {
		p = p[:i]
	}
	if i := strings.LastIndexByte(p, ':'); i > strings.LastIndexByte(p, '/') {
		p = p[:i]
	}
	return p
}

func baseName(cmd string) string {
	cmd = strings.ReplaceAll(cmd, `\`, "/")
	if i := strings.LastIndexByte(cmd, '/'); i >= 0 {
		cmd = cmd[i+1:]
	}
	cmd = strings.ToLower(cmd)
	for _, s := range []string{".exe", ".cmd", ".bat"} {
		cmd = strings.TrimSuffix(cmd, s)
	}
	return cmd
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
