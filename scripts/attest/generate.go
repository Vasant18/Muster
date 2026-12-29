package main

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
)

// commonSettings are the build settings that must be the same in every archive.
var commonSettings = []string{"-buildmode", "-compiler", "-trimpath", "CGO_ENABLED"}

func sbomName(archive string) string { return strings.TrimSuffix(archive, ".tar.gz") + ".cdx.json" }

// generate builds the SBOM of every archive in dir and the provenance of the
// release. It reads the archives and the source tree and writes nothing.
func generate(root, dir string, p params) (map[string][]byte, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	goMod, err := readLimited(filepath.Join(root, "go.mod"), maxMetadata)
	if err != nil {
		return nil, err
	}
	goSumRaw, err := readLimited(filepath.Join(root, "go.sum"), maxMetadata)
	if err != nil {
		return nil, err
	}
	module, err := moduleOf(goMod)
	if err != nil {
		return nil, err
	}
	goSum, err := parseGoSum(goSumRaw)
	if err != nil {
		return nil, err
	}
	data, err := embeddedFiles(root)
	if err != nil {
		return nil, err
	}
	names, err := listArchives(dir)
	if err != nil {
		return nil, err
	}
	sums, err := readSums(dir)
	if err != nil {
		return nil, err
	}
	if len(sums) != len(names) {
		return nil, fmt.Errorf("SHA256SUMS names %d archives, the directory holds %d", len(sums), len(names))
	}

	files := map[string][]byte{}
	subjects := map[string]string{}
	var platforms []string
	var goVersion string
	var build map[string]string
	for _, n := range names {
		a, err := readArchive(dir, n)
		if err != nil {
			return nil, err
		}
		if a.version != p.version {
			return nil, fmt.Errorf("%s is not an archive of %s", show(n), show(p.version))
		}
		if err := checkCommit(a.bin, p); err != nil {
			return nil, fmt.Errorf("%s: %v", show(n), err)
		}
		if sums[n] != a.sha {
			return nil, fmt.Errorf("SHA256SUMS does not hold the digest of %s", show(n))
		}
		out, err := buildSBOM(sbomInput{archive: n, archiveSHA: a.sha, binary: a.binName, binarySHA: a.binSHA,
			info: a.info, goSum: goSum, module: module, data: data, p: p})
		if err != nil {
			return nil, err
		}
		files[sbomName(n)] = out
		subjects[n], subjects[sbomName(n)] = a.sha, sha(out)
		platforms = append(platforms, a.platform())

		b := map[string]string{}
		for _, s := range a.info.Settings {
			if slices.Contains(commonSettings, s.Key) {
				b[s.Key] = s.Value
			}
		}
		if build == nil {
			goVersion, build = a.info.GoVersion, b
		}
		if err := sameBuild(goVersion, build, a.info.GoVersion, b); err != nil {
			return nil, fmt.Errorf("%s: %v", show(n), err)
		}
	}
	prov, err := buildProvenance(provenanceInput{p: p, goSumSHA: sha(goSumRaw), goModSHA: sha(goMod), goVersion: goVersion,
		build: build, platforms: platforms, subjects: subjects})
	if err != nil {
		return nil, err
	}
	files["muster-"+p.version+".intoto.json"] = prov
	return files, nil
}

// readSums reads SHA256SUMS: one "digest  name" line per archive.
func readSums(dir string) (map[string]string, error) {
	b, err := readLimited(filepath.Join(dir, "SHA256SUMS"), maxMetadata)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, l := range lines(string(b)) {
		d, n, ok := strings.Cut(l, "  ")
		if !ok || !sha256RE.MatchString(d) || !archiveRE.MatchString(n) || out[n] != "" {
			return nil, fmt.Errorf("SHA256SUMS has a line that is not %q", "digest  archive")
		}
		out[n] = d
	}
	return out, nil
}

func writeAll(dir string, files map[string][]byte) error {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), files[n], 0o644); err != nil {
			return err
		}
	}
	return nil
}

// verify regenerates the SBOMs and the provenance from the archives and the
// source tree, with the parameters the provenance names, and requires the
// files in dir to be those, byte for byte.
func verify(root, dir string) error {
	p, err := paramsOf(dir)
	if err != nil {
		return err
	}
	want, err := generate(root, dir, p)
	if err != nil {
		return err
	}
	var errs []error
	for n, w := range want {
		got, err := readLimited(filepath.Join(dir, n), maxMetadata)
		switch {
		case err != nil:
			errs = append(errs, fmt.Errorf("%s: %v", show(n), err))
		case !bytes.Equal(got, w):
			errs = append(errs, fmt.Errorf("%s is not what the archives and the source give", show(n)))
		}
	}
	// A second SBOM that no archive explains is as wrong as a missing one.
	m, _ := filepath.Glob(filepath.Join(escapeGlob(dir), "*.cdx.json"))
	for _, f := range m {
		if _, ok := want[filepath.Base(f)]; !ok {
			errs = append(errs, fmt.Errorf("%s belongs to no archive", show(filepath.Base(f))))
		}
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return join(errs)
}

var comparedRE = regexp.MustCompile(`^(?:muster-.*\.(?:tar\.gz|cdx\.json|intoto\.json)|SHA256SUMS|SCRIPT-DIGESTS)$`)

func compared(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		if !comparedRE.MatchString(e.Name()) {
			continue
		}
		b, err := readLimited(filepath.Join(dir, e.Name()), maxArchive)
		if err != nil {
			return nil, err
		}
		out[e.Name()] = sha(b)
	}
	return out, nil
}

// compare requires two releases to hold the same archives, SBOMs, provenance
// and digest files, byte for byte. Other files, such as signatures, are not
// part of what a rebuild can reproduce.
func compare(a, b string) error {
	x, err := compared(a)
	if err != nil {
		return err
	}
	y, err := compared(b)
	if err != nil {
		return err
	}
	var errs []error
	for n, d := range x {
		switch e, ok := y[n]; {
		case !ok:
			errs = append(errs, fmt.Errorf("%s is missing from the rebuild", show(n)))
		case e != d:
			errs = append(errs, fmt.Errorf("%s differs: release %s, rebuild %s", show(n), d[:12], e[:12]))
		}
	}
	for n := range y {
		if _, ok := x[n]; !ok {
			errs = append(errs, fmt.Errorf("%s is only in the rebuild", show(n)))
		}
	}
	if len(x) == 0 {
		errs = append(errs, fmt.Errorf("the release holds nothing to compare"))
	}
	sort.Slice(errs, func(i, j int) bool { return errs[i].Error() < errs[j].Error() })
	return join(errs)
}

// checkCommit requires the binary to carry the commit that the provenance
// names, so a statement cannot name another commit than the build. The build
// information of a trimmed binary does not hold the linker flags, so the
// stamp is looked for in the program itself.
func checkCommit(bin []byte, p params) error {
	if !bytes.Contains(bin, []byte(p.commit)) {
		return fmt.Errorf("the binary does not carry the commit %s", p.commit)
	}
	return nil
}

// sameBuild requires two binaries of a release to be built by one Go release
// with the same common settings.
func sameBuild(goVersion string, build map[string]string, otherGo string, other map[string]string) error {
	if goVersion != otherGo || !maps.Equal(build, other) {
		return fmt.Errorf("built with other settings or another Go release than the first archive")
	}
	return nil
}
