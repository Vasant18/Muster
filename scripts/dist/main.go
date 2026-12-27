// Command dist turns built binaries into release tarballs, SHA256SUMS and the
// digests of the collection scripts. The same inputs give the same bytes.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type platform struct{ os, arch string }

var platforms = []platform{
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"linux", "amd64"}, {"linux", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

func (p platform) dir() string { return p.os + "-" + p.arch }

func (p platform) binary() string {
	if p.os == "windows" {
		return "muster.exe"
	}
	return "muster"
}

// Relative to the repository root.
var (
	documents = []string{"LICENSE", "README.md", "DESIGN.md", "CHANGELOG.md", "SECURITY.md", "CONTRIBUTING.md"}
	scripts   = []string{"scripts/collect-unix.sh", "scripts/collect-windows.ps1"}
)

type options struct {
	version        string
	epoch          int64
	root, bin, out string
}

type entry struct {
	name string
	mode int64
	data []byte
}

func main() {
	var o options
	flag.StringVar(&o.version, "version", "", "release version, such as v0.1.0")
	flag.Int64Var(&o.epoch, "epoch", 0, "file time in the archives (SOURCE_DATE_EPOCH)")
	flag.StringVar(&o.root, "root", ".", "repository root")
	flag.StringVar(&o.bin, "bin", "dist/bin", "directory of <os>-<arch>/muster")
	flag.StringVar(&o.out, "out", "dist", "output directory")
	flag.Parse()
	if o.version == "" || o.epoch <= 0 || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := pack(o); err != nil {
		fmt.Fprintln(os.Stderr, "dist:", err)
		os.Exit(1)
	}
}

func pack(o options) error {
	var docs []entry
	for _, name := range documents {
		data, err := os.ReadFile(filepath.Join(o.root, name))
		if err != nil {
			return err
		}
		docs = append(docs, entry{name, 0o644, data})
	}
	for _, dir := range []string{"docs", "examples"} {
		files, err := readTree(o.root, dir)
		if err != nil {
			return err
		}
		docs = append(docs, files...)
	}
	if err := os.MkdirAll(o.out, 0o755); err != nil {
		return err
	}
	var sums strings.Builder
	for _, p := range platforms {
		program, err := os.ReadFile(filepath.Join(o.bin, p.dir(), p.binary()))
		if err != nil {
			return err
		}
		base := "muster-" + o.version + "-" + p.dir()
		data, err := archive(base, time.Unix(o.epoch, 0).UTC(), append([]entry{{p.binary(), 0o755, program}}, docs...))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(o.out, base+".tar.gz"), data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s.tar.gz\n", sha256.Sum256(data), base)
	}
	if err := os.WriteFile(filepath.Join(o.out, "SHA256SUMS"), []byte(sums.String()), 0o644); err != nil {
		return err
	}
	var digests strings.Builder
	for _, name := range scripts {
		data, err := os.ReadFile(filepath.Join(o.root, name))
		if err != nil {
			return err
		}
		fmt.Fprintf(&digests, "%x  %s\n", sha256.Sum256(data), filepath.Base(name))
	}
	return os.WriteFile(filepath.Join(o.out, "SCRIPT-DIGESTS"), []byte(digests.String()), 0o644)
}

// readTree reads every file under dir, in name order.
func readTree(root, dir string) ([]entry, error) {
	var out []entry
	err := fs.WalkDir(os.DirFS(root), dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() == ".DS_Store" {
			return err
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", name)
		}
		data, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			return err
		}
		out = append(out, entry{name, 0o644, data})
		return nil
	})
	return out, err
}

func archive(dir string, at time.Time, entries []entry) ([]byte, error) {
	var buf bytes.Buffer
	z, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		return nil, err
	}
	w := tar.NewWriter(z)
	for _, e := range entries {
		h := &tar.Header{Typeflag: tar.TypeReg, Name: dir + "/" + e.name, Mode: e.mode,
			Size: int64(len(e.data)), ModTime: at, Format: tar.FormatUSTAR}
		if err := w.WriteHeader(h); err != nil {
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
