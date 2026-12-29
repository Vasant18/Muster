// Command attest writes a CycloneDX SBOM for each release archive and one
// SLSA v1 provenance statement, and checks a release against them. It reads
// files and opens no connection.
package main

import (
	"flag"
	"fmt"
	"os"
	"strconv"
)

const usage = `usage:
  attest generate -root DIR -dir DIST -version VERSION [-tag TAG] -commit HASH -epoch SECONDS
  attest verify   -root DIR -dir DIST [-against DIST2]
  attest params   -dir DIST -field version|tag|commit|epoch|goversion`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "generate":
		err = generateCmd(os.Args[2:])
	case "verify":
		err = verifyCmd(os.Args[2:])
	case "params":
		err = paramsCmd(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "attest:", err)
		os.Exit(1)
	}
}

func flags(name string, args []string, set func(*flag.FlagSet)) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	set(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("%s: unexpected argument %s", name, show(fs.Arg(0)))
	}
	return nil
}

func generateCmd(args []string) error {
	var root, dir string
	var p params
	err := flags("generate", args, func(fs *flag.FlagSet) {
		fs.StringVar(&root, "root", ".", "repository root")
		fs.StringVar(&dir, "dir", "dist", "directory of the archives")
		fs.StringVar(&p.version, "version", "", "release version")
		fs.StringVar(&p.tag, "tag", "", "tag the release is built from, if any")
		fs.StringVar(&p.commit, "commit", "", "commit the release is built from")
		fs.Int64Var(&p.epoch, "epoch", 0, "commit time in seconds (SOURCE_DATE_EPOCH)")
	})
	if err != nil {
		return err
	}
	files, err := generate(root, dir, p)
	if err != nil {
		return err
	}
	return writeAll(dir, files)
}

func verifyCmd(args []string) error {
	var root, dir, against string
	err := flags("verify", args, func(fs *flag.FlagSet) {
		fs.StringVar(&root, "root", ".", "source tree of the release")
		fs.StringVar(&dir, "dir", "", "the release")
		fs.StringVar(&against, "against", "", "a rebuild of the release to compare byte for byte")
	})
	if err != nil {
		return err
	}
	if dir == "" {
		return fmt.Errorf("verify: -dir is required")
	}
	if err := verify(root, dir); err != nil {
		return err
	}
	if against != "" {
		return compare(dir, against)
	}
	return nil
}

func paramsCmd(args []string) error {
	var dir, field string
	err := flags("params", args, func(fs *flag.FlagSet) {
		fs.StringVar(&dir, "dir", "", "the release")
		fs.StringVar(&field, "field", "", "version, tag, commit, epoch or goversion")
	})
	if err != nil {
		return err
	}
	p, err := paramsOf(dir)
	if err != nil {
		return err
	}
	switch field {
	case "goversion":
		st, _, err := statementOf(dir)
		if err != nil {
			return err
		}
		v := st.Predicate.BuildDefinition.InternalParameters.GoVersion
		if !goVersionRE.MatchString(v) {
			return fmt.Errorf("provenance: Go version %s is not a release", show(v))
		}
		fmt.Println(v)
	case "version":
		fmt.Println(p.version)
	case "tag":
		fmt.Println(p.tag)
	case "commit":
		fmt.Println(p.commit)
	case "epoch":
		fmt.Println(strconv.FormatInt(p.epoch, 10))
	default:
		return fmt.Errorf("params: unknown field %s", show(field))
	}
	return nil
}
