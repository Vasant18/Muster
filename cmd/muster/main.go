// Command muster takes a census of the AI agents in an organisation from
// collected configuration files. It runs offline and starts no process.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/Vasant18/muster/internal/catalog"
)

// version is set at release with -ldflags "-X main.version=...".
var version = "0.0.0-dev"

const (
	exitOK       = 0
	exitUsage    = 2
	exitInternal = 4
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		c, err := catalog.Builtin()
		if err != nil {
			fmt.Fprintln(stderr, "muster: the built-in catalogue does not load:", err)
			return exitInternal
		}
		fmt.Fprintf(stdout, "muster %s\ncatalog %s (standards %s, roles %s)\n", version, c.Version, c.StandardsVersion, c.RolesVersion)
		return exitOK
	}
	fmt.Fprintln(stderr, "usage: muster version")
	return exitUsage
}
