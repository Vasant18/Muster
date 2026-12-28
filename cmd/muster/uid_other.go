//go:build !windows

package main

import (
	"os"

	"github.com/Vasant18/muster/internal/walk"
)

func effectiveUID() int { return os.Geteuid() }

// Only Windows has profiles and owners by SID; elsewhere the user id decides.
type profile struct{ sid, path string }

func profiles() []profile { return nil }

func homeOwners(*walk.Walker, string) ([]string, error) { return nil, nil }
