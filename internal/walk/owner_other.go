//go:build !windows

package walk

import (
	"errors"
	"os"
)

func fileOwner(*os.File) (string, error) { return "", errors.ErrUnsupported }
