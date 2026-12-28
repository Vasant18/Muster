//go:build !unix

package scripts

import "testing"

func mkfifo(testing.TB, string) bool { return false }
