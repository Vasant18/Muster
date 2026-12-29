package saas

import (
	"fmt"
	"strconv"
)

func sprintf(format string, a ...any) string { return fmt.Sprintf(format, a...) }

func itoa(n int) string { return strconv.Itoa(n) }

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
