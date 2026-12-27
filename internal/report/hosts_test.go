package report

import "testing"

func TestHostsWording(t *testing.T) {
	for _, c := range []struct {
		collected, expected int
		want                string
	}{
		{1, 0, "1 host collected; the expected number is not set"},
		{3, 0, "3 hosts collected; the expected number is not set"},
		{1, 12, "1 host collected of 12 expected"},
		{3, 12, "3 hosts collected of 12 expected"},
	} {
		if got := hosts(Coverage{HostsCollected: c.collected, HostsExpected: c.expected}); got != c.want {
			t.Errorf("hosts(%d, %d) = %q, want %q", c.collected, c.expected, got, c.want)
		}
	}
}
