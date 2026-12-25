package clock

import (
	"testing"
	"time"
)

func TestFixedIsUTC(t *testing.T) {
	loc := time.FixedZone("x", 5*3600)
	c := Fixed{T: time.Date(2027, 1, 8, 10, 0, 0, 0, loc)}
	if c.Now().Location() != time.UTC {
		t.Fatal("Fixed must answer in UTC")
	}
	if !c.Now().Equal(time.Date(2027, 1, 8, 5, 0, 0, 0, time.UTC)) {
		t.Fatal("Fixed changed the instant")
	}
}

func TestStepped(t *testing.T) {
	s := &Stepped{Start: time.Unix(0, 0), Step: time.Second}
	a, b := s.Now(), s.Now()
	if b.Sub(a) != time.Second {
		t.Fatalf("step = %v", b.Sub(a))
	}
}

func TestFromEpoch(t *testing.T) {
	if got := FromEpoch(86400).Now(); got != time.Date(1970, 1, 2, 0, 0, 0, 0, time.UTC) {
		t.Fatalf("got %v", got)
	}
}

func TestSystemIsUTC(t *testing.T) {
	if (System{}).Now().Location() != time.UTC {
		t.Fatal("System must answer in UTC")
	}
}
