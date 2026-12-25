// Package clock is the only place Muster reads the time. Everything else is
// handed a Clock, so a census, a snapshot and a report can be reproduced.
package clock

import "time"

// Clock tells the time.
type Clock interface {
	Now() time.Time
}

// System reads the operating system's clock, in UTC.
type System struct{}

func (System) Now() time.Time { return time.Now().UTC() }

// Fixed always answers the same instant, in UTC.
type Fixed struct{ T time.Time }

func (f Fixed) Now() time.Time { return f.T.UTC() }

// Stepped starts at Start and moves forward by Step on each call. Not safe for
// concurrent use; tests that need concurrency use Fixed.
type Stepped struct {
	Start time.Time
	Step  time.Duration
	n     int64
}

func (s *Stepped) Now() time.Time {
	t := s.Start.Add(time.Duration(s.n) * s.Step)
	s.n++
	return t.UTC()
}

// FromEpoch builds a Fixed clock from SOURCE_DATE_EPOCH-style seconds.
func FromEpoch(sec int64) Fixed { return Fixed{T: time.Unix(sec, 0).UTC()} }
