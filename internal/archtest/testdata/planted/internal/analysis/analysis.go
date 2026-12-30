package analysis

import (
	"net/http"
	"os"
	"time"

	_ "example.com/planted/internal/store"
)

var _ = http.Get
var _ = os.Getenv

var clock = time.Now

func Age(t time.Time) time.Duration { return time.Since(t) }

var procs = "/proc/self/stat"

func Wait() { time.Sleep(time.Second) }

func Later() <-chan time.Time { return time.After(time.Second) }
