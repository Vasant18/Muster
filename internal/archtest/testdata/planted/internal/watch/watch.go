package watch

import (
	"os"
	"os/signal"
	"syscall"
	"time"
)

func Forever() {
	go func() {}()
	for {
		time.Sleep(time.Minute)
	}
}

func Daemon() {
	os.StartProcess("x", nil, nil)
	syscall.ForkExec("x", nil, nil)
	signal.Ignore()
}
