package services_test

import (
	"testing"

	"github.com/Vasant18/muster/internal/collect/services"
	"github.com/Vasant18/muster/internal/testkit/collecttest"
)

// FuzzCollectServices feeds arbitrary bytes to the services collector for each
// fixture file: it never fails, and what it returns is well formed.
func FuzzCollectServices(f *testing.F) {
	base := collecttest.Fixture(f, fixture, nil)
	for i, in := range base {
		f.Add(uint8(i), in.Text)
	}
	f.Add(uint8(0), []byte("[Service]\nEnvironment=\"A=1\nExecStart=sh -c 'sh -c \"sh -c claude\"' \\"))
	f.Add(uint8(3), []byte(`<plist><dict><key>ProgramArguments</key><integer/><key>EnvironmentVariables</key><array/></dict></plist>`))
	f.Add(uint8(4), []byte("services:\n  a: {image: {}, command: {a: [claude]}, environment: [[1]], extends: 1}\n  : null\n"))
	f.Fuzz(func(t *testing.T, idx uint8, data []byte) {
		collecttest.Fuzz(t, services.Collector{}, base[int(idx)%len(base)], data)
	})
}
