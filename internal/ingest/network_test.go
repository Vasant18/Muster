package ingest

import (
	"errors"
	"testing"
	"time"

	"github.com/Vasant18/muster/internal/catalog"
	"github.com/Vasant18/muster/internal/clock"
	"github.com/Vasant18/muster/internal/network"
)

func TestNetworkRefusesAnotherTenantsImport(t *testing.T) {
	cat, err := catalog.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	imp := &network.Import{Tenant: "other", Source: "proxy:p"}
	opt := Options{Tenant: "acme", Catalog: cat, Clock: clock.Fixed{T: time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)}}
	_, err = Network(opt, NetworkSettings{}, []network.StoredImport{{Name: "x", SHA256: "y", Imp: imp}}, nil)
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("got %v", err)
	}
}
