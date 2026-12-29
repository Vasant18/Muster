package main

import (
	"errors"
	"os"
	"strings"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/census"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
	"github.com/Vasant18/muster/internal/tenant"
)

const (
	weightsFile     = "weights.toml"
	ownersFile      = "owners.csv"
	codeLinksFile   = "code-links.csv"
	registryFile    = "registry.json"
	registryMapFile = "registry-map.toml"
	// registryTimeFile records when registry.json was loaded.
	registryTimeFile = "registry.loaded"
)

// readOptional reads a tenant file; a missing one gives nil.
func readOptional(t *tenant.Tenant, name string) ([]byte, error) {
	data, err := t.ReadFile(name, parse.DefaultConfigBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// censusInputs are the tenant files a census reads besides bundles.
type censusInputs struct {
	weights  analysis.Weights
	owners   []analysis.OwnerEntry
	registry *census.Registry

	codeLinks []census.CodeLink
}

func (a *app) censusInputs(t *tenant.Tenant) (censusInputs, int) {
	in := censusInputs{weights: analysis.DefaultWeights()}
	data, err := readOptional(t, weightsFile)
	if err == nil && data != nil {
		in.weights, err = census.ParseWeights(data)
	}
	if err != nil {
		return in, a.unreadable(weightsFile, err)
	}
	data, err = readOptional(t, ownersFile)
	var notes []string
	if err == nil && data != nil {
		in.owners, notes, err = census.ParseOwners(data)
	}
	if err != nil {
		return in, a.unreadable(ownersFile, err)
	}
	for _, n := range notes {
		a.say("%s: %s", ownersFile, term(n))
	}
	data, err = readOptional(t, codeLinksFile)
	if err == nil && data != nil {
		in.codeLinks, notes, err = census.ParseCodeLinks(data)
	}
	if err != nil {
		return in, a.unreadable(codeLinksFile, err)
	}
	for _, n := range notes {
		a.say("%s: %s", codeLinksFile, term(n))
	}
	export, err := readOptional(t, registryFile)
	if err != nil {
		return in, a.unreadable(registryFile, err)
	}
	if export == nil {
		return in, exitOK
	}
	stamp, err := readOptional(t, registryTimeFile)
	var loaded time.Time
	if err == nil {
		loaded, err = time.Parse(time.RFC3339, strings.TrimSpace(string(stamp)))
		if err != nil {
			err = errors.New("no load time; run muster registry again")
		}
	}
	if err != nil {
		return in, a.unreadable(registryTimeFile, err)
	}
	var code int
	in.registry, code = a.loadRegistry(t, registryFile, export, loaded)
	return in, code
}

// loadRegistry checks the export and then the map, so a refusal names the file
// at fault.
func (a *app) loadRegistry(t *tenant.Tenant, name string, export []byte, loaded time.Time) (*census.Registry, int) {
	reg, err := census.LoadRegistry(export, loaded, nil)
	if err != nil {
		return nil, a.unreadable(name, err)
	}
	mapData, err := readOptional(t, registryMapFile)
	if err == nil && mapData != nil {
		reg, err = census.LoadRegistry(export, loaded, mapData)
	}
	if err != nil {
		return nil, a.unreadable(registryMapFile, err)
	}
	return reg, exitOK
}

// threshold is --fail-on: an open finding at or above it gives exit 1.
type threshold struct {
	level model.Severity
	set   bool
}

func (t *threshold) String() string {
	if !t.set {
		return "none"
	}
	return t.level.Name()
}

func (t *threshold) Set(s string) error {
	if s == "none" {
		*t = threshold{}
		return nil
	}
	level, ok := model.ParseSeverity(s)
	if !ok {
		return errors.New("unknown level")
	}
	*t = threshold{level: level, set: true}
	return nil
}

func (t threshold) code(findings []model.Finding) int {
	for _, f := range findings {
		if t.set && f.State == model.StateOpen && f.Severity >= t.level {
			return exitFindings
		}
	}
	return exitOK
}
