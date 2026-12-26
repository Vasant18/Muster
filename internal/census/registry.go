package census

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Registry is a loaded agent registry export (the JSON list an AgentShield
// GET /v1/agents returns) and the tenant's registry-map.toml.
type Registry struct {
	Entries  []RegistryEntry
	Map      map[model.ID]string // agent ID -> registry name
	Digest   string              // SHA-256 of the export
	LoadedAt time.Time
	Problems []Notice // entries and map lines that were ignored
}

// RegistryEntry is one registered agent.
type RegistryEntry struct {
	Index    int // position in the export, from 0
	Name     string
	Owner    model.Text
	Status   string
	MusterID model.ID // attrs.muster_id; empty when absent or not an agent ID
}

// Disabled reports whether the entry is switched off; disabled entries are
// never matched and never go stale.
func (e RegistryEntry) Disabled() bool { return e.Status == "disabled" }

// ErrRegistry is returned for a registry export or map that cannot be read.
var ErrRegistry = errors.New("census: bad registry")

var registryName = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// LoadRegistry reads the export and, when mapData is not nil, the map.
func LoadRegistry(export []byte, loadedAt time.Time, mapData []byte) (*Registry, error) {
	sum := sha256.Sum256(export)
	reg := &Registry{Digest: hex.EncodeToString(sum[:]), LoadedAt: loadedAt.UTC(), Map: map[model.ID]string{}}
	res := parse.Parse(parse.JSON, export, parse.ConfigLimits(nil))
	if res.Refusal != nil {
		return nil, fmt.Errorf("%w: export could not be read: %s", ErrRegistry, res.Refusal.Reason)
	}
	list := res.Tree.Root
	if list == nil || list.Kind != parse.List {
		return nil, fmt.Errorf("%w: export is not a list of agents", ErrRegistry)
	}
	seen := map[string]bool{}
	for i, n := range list.Items {
		name, _ := n.Get("name").Str()
		if n.Kind != parse.Map || !registryName.MatchString(name) || n.Ambiguous("name") {
			reg.Problems = append(reg.Problems, Notice{Reason: NoticeRegistryInvalid, Entry: i + 1,
				Message: "registry entry ignored: no valid name"})
			continue
		}
		if seen[name] {
			return nil, fmt.Errorf("%w: name %q appears twice", ErrRegistry, name)
		}
		seen[name] = true
		e := RegistryEntry{Index: i, Name: name}
		owner, _ := n.Get("owner").Str()
		e.Owner = model.T(owner)
		e.Status, _ = n.Get("status").Str()
		if attrs := n.Get("attrs"); attrs != nil && !n.Ambiguous("attrs") && !attrs.Ambiguous("muster_id") {
			if id, ok := attrs.Get("muster_id").Str(); ok && model.ID(id).Kind() == model.KindAgent {
				e.MusterID = model.ID(id)
			}
		}
		reg.Entries = append(reg.Entries, e)
	}
	if mapData != nil {
		if err := reg.readMap(mapData); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

func (reg *Registry) readMap(data []byte) error {
	root, err := readTOML(data, "registry-map", ErrRegistry)
	if err != nil {
		return err
	}
	for _, k := range root.Keys() {
		if k != "schema" && k != "map" {
			return fmt.Errorf("%w: registry-map.toml has unknown key %q", ErrRegistry, k)
		}
	}
	m := root.Get("map")
	if m == nil || m.Kind != parse.Map || root.Ambiguous("map") {
		return fmt.Errorf("%w: registry-map.toml has no [map] table", ErrRegistry)
	}
	for i, e := range m.Entries {
		name, ok := e.Value.Str()
		id := model.ID(e.Key)
		switch {
		case id.Kind() != model.KindAgent || !ok || !registryName.MatchString(name):
			reg.Problems = append(reg.Problems, Notice{Reason: NoticeMapInvalid, Entry: i + 1,
				Message: "map line ignored: the key must be an agent ID and the value a registry name"})
		case m.Ambiguous(e.Key):
			reg.Problems = append(reg.Problems, Notice{Reason: NoticeMapInvalid, Entry: i + 1, Subject: id,
				Message: "map line ignored: the agent is mapped more than once"})
		default:
			reg.Map[id] = name
		}
	}
	return nil
}

// compareRegistry sets each agent's registry status and returns the
// registry entries that matched no agent for longer than staleDays.
//
// An agent is known only when a registry entry carries its ID in
// attrs.muster_id or registry-map.toml maps its ID to a registry name. Names
// are never compared: an agent renamed to look like a registered one stays
// unknown.
func compareRegistry(tenant string, agents []*model.Agent, reg *Registry, prev *RegistryState, takenAt time.Time,
	staleDays int) ([]analysis.StaleEntry, *RegistryState, []Notice) {
	notes := slices.Clone(reg.Problems)
	byName := map[string]*RegistryEntry{}
	byID := map[model.ID][]*RegistryEntry{}
	for i := range reg.Entries {
		e := &reg.Entries[i]
		byName[e.Name] = e
		if e.MusterID != "" && !e.Disabled() {
			byID[e.MusterID] = append(byID[e.MusterID], e)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(reg.Map)) {
		name := reg.Map[id]
		switch e := byName[name]; {
		case e == nil:
			notes = append(notes, Notice{Reason: NoticeMapMissing, Subject: id, Name: model.T(name),
				Message: "registry-map.toml names a registry entry that is not in the registry"})
		case e.Disabled():
			notes = append(notes, Notice{Reason: NoticeMapDisabled, Subject: id, Name: model.T(name),
				Message: "registry-map.toml names a disabled registry entry"})
		}
	}
	matched := map[string]bool{}
	for _, a := range agents {
		a.Registry = model.RegistryUnknown
		for _, e := range byID[a.ID] {
			a.Registry = model.RegistryKnown
			matched[e.Name] = true
		}
		if name, ok := reg.Map[a.ID]; ok {
			if e := byName[name]; e != nil && !e.Disabled() {
				a.Registry = model.RegistryKnown
				matched[e.Name] = true
			}
		}
	}
	state := &RegistryState{Digest: reg.Digest, LoadedAt: reg.LoadedAt, LastMatched: map[string]time.Time{}}
	var stale []analysis.StaleEntry
	for _, e := range reg.Entries {
		if matched[e.Name] {
			state.LastMatched[e.Name] = takenAt
			continue
		}
		if e.Disabled() {
			continue
		}
		// An entry no agent has matched counts from the first snapshot that
		// listed it, so reloading the export each week does not start the
		// clock again.
		last := reg.LoadedAt
		if prev != nil {
			if t, ok := prev.LastMatched[e.Name]; ok {
				last = t
			}
		}
		state.LastMatched[e.Name] = last
		if days := int(takenAt.Sub(last) / (24 * time.Hour)); days > staleDays {
			stale = append(stale, analysis.StaleEntry{
				Subject:  model.NewID(tenant, model.KindAgent, "registry", e.Name),
				Name:     model.T(e.Name),
				Evidence: model.Evidence{Path: model.T("registry.json"), Pointer: model.T("/" + strconv.Itoa(e.Index))},
				Days:     days,
			})
		}
	}
	if len(state.LastMatched) == 0 {
		state.LastMatched = nil
	}
	return stale, state, notes
}
