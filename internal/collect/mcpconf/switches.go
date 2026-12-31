package mcpconf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// MaxDeniedTools bounds the tools recorded as switched off for one server.
const MaxDeniedTools = 1000

// MaxString is the longest value from a file that goes into a record as written.
const MaxString = 255

// Short gives a value too long to keep as its length and a digest.
func Short(v string) string {
	if len(v) <= MaxString {
		return v
	}
	sum := sha256.Sum256([]byte(v))
	return fmt.Sprintf("<%d bytes sha256:%s>", len(v), hex.EncodeToString(sum[:6]))
}

// SwitchedOff is true only when every reading of disabled is true.
func SwitchedOff(n *parse.Node) bool {
	vs := n.All("disabled")
	for _, v := range vs {
		if v.Kind != parse.Bool || v.Value != "true" {
			return false
		}
	}
	return len(vs) > 0
}

// DeniedTools is the tools every reading of disabledTools switches off.
func DeniedTools(n *parse.Node) []model.Text {
	vs := n.All("disabledTools")
	if len(vs) == 0 {
		return nil
	}
	lists := map[string]int{}
	for i, v := range vs {
		for _, t := range StrList(v) {
			if lists[t] == i {
				lists[t] = i + 1
			}
		}
	}
	var out []model.Text
	for _, t := range StrList(vs[0]) {
		if t != "" && lists[t] == len(vs) && len(out) < MaxDeniedTools {
			lists[t] = 0
			out = append(out, model.T(Short(t)))
		}
	}
	return out
}

// SetTransport changes how a remote entry is reached, and its ID with it.
func (c Ctx) SetTransport(e Entry, t model.Transport) {
	u := SplitURL(e.URL)
	e.Server.Transport = t
	e.Server.ID = model.McpRemoteID(c.Tenant, t, u.Scheme, u.Host, u.Port, u.Path)
	if u.Host == "" {
		e.Server.ID = model.NewID(c.Tenant, model.KindMcpServer, string(t), e.URL)
	}
}

// Retyped is a second reading of a remote entry with another transport. It has
// no credentials of its own: the first reading has them.
func (c Ctx) Retyped(e Entry, t model.Transport) Entry {
	s := *e.Server
	s.Evidence = slices.Clone(s.Evidence)
	s.ToolsDeny = slices.Clone(s.ToolsDeny)
	s.UsedBy = nil
	out := Entry{Name: e.Name, URL: e.URL, Server: &s, Disabled: e.Disabled}
	c.SetTransport(out, t)
	return out
}
