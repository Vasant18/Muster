package saas

import (
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/parse"
)

// The names are the properties of the agent inventory schema. The CSV column
// names are not documented; the second name of each field is the on-screen one
// and is unconfirmed until checked on a real export.
var copilotSpecs = map[Kind][]field{
	CopilotInventory: {
		f("type", true, "type", "Item type"),
		f("name", true, "name", "Item ID"),
		f("environmentId", true, "environmentId", "Environment ID"),
		f("displayName", true, "displayName", "Item name"),
		f("tenantId", false, "tenantId", "Tenant ID"),
		f("createdBy", false, "createdBy", "Created by"),
		f("ownerId", false, "ownerId", "Owner"),
		f("createdIn", false, "createdIn", "Created in"),
		f("entraAgentId", false, "entraAgentId"),
		f("entraAppId", false, "entraAppId"),
		f("botId", false, "botId"),
		f("sharing", false, "sharedWithViewers", "sharedWithViewers.entireTenant"),
		f("connectors", false, "powerPlatformConnectors"),
		f("authentication", false, "authentication"),
		f("quarantined", false, "isQuarantined"),
		f("webSearch", false, "IsWebSearchEnabledForKnowledge"),
		f("counts", false, "capabilitiesCounts"),
		f("properties", false, "properties"),
	},
}

const (
	copilotAgentType = "microsoft.copilotstudio/agents"
	maxOtherTypes    = 20
)

func readCopilot(b *binding, file int, rows *Rows) {
	other := map[string]int{}
	agents := 0
	for _, rw := range b.t.rows {
		var un unreadable
		if tid := b.str(rw, "tenantId", &un); tid != "" && !strings.EqualFold(tid, b.account) {
			b.err = refuse(b.file, rw.line, "line %d: the tenantId is %s and the account is %s; this export is from another directory", rw.line, quote(tid), quote(b.account))
			return
		}
		typ := b.str(rw, "type", &un)
		if !strings.EqualFold(typ, copilotAgentType) && !strings.EqualFold(typ, "agent") {
			if _, seen := other[typ]; seen || len(other) < maxOtherTypes {
				other[typ]++
			} else {
				other["..."]++
			}
			continue
		}
		agents++
		a := CopilotAgent{EnvironmentID: b.str(rw, "environmentId", &un), Name: b.str(rw, "name", &un), DisplayName: b.str(rw, "displayName", &un),
			OwnerID: b.str(rw, "ownerId", &un), CreatedBy: b.str(rw, "createdBy", &un), CreatedIn: b.str(rw, "createdIn", &un),
			EntraAppID: b.str(rw, "entraAppId", &un), EntraAgentID: b.str(rw, "entraAgentId", &un), BotID: b.str(rw, "botId", &un),
			Authentication: b.str(rw, "authentication", &un), Quarantined: b.tri(rw, "quarantined", &un), WebSearch: b.tri(rw, "webSearch", &un)}
		if a.Name == "" {
			un.add("name")
		}
		if a.EnvironmentID == "" {
			un.add("environmentId")
		}
		a.SharedWithTenant = sharedWithTenant(b.get(rw, "sharing"), &un)
		a.Connectors = connectors(b, rw, &un)
		if len(a.Connectors) > MaxRows {
			b.err = refuse(b.file, rw.line, "line %d: an agent lists %d connector operations; the limit is %d", rw.line, len(a.Connectors), MaxRows)
			return
		}
		a.ConnectorsTotal = operationCount(b.get(rw, "counts"), &un)
		a.Where = Where{File: file, Line: rw.line, Unreadable: un}
		rows.CopilotAgents = append(rows.CopilotAgents, a)
	}
	b.notices = append(b.notices, fmt.Sprintf("%s: %d agents read%s", CopilotInventory, agents, otherTypes(other)),
		"the inventory does not list agents made with the first version of Copilot Studio (classic bots)")
}

func otherTypes(m map[string]int) string {
	if len(m) == 0 {
		return ""
	}
	var keys []string
	total := 0
	for k, n := range m {
		keys = append(keys, k)
		total += n
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, quote(k)+": "+strconv.Itoa(m[k]))
	}
	return fmt.Sprintf("; %d rows of another type were left out (%s)", total, strings.Join(parts, ", "))
}

func sharedWithTenant(n *parse.Node, un *unreadable) Tristate {
	if n != nil && n.Kind == parse.String && strings.HasPrefix(strings.TrimSpace(n.Value), "{") {
		var ok bool
		if n, ok = jsonCell(n); !ok {
			un.add("sharedWithViewers")
			return Unknown
		}
	}
	if n != nil && n.Kind == parse.Map {
		n = at(n, "entireTenant")
	}
	t, ok := triOf(n)
	if !ok {
		un.add("sharedWithViewers")
	}
	return t
}

// operationCount reads how many connector operations the inventory counts for
// the agent; it is nil when the export does not say.
func operationCount(n *parse.Node, un *unreadable) *int {
	if n == nil || blank(n) {
		return nil
	}
	n, ok := jsonCell(n)
	if !ok || n.Kind != parse.Map {
		un.add("capabilitiesCounts")
		return nil
	}
	c := at(n, "distinctPowerPlatformConnectorsOperations")
	if c == nil || c.Kind == parse.Null {
		return nil
	}
	v, err := strconv.Atoi(strings.TrimSpace(c.Value))
	if c.Kind != parse.Number && c.Kind != parse.String || err != nil || v < 0 {
		un.add("capabilitiesCounts")
		return nil
	}
	return &v
}

// connectors reads the connector operations of one agent. It is nil when the
// export carries no connector data or the cell cannot be read, so the agent
// stays and is judged unknown.
func connectors(b *binding, rw row, un *unreadable) []ConnectorOp {
	n := b.get(rw, "connectors")
	if n == nil || blank(n) {
		return nil
	}
	n, ok := jsonCell(n)
	if !ok || n.Kind != parse.List {
		un.add("powerPlatformConnectors")
		return nil
	}
	out := []ConnectorOp{}
	for _, c := range n.Items {
		if c.Kind != parse.Map {
			un.add("powerPlatformConnectors")
			continue
		}
		id := strAt(c, "powerPlatformConnectors", un, "connectorId")
		ops := at(c, "operations")
		if ops == nil || ops.Kind != parse.List || len(ops.Items) == 0 {
			// Tabular connectors list no operations: the connector is still in use.
			if ops != nil && ops.Kind != parse.List && ops.Kind != parse.Null {
				un.add("powerPlatformConnectors")
			}
			out = append(out, ConnectorOp{ConnectorID: id, Enabled: Unknown, Consent: Unknown, ConnectionProvider: "unknown"})
			continue
		}
		for _, o := range ops.Items {
			if o.Kind != parse.Map {
				un.add("powerPlatformConnectors")
				continue
			}
			op := ConnectorOp{ConnectorID: id, OperationID: strAt(o, "powerPlatformConnectors", un, "operationId"),
				UsedAs: strAt(o, "powerPlatformConnectors", un, "usedAs")}
			var ok1, ok2 bool
			op.Enabled, ok1 = triOf(at(o, "isEnabled"))
			op.Consent, ok2 = triOf(at(o, "requiresEndUserConsent"))
			if !ok1 || !ok2 {
				un.add("powerPlatformConnectors")
			}
			switch strings.ToLower(strAt(o, "powerPlatformConnectors", un, "connectionProvider")) {
			case "user":
				op.ConnectionProvider = "user"
			case "maker":
				op.ConnectionProvider = "maker"
			default:
				op.ConnectionProvider = "unknown"
				if p := at(o, "connectionProvider"); p != nil && !blank(p) {
					un.add("powerPlatformConnectors")
				}
			}
			out = append(out, op)
			if len(out) > MaxRows {
				return out
			}
		}
	}
	slices.SortStableFunc(out, func(x, y ConnectorOp) int {
		return strings.Compare(x.ConnectorID+"\x00"+x.OperationID, y.ConnectorID+"\x00"+y.OperationID)
	})
	return out
}
