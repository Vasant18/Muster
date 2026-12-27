package census

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
	"github.com/Vasant18/muster/internal/parse"
)

// Errors for tenant files that cannot be read.
var (
	ErrWeights = errors.New("census: bad weights.toml")
	ErrOwners  = errors.New("census: bad owners.csv")
)

var pointKey = regexp.MustCompile(`^MS-[0-9]{3}\.(info|low|medium|high|critical|stdio|remote)$`)

// ParseWeights reads weights.toml over the built-in weights.
func ParseWeights(data []byte) (analysis.Weights, error) {
	w := analysis.DefaultWeights()
	root, err := readTOML(data, "weights", ErrWeights)
	if err != nil {
		return w, err
	}
	for _, k := range root.Keys() {
		if k != "schema" && k != "points" && k != "modifiers" {
			return w, fmt.Errorf("%w: unknown key %q", ErrWeights, k)
		}
	}
	err = eachNumber(root, "points", func(key string, v float64) error {
		if !pointKey.MatchString(key) || v < 0 || v > 100 {
			return fmt.Errorf("%w: points %q", ErrWeights, key)
		}
		w.Points[strings.Replace(key, ".", "/", 1)] = v
		return nil
	})
	if err != nil {
		return w, err
	}
	err = eachNumber(root, "modifiers", func(key string, v float64) error {
		switch {
		case key == "autonomous_outbound" && v >= 1 && v <= 2:
			w.AutonomousOutbound = v
		case key == "sandboxed_no_network" && v >= 0 && v <= 1:
			w.SandboxedNoNetwork = v
		default:
			return fmt.Errorf("%w: modifier %q", ErrWeights, key)
		}
		return nil
	})
	return w, err
}

func eachNumber(root *parse.Node, table string, set func(string, float64) error) error {
	n := root.Get(table)
	if n == nil {
		return nil
	}
	if n.Kind != parse.Map || root.Ambiguous(table) {
		return fmt.Errorf("%w: %s is not a table", ErrWeights, table)
	}
	for _, e := range n.Entries {
		if e.Value.Kind != parse.Number || n.Ambiguous(e.Key) {
			return fmt.Errorf("%w: %s %q is not one number", ErrWeights, table, e.Key)
		}
		v, err := strconv.ParseFloat(e.Value.Value, 64)
		// NaN fails every range check only if it is refused here.
		if err != nil || v != v {
			return fmt.Errorf("%w: %s %q is not a number", ErrWeights, table, e.Key)
		}
		if err := set(e.Key, v); err != nil {
			return err
		}
	}
	return nil
}

var ownerColumns = map[string][]string{
	"account": {"account", "user", "username", "login", "sam_account_name"},
	"owner":   {"owner", "email", "mail", "upn", "person"},
	"team":    {"team", "department", "group"},
	"shared":  {"shared", "is_shared"},
}

// ParseOwners reads owners.csv. The notes say which columns were ignored and
// which rows need a look; they never quote a cell.
func ParseOwners(data []byte) ([]analysis.OwnerEntry, []string, error) {
	data = []byte(strings.TrimPrefix(string(data), "\ufeff"))
	header, _, _ := strings.Cut(string(data), "\n")
	res := parse.Parse(parse.CSV, data, parse.ConfigLimits(nil))
	if res.Refusal != nil {
		return nil, nil, fmt.Errorf("%w: could not be read: %s", ErrOwners, res.Refusal.Reason)
	}
	rows := res.Tree.Root
	if strings.TrimSpace(header) == "" || rows == nil || rows.Kind != parse.List {
		return nil, nil, fmt.Errorf("%w: no header row", ErrOwners)
	}
	columns, notes, err := ownerHeader(header)
	if err != nil {
		return nil, nil, err
	}
	var out []analysis.OwnerEntry
	for _, row := range rows.Items {
		cell := func(column string) string {
			s, _ := row.Get(columns[column]).Str()
			return strings.TrimSpace(s)
		}
		for _, e := range row.Entries {
			if s, _ := e.Value.Str(); s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
				notes = append(notes, fmt.Sprintf("line %d: a cell starts like a formula and is read as text", row.Line))
				break
			}
		}
		if cell("account") == "" {
			notes = append(notes, fmt.Sprintf("line %d: no account, row ignored", row.Line))
			continue
		}
		shared, _ := strconv.ParseBool(cell("shared"))
		out = append(out, analysis.OwnerEntry{Account: cell("account"), Principal: model.T(cell("owner")),
			Team: model.T(cell("team")), Shared: shared})
	}
	return out, notes, nil
}

// ownerHeader maps each known column to the name the file gives it.
func ownerHeader(header string) (map[string]string, []string, error) {
	res := parse.Parse(parse.CSV, []byte(header+"\n"+header), parse.ConfigLimits(nil))
	if res.Refusal != nil || res.Tree.Root == nil || len(res.Tree.Root.Items) != 1 {
		return nil, nil, fmt.Errorf("%w: the header row could not be read", ErrOwners)
	}
	columns := map[string]string{}
	var notes []string
	for _, e := range res.Tree.Root.Items[0].Entries {
		name := strings.ToLower(strings.TrimSpace(e.Key))
		found := false
		for column, aliases := range ownerColumns {
			if !slices.Contains(aliases, name) {
				continue
			}
			if _, dup := columns[column]; dup {
				return nil, nil, fmt.Errorf("%w: two %s columns", ErrOwners, column)
			}
			columns[column], found = e.Key, true
		}
		if !found {
			notes = append(notes, "column "+e.Key+" is ignored")
		}
	}
	for _, column := range []string{"account", "owner"} {
		if _, ok := columns[column]; !ok {
			return nil, nil, fmt.Errorf("%w: no %s column", ErrOwners, column)
		}
	}
	return columns, notes, nil
}
