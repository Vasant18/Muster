package network

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Vasant18/muster/internal/model"
)

// MaxMapRows is the most rows read from network-clients.csv.
const MaxMapRows = 100_000

// ParseMap reads the operator's own evidence: one row per client with the ID
// of the host it is. A row that cannot be used is left out and counted in a
// note; the notes name line numbers, never the row's text. Two rows that give
// one client two hosts are both left out.
func ParseMap(data []byte) ([]MapRow, []string, error) {
	r := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	head, err := r.Read()
	if err != nil || len(head) != 2 || !strings.EqualFold(strings.TrimSpace(head[0]), "client") || !strings.EqualFold(strings.TrimSpace(head[1]), "host") {
		return nil, nil, errors.New("the header must be client,host")
	}
	var rows []MapRow
	var notes []string
	seen := map[string]model.ID{}
	conflict := map[string]bool{}
	bad := 0
	for n := 2; ; n++ {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if n-1 > MaxMapRows {
			return nil, nil, fmt.Errorf("more than %d rows", MaxMapRows)
		}
		if err != nil || len(rec) != 2 {
			bad++
			continue
		}
		key, ok := mapKey(strings.TrimSpace(rec[0]))
		host := model.ID(strings.TrimSpace(rec[1]))
		if !ok || !host.Valid() || host.Kind() != model.KindHost {
			bad++
			continue
		}
		if prev, dup := seen[key]; dup && prev != host {
			conflict[key] = true
		}
		seen[key] = host
	}
	for k, h := range seen {
		if conflict[k] {
			continue
		}
		rows = append(rows, MapRow{Client: k, Host: h})
	}
	if bad > 0 {
		notes = append(notes, fmt.Sprintf("network-clients.csv: %d row(s) were not a client key and a host ID and were ignored", bad))
	}
	if len(conflict) > 0 {
		notes = append(notes, fmt.Sprintf("network-clients.csv: %d client(s) are given two different hosts and were ignored", len(conflict)))
	}
	return rows, notes, nil
}

// mapKey puts a client key in the form the imports use.
func mapKey(s string) (string, bool) {
	kind, v, ok := strings.Cut(s, ":")
	if !ok {
		return "", false
	}
	switch kind {
	case "addr":
		a, ok := ParseAddr(v)
		if !ok {
			return "", false
		}
		return "addr:" + a.String(), true
	case "name":
		n, ok := ValidName(v)
		if !ok {
			return "", false
		}
		return "name:" + n, true
	case "plane":
		if !clientKeyRe.MatchString("plane:" + v) {
			return "", false
		}
		return "plane:" + v, true
	}
	return "", false
}
