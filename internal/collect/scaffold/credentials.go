package scaffold

import (
	"fmt"
	"slices"

	"github.com/Vasant18/muster/internal/collect"
	"github.com/Vasant18/muster/internal/model"
)

// MaxCredentials is how many credentials one file can add.
const MaxCredentials = 5000

// CapCredentials drops the credentials past the limit and says how many.
func (s *Sink) CapCredentials(res *collect.Result) {
	n := 0
	res.Records = slices.DeleteFunc(res.Records, func(r model.Record) bool {
		if _, ok := r.(*model.Credential); !ok {
			return false
		}
		n++
		return n > MaxCredentials
	})
	if n > MaxCredentials {
		res.Notes = append(res.Notes, model.Note{Rule: "MS-900", Reason: collect.ReasonLimits, Source: s.Src, Path: s.In.File.Path,
			Message: model.T(fmt.Sprintf("%d credentials of this file were not recorded", n-MaxCredentials))})
	}
}
