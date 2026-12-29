package census

import (
	"slices"

	"github.com/Vasant18/muster/internal/analysis"
	"github.com/Vasant18/muster/internal/model"
)

// The first snapshot schema listed no instruction files.
const schemaWithoutInstructionFiles = "muster.snapshot/1.0"

// earlierInstructions is what each host's instruction paths held in the
// previous snapshot. An older snapshot's are read from its sources.
func earlierInstructions(prev *Snapshot, idx map[model.ID]model.Record) map[model.ID][]analysis.InstructionFile {
	out := map[model.ID][]analysis.InstructionFile{}
	if prev == nil {
		return out
	}
	for _, in := range prev.Inputs {
		files := in.Instructions
		if prev.Schema == schemaWithoutInstructionFiles {
			var records []model.Record
			for _, id := range in.Records {
				if r := idx[id]; r != nil {
					records = append(records, r)
				}
			}
			files = analysis.InstructionFiles(records)
		}
		out[in.Host] = append(out[in.Host], files...)
	}
	return out
}

// currentInstructions is what each host's instruction paths hold in this
// snapshot's inputs.
func currentInstructions(inputs []Input) map[model.ID][]analysis.InstructionFile {
	out := map[model.ID][]analysis.InstructionFile{}
	for _, in := range inputs {
		out[in.Host] = append(out[in.Host], slices.Clone(in.Instructions)...)
	}
	return out
}
