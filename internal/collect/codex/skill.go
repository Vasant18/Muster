package codex

import (
	"github.com/Vasant18/muster/internal/collect/instructions"
	"github.com/Vasant18/muster/internal/collect/scaffold"
)

// skill reads a SKILL.md as Claude Code's are read.
func skill(s *scaffold.Sink) { instructions.SkillInto(s) }
