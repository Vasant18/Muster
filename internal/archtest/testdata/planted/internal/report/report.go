package report

import (
	"os/exec"

	"example.com/planted/internal/model"
)

var _ = exec.Command

func Render(t model.Text) string { return t.Raw() }
