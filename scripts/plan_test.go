package scripts

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// plans are the golden AgentShield plans that internal/export writes.
var plans = []string{
	"../internal/export/testdata/golden/small-office/agentshield-plan.sh",
	"../internal/export/testdata/golden/hostile/agentshield-plan.sh",
}

func posixShells(t *testing.T) [][]string {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	sh := [][]string{{"/bin/sh"}}
	if p, err := exec.LookPath("dash"); err == nil {
		sh = append(sh, []string{p})
	}
	if p, err := exec.LookPath("bash"); err == nil {
		sh = append(sh, []string{p, "--posix"})
	}
	return sh
}

// TestPlanParsesWithShN: every golden plan is valid shell syntax.
func TestPlanParsesWithShN(t *testing.T) {
	for _, sh := range posixShells(t) {
		for _, p := range plans {
			out, err := exec.Command(sh[0], append(sh[1:], "-n", p)...).CombinedOutput()
			if err != nil {
				t.Errorf("%s -n %s: %v\n%s", sh[0], filepath.Base(filepath.Dir(p)), err, out)
			}
		}
	}
}

// TestPlanGuardStops runs each plan without the review variable, with an
// empty PATH so no veilctl could be found: the guard must stop it first.
func TestPlanGuardStops(t *testing.T) {
	empty := t.TempDir()
	for _, sh := range posixShells(t) {
		for _, p := range plans {
			p, err := filepath.Abs(p)
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sh[0], append(sh[1:], p)...)
			cmd.Env = []string{"PATH=" + empty, "HOME=" + empty}
			cmd.Dir = empty
			out, err := cmd.CombinedOutput()
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 2 {
				t.Errorf("%s %s: want exit 2 from the guard, got %v\n%s", sh[0], filepath.Base(filepath.Dir(p)), err, out)
			}
			if !strings.Contains(string(out), "Set MUSTER_PLAN_REVIEWED=yes after review.") {
				t.Errorf("%s: guard message missing: %s", sh[0], out)
			}
		}
	}
}
