package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestProjectsThatGrantSomethingHaveACeiling(t *testing.T) {
	list := make([]Listed, MaxGranting+7)
	for i := range list {
		list[i] = Listed{Key: fmt.Sprintf("/srv/p%05d", i), Telling: true}
	}
	list = append(list, Listed{Key: "/srv/quiet"})
	read, cut, over := CapProjects(Input{}, "sam", list)
	if len(read) != MaxGranting || cut != 8 || over != 7 {
		t.Errorf("read %d, left %d, of which granting %d", len(read), cut, over)
	}
}

// A grant left unread must hold what was found there, unlike a quiet project.
func TestAGrantPastTheCeilingIsSaidAndHeld(t *testing.T) {
	in := Input{Tenant: "acme", File: File{SHA256: strings.Repeat("0", 64)}}
	quiet, grant := ProjectsLeftOut(in, 8, 0), ProjectsLeftOut(in, 8, 7)
	if quiet.Reason != ReasonProjectsCut || grant.Reason != ReasonLimits || grant.Pointer.Raw() != "/projects" ||
		!strings.Contains(grant.Message.Raw(), "7 of them") {
		t.Errorf("%+v\n%+v", quiet, grant)
	}
}
