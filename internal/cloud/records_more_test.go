package cloud

import "testing"

// A privileged container is a grant of its service account, but only the
// agent whose container is privileged holds it.
func TestK8sPrivilegedGrantBelongsToThePrivilegedAgent(t *testing.T) {
	files := replace(t, k8sSet(t), K8sWorkloads, `"securityContext":{"privileged":false}}],"serviceAccountName":"plain-sa"`,
		`"securityContext":{"privileged":false}}],"serviceAccountName":"priv-sa"`)
	imp, _ := k8sRead(t, files)
	v := recordsOf(t, imp, nil)
	v.has(t, "privileged-agent", "allow cloud:role:pod.privileged @namespace/agents")
	v.lacks(t, "unprivileged-agent", "pod.privileged")
}

// Only the grants of AWS and Google Cloud imports are linked to workloads.
func TestCloudLinksOnlyAWSAndGCP(t *testing.T) {
	grant := func(p Provider) *Import {
		return &Import{Tenant: "acme", Provider: p, Account: "a", Rows: Rows{Grants: []Grant{{Identity: "svc", Action: "x", Resource: "*"}}}}
	}
	for p, want := range map[Provider]int{AWS: 1, GCP: 1, Azure: 0, Kubernetes: 0} {
		if got := len(NewLinks("acme", grant(p)).of("acme", "svc")); got != want {
			t.Errorf("%s grants linked: %d, want %d", p, got, want)
		}
	}
	if got := NewLinks("acme", grant(AWS)).of("other", "svc"); len(got) != 0 {
		t.Error("links of one tenant are given to another")
	}
	if got := NewLinks("other", grant(AWS)).of("other", "svc"); len(got) != 0 {
		t.Error("an import of another tenant was linked")
	}
}
