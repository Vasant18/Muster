package cloud

import (
	"slices"
	"testing"
)

// FuzzRead feeds arbitrary bytes to every reader as every kind. A reader may
// refuse the set; it must never panic, hang or keep what it did not read.
func FuzzRead(f *testing.F) {
	kinds := slices.Sorted(func(yield func(Kind) bool) {
		for k := range kindProvider {
			if !yield(k) {
				return
			}
		}
	})
	for i, k := range kinds {
		f.Add(byte(i), []byte(`{}`))
		f.Add(byte(i), []byte(`{"of":"x","response":{"items":[{"kind":"Pod"}]}}`))
		for _, c := range provCases {
			if c.provider == kindProvider[k] {
				for _, file := range c.set(f) {
					if file.Kind == k {
						f.Add(byte(i), file.Data)
					}
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, k byte, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		kind := kinds[int(k)%len(kinds)]
		p := kindProvider[kind]
		o := opts(t, p, "123456789012")
		files := []File{{Name: "a.json", Kind: kind, Data: data, ModTime: older}}
		// Give each provider's required kinds a trivial partner so the reader runs.
		for _, extra := range partners[p] {
			if extra != kind {
				files = append(files, File{Name: "b.json", Kind: extra, Data: []byte(`{}`), ModTime: older})
			}
		}
		imp, _, err := Read(files, o)
		if err != nil {
			return
		}
		if _, _, err := Encode(imp, o.Engine, o.Key); err != nil {
			t.Fatalf("a read set cannot be stored: %v", err)
		}
	})
}

// partners are the kinds a provider needs besides the one under test.
var partners = map[Provider][]Kind{
	AWS: {AWSAgents}, Azure: {AzureProjects, AzureAgents}, GCP: {GCPProject, GCPAgents}, Kubernetes: {K8sNamespaces, K8sWorkloads},
}
