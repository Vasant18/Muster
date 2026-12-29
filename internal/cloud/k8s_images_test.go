package cloud

import (
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func TestK8sImageFormsMatch(t *testing.T) {
	digest := "docker.io/n8nio/n8n@sha256:ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34"
	for _, image := range []string{
		digest,
		"n8nio/n8n:1.80",
		"n8nio/n8n",
		"n8nio/n8n:latest@sha256:ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34ab12cd34",
		"docker.io/n8nio/n8n:1.80",
		"index.docker.io/n8nio/n8n:1.80",
		"N8NIO/N8N:1.80",
	} {
		imp, _ := k8sRead(t, replace(t, k8sSet(t), K8sWorkloads, digest, image))
		v := recordsOf(t, imp, nil)
		if a := v.agents["n8n"]; a == nil || a.Tool != "n8n" || a.AgentKind != model.WorkflowAgent {
			t.Errorf("%s: not recognised: %+v", image, a)
		}
	}
	for _, image := range []string{"registry.example.com/team/n8n-like:1.0", "registry.example.com:5000/mirror/n8nio/n8n:1.80"} {
		imp, _ := k8sRead(t, replace(t, k8sSet(t), K8sWorkloads, digest, image))
		if a := recordsOf(t, imp, nil).agents["n8n"]; a != nil && a.AgentKind == model.WorkflowAgent {
			t.Errorf("%s was taken for the catalogue image", image)
		}
	}
}
