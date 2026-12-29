package cloud

import (
	"slices"
	"strings"
	"testing"
)

const awsAccount = "123456789012"

var awsAll = []Kind{AWSAgents, AWSAgentAliases, AWSActionGroups, AWSAgentKBs, AWSAgentCollabs, AWSRuntimes, AWSGateways,
	AWSGatewayTargets, AWSLambdaFunctions, AWSRoles, AWSTags, AWSEvents}

func awsOpts(t testing.TB) Options { return opts(t, AWS, awsAccount) }

func awsSet(t testing.TB) []File { return fixtures(t, "aws", awsAll...) }

func (imp *Import) agent(res string) *Agent {
	for i := range imp.Rows.Agents {
		if strings.HasSuffix(imp.Rows.Agents[i].Resource, res) {
			return &imp.Rows.Agents[i]
		}
	}
	return nil
}

func (imp *Import) toolsOf(res string) []Tool {
	var out []Tool
	for _, t := range imp.Rows.Tools {
		if strings.HasSuffix(t.Agent, res) {
			out = append(out, t)
		}
	}
	return out
}

func (imp *Import) grantsOf(identity string) []Grant {
	var out []Grant
	for _, g := range imp.Rows.Grants {
		if strings.HasSuffix(g.Identity, identity) {
			out = append(out, g)
		}
	}
	return out
}

func hasGrant(gs []Grant, action, resource string) bool {
	return slices.ContainsFunc(gs, func(g Grant) bool { return g.Action == action && (resource == "" || g.Resource == resource) })
}

func TestAWSReadsTheSet(t *testing.T) {
	imp, notices := readOK(t, awsSet(t), awsOpts(t))
	if imp.Provider != AWS || imp.Account != awsAccount || imp.Partial || len(imp.Files) != len(awsAll) {
		t.Fatalf("%+v", imp)
	}
	if !slices.Equal(imp.Locations, []string{"us-east-1"}) {
		t.Errorf("locations %v", imp.Locations)
	}
	names := map[string]string{}
	for _, a := range imp.Rows.Agents {
		names[a.Type+"/"+a.Name] = a.State
	}
	for _, want := range []string{"bedrock-agent/support-bot", "bedrock-agent/ops-agent", "agentcore-runtime/rt_one", "agentcore-gateway/gw-one", "agentcore-gateway/gw-two"} {
		if names[want] != StateEnabled {
			t.Errorf("%s: %v", want, names)
		}
	}
	a := imp.agent("AGENT00001")
	if a.Location != "us-east-1" || len(a.Identities) != 3 || a.Identities[0].How != HowRole || a.Identities[0].Resolved != Yes {
		t.Errorf("support-bot: %+v", a)
	}
	var tools []string
	for _, tl := range imp.toolsOf("AGENT00001") {
		tools = append(tools, tl.Kind+":"+tl.Name+":"+tl.Approval)
	}
	slices.Sort(tools)
	if !slices.Contains(tools, "function:order-lookup:none") || !slices.Contains(tools, "function:refund:ask") || !slices.Contains(tools, "knowledge:KB00000001:none") {
		t.Errorf("tools %v", tools)
	}
	if g := imp.grantsOf("role/service-role/BedrockAgentSupport"); !hasGrant(g, "s3:GetObject", "arn:aws:s3:::acme-docs/*") || hasGrant(g, "s3:DeleteObject", "") {
		t.Errorf("deny statements are not evaluated: %+v", g)
	}
	if !hasGrant(imp.grantsOf("BedrockAgentOps"), "*", "*") {
		t.Error("AdministratorAccess gives * on *")
	}
	if !hasGrant(imp.grantsOf("AgentCoreRuntimeRole"), "bedrock:Get*", "*") {
		t.Error("an attached managed policy was not expanded")
	}
	if !hasGrant(imp.grantsOf("GatewayRole"), "lambda:InvokeFunction", "") {
		t.Error("a URL-encoded policy document was not read")
	}
	if len(imp.Rows.Creators) != 2 {
		t.Errorf("creators %+v", imp.Rows.Creators)
	}
	if len(imp.Rows.Secrets) != 3 {
		t.Errorf("secrets %+v", imp.Rows.Secrets)
	}
	if len(notices) == 0 {
		t.Error("no notices")
	}
}

func TestAWSOrderIndependent(t *testing.T) {
	a, _ := readOK(t, awsSet(t), awsOpts(t))
	files := awsSet(t)
	slices.Reverse(files)
	b, _ := readOK(t, files, awsOpts(t))
	if !equalImports(a, b) {
		t.Error("the order of files changed the import")
	}
}

func init() {
	provCases = append(provCases, provCase{
		name: "aws", provider: AWS, account: awsAccount, set: awsSet, hostKind: AWSRuntimes,
		foreign: func(t testing.TB, f []File) []File {
			return replace(t, f, AWSAgents, "bedrock:us-east-1:123456789012:agent/AGENT00002", "bedrock:us-east-1:999999999999:agent/AGENT00002")
		},
		partial: func(t testing.TB, f []File) []File {
			return replace(t, f, AWSLambdaFunctions, `"Functions":[`, `"NextMarker":"tok","Functions":[`)
		},
		wrongKind: func(t testing.TB, f []File) []File {
			return replace(t, f, AWSAgents, `"agentName":"support-bot"`, `"agentName":5`)
		},
		errorBody: `{"Error":{"Code":"AccessDenied","Message":"User is not authorized"}}`,
	})
}
