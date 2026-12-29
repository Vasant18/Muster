package cloud

import (
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/muster/internal/model"
)

func anyRuleEndsWith(v view, suffix string) bool {
	for _, ps := range v.perms {
		if slices.ContainsFunc(ps, func(p *model.Permission) bool { return strings.HasSuffix(p.Rule.Raw(), suffix) }) {
			return true
		}
	}
	return false
}

func TestAWSForeignARNRefused(t *testing.T) {
	foreign := func(k Kind, from, to string) {
		t.Helper()
		_, _, err := Read(replace(t, awsSet(t), k, from, to), awsOpts(t))
		refusedWith(t, err, CodeAccount)
	}
	foreign(AWSAgents, "arn:aws:iam::123456789012:role/service-role/BedrockAgentSupport", "arn:aws:iam::555555555555:role/service-role/BedrockAgentSupport")
	foreign(AWSAgents, "arn:aws:bedrock:us-east-1:123456789012:agent/AGENT00002", "arn:aws:bedrock:us-east-1:555555555555:agent/AGENT00002")
	foreign(AWSRuntimes, "arn:aws:iam::123456789012:role/AgentCoreRuntimeRole", "arn:aws:iam::555555555555:role/AgentCoreRuntimeRole")
	foreign(AWSRoles, `"Arn":"arn:aws:iam::123456789012:role/RefundRole"`, `"Arn":"arn:aws:iam::555555555555:role/RefundRole"`)
}

func TestAWSPolicyDocumentForms(t *testing.T) {
	imp, _ := readOK(t, awsSet(t), awsOpts(t))
	if !hasGrant(imp.grantsOf("OrderLookupRole"), "dynamodb:GetItem", "arn:aws:dynamodb:us-east-1:123456789012:table/orders") {
		t.Error("a statement given as an object was not read")
	}
	if !hasGrant(imp.grantsOf("GatewayRole"), "lambda:InvokeFunction", "arn:aws:lambda:us-east-1:123456789012:function:order-lookup") {
		t.Error("a URL-encoded document was not read")
	}
	broken := replace(t, awsSet(t), AWSRoles,
		`"PolicyName":"refund","PolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem"],"Resource":"*"}]}`,
		`"PolicyName":"refund","PolicyDocument":"%7Bnot-json"`)
	imp, _ = readOK(t, broken, awsOpts(t))
	if !hasGrant(imp.grantsOf("RefundRole"), "policy-unreadable", "*") {
		t.Errorf("a broken document was read as nothing: %+v", imp.grantsOf("RefundRole"))
	}
	v := recordsOf(t, imp, nil)
	if !anyRuleEndsWith(v, ":policy-unreadable") {
		t.Error("an unreadable policy gave no permission to flag")
	}
}

func TestAWSNegatedStatementIsBroad(t *testing.T) {
	files := replace(t, awsSet(t), AWSRoles, `"Action":["dynamodb:PutItem"],"Resource":"*"`, `"NotAction":["iam:*"],"Resource":"*"`)
	imp, _ := readOK(t, files, awsOpts(t))
	var neg *Grant
	for _, g := range imp.grantsOf("RefundRole") {
		if g.Negated {
			neg = &g
		}
	}
	if neg == nil || neg.Action != "*" || neg.Resource != "*" {
		t.Fatalf("NotAction was read as nothing: %+v", imp.grantsOf("RefundRole"))
	}
	if !anyRuleEndsWith(recordsOf(t, imp, nil), ":negated") {
		t.Error("a negated statement gave no permission to flag")
	}
}

func TestAWSAllVersionsUnion(t *testing.T) {
	imp, _ := readOK(t, awsSet(t), awsOpts(t))
	var names []string
	for _, tl := range imp.toolsOf("AGENT00001") {
		names = append(names, tl.Name)
	}
	if !slices.Contains(names, "order-lookup") || !slices.Contains(names, "refund") {
		t.Errorf("a tool seen in only one version was dropped: %v", names)
	}
}

func TestAWSAbsentAuthorizerIsIAM(t *testing.T) {
	imp, _ := readOK(t, awsSet(t), awsOpts(t))
	rt := imp.endpointOf("rt_one-AbCdEf")
	if rt == nil || rt.Authentication != "iam" {
		t.Errorf("a runtime with no authorizer: %+v", rt)
	}
	if gw := imp.endpointOf("gw-one-abc123"); gw == nil || gw.Authentication != "none" {
		t.Errorf("a gateway with authorizerType NONE: %+v", gw)
	}
	if gw := imp.endpointOf("gw-two-def456"); gw == nil || gw.Authentication == "none" {
		t.Errorf("a gateway with a JWT authorizer: %+v", gw)
	}
}

func TestCloudUnresolvedRoleKept(t *testing.T) {
	imp, _ := readOK(t, without(awsSet(t), AWSRoles), awsOpts(t))
	a := imp.agent("AGENT00001")
	if a == nil || len(a.Identities) == 0 || a.Identities[0].Resolved == Yes {
		t.Fatalf("an agent whose role is not in the set: %+v", a)
	}
	v := recordsOf(t, imp, nil)
	if v.agents["support-bot"] == nil {
		t.Fatal("the agent was dropped")
	}
	if !anyRuleEndsWith(v, ":unresolved") {
		t.Error("an unresolved role gave no permission to flag")
	}
}
