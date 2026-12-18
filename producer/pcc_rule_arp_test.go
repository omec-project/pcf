// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"math"
	"path"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/idgenerator"
)

// The ARP every new PCC rule is checked against end to end: the creation and the modification of an
// application session, the IMS media sub components, and a UE-initiated resource request.

const (
	testArpUeIpv4  = "10.45.0.77"
	testArpAfAppId = "arp-app"
	// features 9, 11 and 12: MCPTT-Preemption with the MCPTT and PrioritySharing features it requires
	// (TS 29.514 table 5.8-1)
	mcpttPreemption = "0d00"
)

func arpOf(priority int32, preemptCap models.PreemptionCapability, preemptVuln models.PreemptionVulnerability) *models.Arp {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(priority)
	arp.SetPreemptCap(preemptCap)
	arp.SetPreemptVuln(preemptVuln)
	return arp
}

// authorizedArp is the ARP of the default QoS the PCF authorized for the session: what the operator
// configured for the subscriber, and what new PCC rules start from.
var authorizedArp = arpOf(3, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE)

// arpSession is an established session whose authorized default QoS has authorizedArp, while its
// subscribed default QoS has priority level 8, so a rule that took the subscription would show it.
func arpSession(t *testing.T) *pcfContext.UeSmPolicyData {
	t.Helper()
	authDefQos := models.NewAuthorizedDefaultQos()
	authDefQos.SetVar5qi(9)
	authDefQos.SetArp(*authorizedArp)
	sessRule := models.NewSessionRule("internet-1")
	sessRule.SetAuthDefQos(*authDefQos)
	decision := models.NewSmPolicyDecision()
	decision.SetSessRules(map[string]*models.SessionRule{"internet-1": sessRule})
	decision.SetPccRules(map[string]*models.PccRule{})

	smPolicy := establishedSession(t, nil, decision)
	smPolicy.PolicyContext.SetIpv4Address(testArpUeIpv4)
	// The UE establishedSession stored, with the application session identifiers the PCF gives
	// every UE it creates.
	val, ok := pcfContext.PCF_Self().UePool.Load(testEstablishedSupi)
	if !ok {
		t.Fatal("fixture: the established session's UE is not stored")
	}
	ue := val.(*pcfContext.UeContext)
	ue.AppSessionIDGenerator = idgenerator.NewGenerator(1, math.MaxInt64)
	smPolicy.PcfUe = ue
	smPolicy.PackFiltMapToPccRuleId = map[string]string{}
	smPolicy.PccRuleIdGenarator = 1
	smPolicy.PackFiltIdGenarator = 1
	return smPolicy
}

// withMcpttPreemption has the PCF support "MCPTT-Preemption" on Npcf_PolicyAuthorization for the
// duration of the test.
func withMcpttPreemption(t *testing.T) {
	t.Helper()
	withPolicyAuthorizationFeatures(t, mcpttPreemption)
}

// withPolicyAuthorizationFeatures has the PCF support suppFeat on Npcf_PolicyAuthorization for the
// duration of the test.
func withPolicyAuthorizationFeatures(t *testing.T, suppFeat string) {
	t.Helper()
	feats, err := pcfContext.NewSupportedFeature(suppFeat)
	if err != nil {
		t.Fatalf("supported features %q: %v", suppFeat, err)
	}
	self := pcfContext.PCF_Self()
	original, had := self.PcfSuppFeats[models.SERVICENAME_NPCF_POLICYAUTHORIZATION]
	self.PcfSuppFeats[models.SERVICENAME_NPCF_POLICYAUTHORIZATION] = *feats
	t.Cleanup(func() {
		if had {
			self.PcfSuppFeats[models.SERVICENAME_NPCF_POLICYAUTHORIZATION] = original
		} else {
			delete(self.PcfSuppFeats, models.SERVICENAME_NPCF_POLICYAUTHORIZATION)
		}
	})
}

// suggestingPreemption is a media component for testArpAfAppId that suggests may pre-empt and not
// pre-emptable.
func suggestingPreemption() models.MediaComponent {
	medComp := models.NewMediaComponent(1)
	medComp.SetAfAppId(testArpAfAppId)
	medComp.SetMedType(models.MEDIATYPE_DATA)
	medComp.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
	medComp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	return *medComp
}

// firstPrecedence gives a media rule of smPolicy the first precedence there is for it.
func firstPrecedence(smPolicy *pcfContext.UeSmPolicyData) func() (int32, error) {
	return func() (int32, error) { return allocatePrecedence(smPolicy, 0) }
}

// postAppSession creates an application session on arpSession's UE address with the media
// component and the features the AF asks for, and returns the ARP of the PCC rule it installed.
func postAppSession(t *testing.T, smPolicy *pcfContext.UeSmPolicyData, medComp models.MediaComponent, suppFeat string) models.Arp {
	t.Helper()
	createAppSession(t, medComp, suppFeat)
	return ruleArp(t, smPolicy, testArpAfAppId)
}

// createAppSession creates an application session on arpSession's UE address with the media
// component and the features the AF asks for, and returns its identifier.
func createAppSession(t *testing.T, medComp models.MediaComponent, suppFeat string) string {
	t.Helper()
	reqData := models.NewAppSessionContextReqData(testAfNotifyURI, suppFeat)
	reqData.SetNotifUri(testAfNotifyURI)
	reqData.SetSuppFeat(suppFeat)
	reqData.SetUeIpv4(testArpUeIpv4)
	reqData.SetMedComponents(map[string]models.MediaComponent{"1": medComp})
	appSessCtx := models.NewAppSessionContext()
	appSessCtx.SetAscReqData(*reqData)

	_, location, problem := postAppSessCtxProcedure(appSessCtx)
	if problem != nil {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	id := path.Base(location)
	t.Cleanup(func() { pcfContext.PCF_Self().AppSessionPool.Delete(id) })
	return id
}

// ruleArp returns the ARP of the QoS data of the PCC rule for appID.
func ruleArp(t *testing.T, smPolicy *pcfContext.UeSmPolicyData, appID string) models.Arp {
	t.Helper()
	_, rule, found := util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.GetPccRules(), appID)
	if !found {
		t.Fatalf("no PCC rule installed for %q", appID)
	}
	return qosArp(t, smPolicy, rule)
}

func qosArp(t *testing.T, smPolicy *pcfContext.UeSmPolicyData, rule *models.PccRule) models.Arp {
	t.Helper()
	if len(rule.GetRefQosData()) != 1 || !smPolicy.PolicyDecision.HasQosDecs() {
		t.Fatalf("PCC rule %s has no QoS data", rule.GetPccRuleId())
	}
	qosData, ok := smPolicy.PolicyDecision.GetQosDecs()[rule.GetRefQosData()[0]]
	if !ok || !qosData.HasArp() {
		t.Fatalf("QoS data %s of PCC rule %s has no ARP", rule.GetRefQosData()[0], rule.GetPccRuleId())
	}
	return qosData.GetArp()
}

// sameArp compares two ARPs attribute by attribute. util.CompareViaJSON cannot be used for them: it
// reads exported fields only, and the priority level is an openapi.NullableInt32, whose fields are
// all unexported, so every priority level would compare equal.
func sameArp(a, b *models.Arp) bool {
	if a == nil || b == nil {
		return a == b
	}
	aPrio, aSet := a.GetPriorityLevelOk()
	bPrio, bSet := b.GetPriorityLevelOk()
	if aSet != bSet || (aSet && (aPrio == nil) != (bPrio == nil)) || (aPrio != nil && bPrio != nil && *aPrio != *bPrio) {
		return false
	}
	return a.GetPreemptCap() == b.GetPreemptCap() && a.GetPreemptVuln() == b.GetPreemptVuln()
}

func assertArp(t *testing.T, got models.Arp, want *models.Arp) {
	t.Helper()
	if !sameArp(want, &got) {
		t.Errorf("ARP: got %+v, want %+v", got, *want)
	}
}

// Without MCPTT-Preemption, the rule takes the ARP of the authorized default QoS as it is, even
// though the media component suggests other pre-emption values.
func TestPostAppSessionRuleTakesTheAuthorizedArp(t *testing.T) {
	smPolicy := arpSession(t)
	assertArp(t, postAppSession(t, smPolicy, suggestingPreemption(), ""), authorizedArp)
}

// With MCPTT-Preemption negotiated, the suggested pre-emption values replace the authorized ones
// and the priority level stays the authorized one (TS 29.514 clause 4.2.2.21).
func TestPostAppSessionRuleTakesTheSuggestedPreemptionWithTheFeature(t *testing.T) {
	withMcpttPreemption(t)
	smPolicy := arpSession(t)
	assertArp(t, postAppSession(t, smPolicy, suggestingPreemption(), mcpttPreemption),
		arpOf(3, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE))
}

// modifyAppSession adds a media component for appID to an application session whose negotiated
// features are suppFeat, and returns the ARP of the PCC rule it installed.
func modifyAppSession(t *testing.T, smPolicy *pcfContext.UeSmPolicyData, id, appID, suppFeat string) models.Arp {
	t.Helper()
	appSession := appSessionOn(t, smPolicy, id)
	respData := models.NewAppSessionContextRespData()
	respData.SetSuppFeat(suppFeat)
	appSession.AppSessionContext.SetAscRespData(*respData)

	medComp := models.NewMediaComponentRm(2)
	medComp.SetAfAppId(appID)
	medComp.SetMedType(models.MEDIATYPE_DATA)
	medComp.SetPreemptCap(models.PreemptionCapabilityRm(models.PREEMPTIONCAPABILITY_MAY_PREEMPT))
	medComp.SetPreemptVuln(models.PreemptionVulnerabilityRm(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE))
	update := models.NewAppSessionContextUpdateData()
	update.SetMedComponents(map[string]*models.MediaComponentRm{"2": medComp})
	if problem, _ := ModAppSessionContextProcedure(id, *update); problem != nil {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	return ruleArp(t, smPolicy, appID)
}

func TestModAppSessionRuleTakesTheAuthorizedArp(t *testing.T) {
	smPolicy := arpSession(t)
	assertArp(t, modifyAppSession(t, smPolicy, "app-arp-mod-1", "arp-mod-app", ""), authorizedArp)
}

func TestModAppSessionRuleTakesTheSuggestedPreemptionWithTheFeature(t *testing.T) {
	smPolicy := arpSession(t)
	assertArp(t, modifyAppSession(t, smPolicy, "app-arp-mod-2", "arp-mod-app", mcpttPreemption),
		arpOf(3, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE))
}

// IMS media described by sub components keep their own ARP, priority level 8, may pre-empt and not
// pre-emptable, whatever the session's, and take the suggested pre-emption only with the feature.
func TestCombinedMediaSubComponentsArp(t *testing.T) {
	testCases := []struct {
		name     string
		suppFeat string
		want     *models.Arp
	}{
		{
			name: "IMS ARP without the feature",
			want: arpOf(8, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE),
		},
		{
			name:     "suggested pre-emption with the feature",
			suppFeat: mcpttPreemption,
			want:     arpOf(8, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy := newCombinedMediaTestPolicy()
			medComp := models.NewMediaComponent(1)
			medComp.SetMedType(models.MEDIATYPE_AUDIO)
			medComp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
			medComp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
			subs := []models.MediaSubComponent{rtpFlow(1, "5000", "")}
			rule, problem := handleCombinedMediaSubComponents(smPolicy, medComp, subs, 1, flowInfosOf(t, subs), firstPrecedence(smPolicy),
				pendingMedia{suppFeat: tc.suppFeat})
			if problem != nil {
				t.Fatalf("unexpected problem details: %+v", problem)
			}
			assertArp(t, qosArp(t, smPolicy, rule), tc.want)
		})
	}
}

// A PCC rule the UE asks for takes the ARP of the authorized default QoS, not a fixed one.
func TestUeInitiatedRuleTakesTheAuthorizedArp(t *testing.T) {
	smPolicy := arpSession(t)
	request := models.SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.PolicyControlRequestTrigger{models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE},
		UeInitResReq: &models.UeInitiatedResourceRequest{
			RuleOp:       models.RULEOPERATION_CREATE_PCC_RULE,
			ReqQos:       models.NewRequestedQos(9),
			PackFiltInfo: []models.PacketFilterInfo{{PackFiltCont: new("permit out ip from any to any")}},
		},
	}
	if _, problem := updateSmPolicyContextProcedure(request, testEstablishedSupi+"-10"); problem != nil {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	rules := smPolicy.PolicyDecision.GetPccRules()
	if len(rules) != 1 {
		t.Fatalf("got %d PCC rules, want 1", len(rules))
	}
	for _, rule := range rules {
		assertArp(t, qosArp(t, smPolicy, rule), authorizedArp)
	}
}

// plainMedia is a media component for testArpAfAppId of medType that suggests no pre-emption.
func plainMedia(medType models.MediaType) models.MediaComponent {
	medComp := models.NewMediaComponent(1)
	medComp.SetAfAppId(testArpAfAppId)
	medComp.SetMedType(medType)
	return *medComp
}

// A PCC rule application sessions share has the ARP its current holders need (T1 of PR #455): a holder
// that joins it with a suggested pre-emption has it counted, and when that holder goes, the rule
// returns to the ARP it has without it. This holds for a non-GBR rule, which has no rates to
// reauthorize, as for a GBR one.
func TestSharedRuleArpFollowsItsHolders(t *testing.T) {
	suggested := arpOf(3, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	for _, medType := range []models.MediaType{models.MEDIATYPE_DATA, models.MEDIATYPE_AUDIO} {
		t.Run(string(medType), func(t *testing.T) {
			t.Run("a suggesting holder joins and leaves", func(t *testing.T) {
				withMcpttPreemption(t)
				smPolicy := arpSession(t)
				createAppSession(t, plainMedia(medType), mcpttPreemption)
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), authorizedArp)

				suggesting := suggestingPreemption()
				suggesting.SetMedType(medType)
				joined := createAppSession(t, suggesting, mcpttPreemption)
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), suggested)

				if problem := DeleteAppSessionContextProcedure(joined, nil); problem != nil {
					t.Fatalf("unexpected problem details: %+v", problem)
				}
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), authorizedArp)
			})
			t.Run("the suggesting holder that installed the rule leaves", func(t *testing.T) {
				withMcpttPreemption(t)
				smPolicy := arpSession(t)
				suggesting := suggestingPreemption()
				suggesting.SetMedType(medType)
				installer := createAppSession(t, suggesting, mcpttPreemption)
				createAppSession(t, plainMedia(medType), mcpttPreemption)
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), suggested)

				if problem := DeleteAppSessionContextProcedure(installer, nil); problem != nil {
					t.Fatalf("unexpected problem details: %+v", problem)
				}
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), authorizedArp)
			})
			t.Run("a holder without the feature has its suggestion left out", func(t *testing.T) {
				withMcpttPreemption(t)
				smPolicy := arpSession(t)
				createAppSession(t, plainMedia(medType), mcpttPreemption)
				suggesting := suggestingPreemption()
				suggesting.SetMedType(medType)
				createAppSession(t, suggesting, "")
				assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), authorizedArp)
			})
		})
	}
}

// Holders that suggest different pre-emption values share the most protective: the rule may pre-empt
// if any holder's may, and is not pre-emptable if any holder's is not. A holder that suggests nothing
// counts with the ARP the rule has without suggestions.
func TestCombineHolderArps(t *testing.T) {
	base := *arpOf(6, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	mayPreempt, notPreempt := models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONCAPABILITY_NOT_PREEMPT
	preemptable, notPreemptable := models.PREEMPTIONVULNERABILITY_PREEMPTABLE, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE

	testCases := []struct {
		name    string
		base    models.Arp
		demands []qosDemand
		want    *models.Arp
	}{
		{
			name: "no holders",
			base: base,
			want: &base,
		},
		{
			name:    "one holder without a suggestion",
			base:    base,
			demands: []qosDemand{{}},
			want:    &base,
		},
		{
			name: "conflicting suggestions",
			base: base,
			demands: []qosDemand{
				{preemptCap: &mayPreempt, preemptVuln: &preemptable},
				{preemptCap: &notPreempt, preemptVuln: &notPreemptable},
			},
			want: arpOf(6, mayPreempt, notPreemptable),
		},
		{
			name: "a holder without a suggestion keeps the base's protection",
			base: *arpOf(8, mayPreempt, notPreemptable),
			demands: []qosDemand{
				{preemptCap: &notPreempt, preemptVuln: &preemptable},
				{},
			},
			want: arpOf(8, mayPreempt, notPreemptable),
		},
		{
			name:    "a single holder's suggestion replaces the base's",
			base:    *arpOf(8, mayPreempt, notPreemptable),
			demands: []qosDemand{{preemptCap: &notPreempt, preemptVuln: &preemptable}},
			want:    arpOf(8, notPreempt, preemptable),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := combineHolderArps(tc.base, tc.demands)
			assertArp(t, got, tc.want)
		})
	}
}

// createRoutingSession creates an application session on arpSession's UE address that has no media and
// asks only for the traffic routing of testArpAfAppId, and returns its identifier.
func createRoutingSession(t *testing.T, suppFeat string) string {
	t.Helper()
	reqData := models.NewAppSessionContextReqData(testAfNotifyURI, suppFeat)
	reqData.SetNotifUri(testAfNotifyURI)
	reqData.SetSuppFeat(suppFeat)
	reqData.SetUeIpv4(testArpUeIpv4)
	reqData.SetAfAppId(testArpAfAppId)
	reqData.SetDnn("internet") // a routing requirement names the DNN, the one establishedSession has
	routeReq := models.NewAfRoutingRequirement()
	routeReq.SetRouteToLocs([]models.RouteToLocation{*models.NewRouteToLocation("dnai-1")})
	reqData.SetAfRoutReq(*routeReq)
	appSessCtx := models.NewAppSessionContext()
	appSessCtx.SetAscReqData(*reqData)

	_, location, problem := postAppSessCtxProcedure(appSessCtx)
	if problem != nil {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	id := path.Base(location)
	t.Cleanup(func() { pcfContext.PCF_Self().AppSessionPool.Delete(id) })
	return id
}

// A rule the last media holder leaves while an application session still holds it for its traffic
// routing ("appID-...") stays, and returns to the ARP it has without suggestions: the routing holder
// suggests no pre-emption, so the departed holder's must not stay installed (T1 of the second review of
// PR #455).
func TestRuleLeftToTrafficRoutingReturnsToItsBaseArp(t *testing.T) {
	const withTrafficRouting = "0d01" // MCPTT-Preemption with what it requires, and InfluenceOnTrafficRouting (1)
	withPolicyAuthorizationFeatures(t, withTrafficRouting)
	smPolicy := arpSession(t)

	media := createAppSession(t, suggestingPreemption(), withTrafficRouting)
	createRoutingSession(t, withTrafficRouting)
	assertArp(t, ruleArp(t, smPolicy, testArpAfAppId),
		arpOf(3, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE))

	if problem := DeleteAppSessionContextProcedure(media, nil); problem != nil {
		t.Fatalf("unexpected problem details: %+v", problem)
	}
	assertArp(t, ruleArp(t, smPolicy, testArpAfAppId), authorizedArp)
}
