// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/util"
)

func newCombinedMediaTestPolicy() *pcfContext.UeSmPolicyData {
	policyDecision := models.NewSmPolicyDecision()
	policyDecision.SetPccRules(make(map[string]*models.PccRule))
	return &pcfContext.UeSmPolicyData{
		PolicyDecision:         policyDecision,
		PackFiltMapToPccRuleId: make(map[string]string),
		PackFiltIdGenarator:    1,
		PccRuleIdGenarator:     1,
	}
}

func TestSendAppSessionEventNotificationUsesExactCallbackURI(t *testing.T) {
	received := make(chan models.EventsNotification, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/notify" {
			t.Fatalf("unexpected callback path %q", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method %q", r.Method)
		}
		var notification models.EventsNotification
		if err := json.NewDecoder(r.Body).Decode(&notification); err != nil {
			t.Fatalf("failed to decode event notification: %v", err)
		}
		received <- notification
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	appSession := &pcfContext.AppSessionData{
		AppSessionId: "app-session-1",
		EventUri:     server.URL + "/notify",
	}
	request := models.NewEventsNotification("", []models.AfEventNotification{{Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE}})

	SendAppSessionEventNotification(appSession, *request)

	select {
	case notification := <-received:
		wantEvSubsURI := util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSession.AppSessionId) + "/events-subscription"
		if notification.GetEvSubsUri() != wantEvSubsURI {
			t.Fatalf("unexpected evSubsUri %q", notification.GetEvSubsUri())
		}
	default:
		t.Fatal("expected callback request")
	}
}

func TestSendAppSessionTerminationUsesExactCallbackURI(t *testing.T) {
	received := make(chan models.TerminationInfo, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/terminate" {
			t.Fatalf("unexpected callback path %q", r.URL.Path)
		}
		if r.Method != http.MethodPost {
			t.Fatalf("unexpected method %q", r.Method)
		}
		var terminationInfo models.TerminationInfo
		if err := json.NewDecoder(r.Body).Decode(&terminationInfo); err != nil {
			t.Fatalf("failed to decode termination info: %v", err)
		}
		received <- terminationInfo
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()

	ascReqData := models.NewAppSessionContextReqData("", "")
	ascReqData.SetNotifUri(server.URL + "/terminate")
	appSessionContext := models.NewAppSessionContext()
	appSessionContext.SetAscReqData(*ascReqData)
	appSession := &pcfContext.AppSessionData{
		AppSessionId:      "app-session-2",
		AppSessionContext: appSessionContext,
	}
	request := *models.NewTerminationInfo(models.TERMINATIONCAUSE_PDU_SESSION_TERMINATION, "")

	SendAppSessionTermination(appSession, request)

	select {
	case terminationInfo := <-received:
		wantResURI := util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSession.AppSessionId)
		if terminationInfo.GetResUri() != wantResURI {
			t.Fatalf("unexpected resUri %q", terminationInfo.GetResUri())
		}
	default:
		t.Fatal("expected callback request")
	}
}

func TestHandleCombinedMediaSubComponentsCreatesRuleAndUsesActiveStatus(t *testing.T) {
	smPolicy := newCombinedMediaTestPolicy()
	medComp := models.NewMediaComponentWithDefaults()
	medComp.SetFStatus(models.FLOWSTATUS_REMOVED)
	medSubComps := []models.MediaSubComponent{
		{FNum: 1, FStatus: models.FLOWSTATUS_REMOVED.Ptr()},
		{FNum: 2, FStatus: models.FLOWSTATUS_ENABLED.Ptr()},
	}
	flowInfos := []models.FlowInformation{
		{FlowDescription: new("permit out ip from any to 10.0.0.1")},
		{FlowDescription: new("permit in ip from 10.0.0.1 to any")},
	}

	pccRule, problemDetails := handleCombinedMediaSubComponents(smPolicy, medComp, medSubComps, 9, flowInfos, 0, pendingMedia{})
	if problemDetails != nil {
		t.Fatalf("unexpected problem details: %+v", problemDetails)
	}
	if pccRule == nil {
		t.Fatal("expected a PCC rule to be created")
		return
	}
	if got, want := pccRule.GetPccRuleId(), "1"; got != want {
		t.Fatalf("unexpected PCC rule ID %q, want %q", got, want)
	}
	if got := len(pccRule.GetFlowInfos()); got != len(flowInfos) {
		t.Fatalf("unexpected flow count %d, want %d", got, len(flowInfos))
	}
	for index, flowInfo := range pccRule.GetFlowInfos() {
		if got, want := flowInfo.GetPackFiltId(), util.GetPackFiltId(int32(1+index)); got != want {
			t.Fatalf("unexpected PackFiltId at index %d: %q, want %q", index, got, want)
		}
		if got := smPolicy.PackFiltMapToPccRuleId[flowInfo.GetPackFiltId()]; got != pccRule.GetPccRuleId() {
			t.Fatalf("unexpected PackFilt mapping for %q: %q", flowInfo.GetPackFiltId(), got)
		}
	}
	if !smPolicy.PolicyDecision.HasTraffContDecs() {
		t.Fatal("expected Traffic Control data to be created")
	}
	tcData, ok := smPolicy.PolicyDecision.GetTraffContDecs()[pccRule.GetRefTcData()[0]]
	if !ok {
		t.Fatalf("expected Traffic Control data %q to exist", pccRule.GetRefTcData()[0])
	}
	if got, want := tcData.GetFlowStatus(), models.FLOWSTATUS_ENABLED; got != want {
		t.Fatalf("unexpected flow status %q, want %q", got, want)
	}
}

// Media with exactly the flows of an existing rule share it. Media with more flows than it get a rule of their
// own: a rule extended with their flows would keep enforcing those after they let go of it.
func TestHandleCombinedMediaSubComponentsSharesOnlyARuleWithTheSameFlows(t *testing.T) {
	newPolicy := func() (*pcfContext.UeSmPolicyData, *models.PccRule) {
		smPolicy := newCombinedMediaTestPolicy()
		existingRule := util.CreatePccRule(7, 10, []models.FlowInformation{{
			FlowDescription: new("permit out ip from any to 10.0.0.1"),
			PackFiltId:      new("77"),
		}}, "")
		smPolicy.PolicyDecision.GetPccRules()[existingRule.GetPccRuleId()] = existingRule
		smPolicy.PackFiltMapToPccRuleId["77"] = existingRule.GetPccRuleId()
		smPolicy.PackFiltIdGenarator = 5
		return smPolicy, existingRule
	}
	install := func(smPolicy *pcfContext.UeSmPolicyData, flowInfos []models.FlowInformation) *models.PccRule {
		t.Helper()
		pccRule, problemDetails := handleCombinedMediaSubComponents(
			smPolicy,
			models.NewMediaComponentWithDefaults(),
			[]models.MediaSubComponent{{FNum: 1, FStatus: models.FLOWSTATUS_ENABLED.Ptr()}},
			9,
			flowInfos,
			0,
			pendingMedia{},
		)
		if problemDetails != nil {
			t.Fatalf("unexpected problem details: %+v", problemDetails)
		}
		return pccRule
	}

	smPolicy, existingRule := newPolicy()
	same := install(smPolicy, []models.FlowInformation{{FlowDescription: new("permit out ip from any to 10.0.0.1")}})
	if same.GetPccRuleId() != existingRule.GetPccRuleId() || len(same.GetFlowInfos()) != 1 {
		t.Errorf("rule %q with %d flows, want the existing %q as it was", same.GetPccRuleId(), len(same.GetFlowInfos()),
			existingRule.GetPccRuleId())
	}
	if got := smPolicy.PccRuleIdGenarator; got != 1 {
		t.Errorf("expected PCC rule generator to remain unchanged, got %d", got)
	}

	smPolicy, existingRule = newPolicy()
	more := install(smPolicy, []models.FlowInformation{
		{FlowDescription: new("permit out ip from any to 10.0.0.1")},
		{FlowDescription: new("permit in ip from 10.0.0.1 to any")},
	})
	if more.GetPccRuleId() == existingRule.GetPccRuleId() {
		t.Errorf("media with more flows took over rule %q", existingRule.GetPccRuleId())
	}
	if len(more.GetFlowInfos()) != 2 || len(existingRule.GetFlowInfos()) != 1 {
		t.Errorf("flows: new rule %d, existing rule %d; want 2 and 1", len(more.GetFlowInfos()), len(existingRule.GetFlowInfos()))
	}
}

func TestGetMaxPccRuleIdNum(t *testing.T) {
	tests := []struct {
		name     string
		pccRules map[string]*models.PccRule
		want     int32
	}{
		{
			name: "prefers highest full numeric id",
			pccRules: map[string]*models.PccRule{
				"0":     {},
				"12":    {},
				"1-foo": {},
			},
			want: 12,
		},
		{
			name: "accepts legacy prefixed ids",
			pccRules: map[string]*models.PccRule{
				"PccRuleId-0": {},
				"PccRuleId-9": {},
			},
			want: 9,
		},
		{
			name: "falls back when no numeric ids found",
			pccRules: map[string]*models.PccRule{
				"rule-a": {},
				"rule-b": {},
			},
			want: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := getMaxPccRuleIdNum(tc.pccRules); got != tc.want {
				t.Fatalf("getMaxPccRuleIdNum() = %d, want %d", got, tc.want)
			}
		})
	}
}

// None of the procedures that hold the session's policy lock had a test that drove it, so nothing
// would have caught a path that takes the lock and returns without releasing it. That failure is
// silent until the next request for the same session, which then waits for a lock nobody will
// give back — the session is wedged for the lifetime of the process, and the same shape has
// already been shipped once elsewhere in this project.
//
// Driven twice, and the lock is checked between the calls: TryLock reports a lock left held
// immediately, rather than the second call hanging the suite to say the same thing.
func TestDeleteAppSessionContextReleasesThePolicyLock(t *testing.T) {
	smPolicy := establishedSession(t, nil, &models.SmPolicyDecision{
		PccRules: map[string]*models.PccRule{},
	})
	// The shared fixture leaves PcfUe unset, and this procedure builds its notification's resource
	// URI from it.
	smPolicy.PcfUe = &pcfContext.UeContext{Supi: testEstablishedSupi}

	for round, appSessID := range []string{"app-lock-1", "app-lock-2"} {
		pcfContext.PCF_Self().AppSessionPool.Store(appSessID, &pcfContext.AppSessionData{
			AppSessionId:      appSessID,
			SmPolicyData:      smPolicy,
			RelatedPccRuleIds: map[string]string{},
			Events:            map[models.AfEventPcf]models.AfNotifMethod{},
		})
		smPolicy.AddAppSession(appSessID)
		t.Cleanup(func() { pcfContext.PCF_Self().AppSessionPool.Delete(appSessID) })

		if problem := DeleteAppSessionContextProcedure(appSessID, nil); problem != nil {
			t.Fatalf("call %d: unexpected problem details: %+v", round+1, problem)
		}
		if !smPolicy.PolicyMu.TryLock() {
			t.Fatalf("call %d returned with the policy lock still held: the next request for this "+
				"session would wait for it forever", round+1)
		}
		smPolicy.PolicyMu.Unlock()
	}
}

// 5QI 66 is a GBR resource type in TS 23.501 table 5.7.4-1 but fails a 5QI <= 4 test, so the
// QoS data for such a flow was created and stored with no rates at all: the media component's
// requested bandwidth was never read and no guaranteed rate was authorised.
func TestHandleCombinedMediaSubComponentsAuthorisesGbr5QIAboveFour(t *testing.T) {
	smPolicy := newCombinedMediaTestPolicy()
	medComp := &models.MediaComponent{
		FStatus: models.FLOWSTATUS_ENABLED.Ptr(),
		MarBwUl: new("1 Mbps"),
		MarBwDl: new("2 Mbps"),
	}
	medSubComps := []models.MediaSubComponent{{
		FNum:    1,
		FStatus: models.FLOWSTATUS_ENABLED.Ptr(),
		FDescs: []string{
			"permit out ip from any to 10.0.0.1",
			"permit in ip from 10.0.0.1 to any",
		},
	}}
	flowInfos := []models.FlowInformation{
		{FlowDescription: new("permit out ip from any to 10.0.0.1")},
	}

	pccRule, problemDetails := handleCombinedMediaSubComponents(smPolicy, medComp, medSubComps, 66, flowInfos, 0, pendingMedia{})
	if problemDetails != nil {
		t.Fatalf("unexpected problem details: %+v", problemDetails)
	}
	if pccRule == nil || len(pccRule.GetRefQosData()) == 0 {
		t.Fatal("expected a PCC rule referencing QoS data")
		return
	}
	if !smPolicy.PolicyDecision.HasQosDecs() {
		t.Fatal("expected QoS decisions to be created")
		return
	}
	qosData, ok := smPolicy.PolicyDecision.GetQosDecs()[pccRule.GetRefQosData()[0]]
	if !ok {
		t.Fatalf("expected QoS data %q to exist", pccRule.GetRefQosData()[0])
	}
	if qosData.GetGbrUl() == "" || qosData.GetGbrDl() == "" {
		t.Errorf("a GBR 5QI must be authorised a guaranteed rate, got UL %q and DL %q",
			qosData.GetGbrUl(), qosData.GetGbrDl())
	}
}

// A downlink-only request against an exhausted downlink budget. The rollback used to dereference
// qosData.GbrUl unconditionally, and on this path the uplink was never touched so that field is
// unset -- an unset NullableString's Get() is nil, so the handler panicked instead of returning the
// authorization error. Reachable only once the GBR path widened past 5QI 4, which is what this
// branch does.
func TestModifyRemainBitRateDoesNotPanicOnADownlinkOnlyRequest(t *testing.T) {
	remainUl, remainDl := 4096.0, 1.0
	smPolicy := &pcfContext.UeSmPolicyData{
		RemainGbrUL: &remainUl,
		RemainGbrDL: &remainDl,
	}
	qosData := models.QosData{QosId: "qos-1"}
	qosData.SetGbrDl("100 Mbps")

	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("modifyRemainBitRate panicked instead of refusing the request: %v", r)
		}
	}()

	problemDetails := modifyRemainBitRate(smPolicy, &qosData, false, true)
	if problemDetails == nil {
		t.Fatal("expected the downlink debit to be refused")
	}
	if remainUl != 4096 {
		t.Errorf("uplink budget = %v kbps, want it untouched at 4096: nothing was taken for it", remainUl)
	}
}

// A downlink-only update against a QoS data entry that already carries an uplink rate nobody
// debited — the shape of a rule the slice policy supplied, which two of this function's call sites
// read straight out of the stored decision. Recording both directions would enter that uplink in
// the ledger, and releasing the rule would then credit an aggregate that was never charged.
func TestModifyRemainBitRateRecordsOnlyTheDirectionsItDebited(t *testing.T) {
	remainUl, remainDl := 100000.0, 100000.0
	smPolicy := &pcfContext.UeSmPolicyData{
		RemainGbrUL: &remainUl,
		RemainGbrDL: &remainDl,
	}
	qosData := models.QosData{QosId: "qos-1"}
	// Came from the slice policy: a rate is present, but nothing was ever taken for it.
	qosData.SetGbrUl("5 Mbps")
	qosData.SetGbrDl("2 Mbps")

	if problemDetails := modifyRemainBitRate(smPolicy, &qosData, false, true); problemDetails != nil {
		t.Fatalf("downlink-only update refused: %+v", problemDetails)
	}
	if remainDl != 100000-2048 {
		t.Fatalf("downlink budget = %v kbps, want it debited by 2 Mbps to 97952", remainDl)
	}
	if remainUl != 100000 {
		t.Fatalf("uplink budget = %v kbps, want it untouched at 100000", remainUl)
	}

	// Releasing the rule must give back only what was taken.
	smPolicy.IncreaseRemainGBR("qos-1")
	if remainUl != 100000 {
		t.Errorf("uplink budget = %v kbps after release, want 100000: the 5 Mbps was never debited", remainUl)
	}
	if remainDl != 100000 {
		t.Errorf("downlink budget = %v kbps after release, want it restored to 100000", remainDl)
	}
}

func newPolicyArpTestArp(priority int32, preemptCap models.PreemptionCapability, preemptVuln models.PreemptionVulnerability) *models.Arp {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(priority)
	arp.SetPreemptCap(preemptCap)
	arp.SetPreemptVuln(preemptVuln)
	return arp
}

func TestResolvePolicyArp(t *testing.T) {
	subscribed := newPolicyArpTestArp(7, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	sessionRuleArp := newPolicyArpTestArp(11, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)

	withSessionRule := func() *models.SmPolicyDecision {
		authDefQos := models.NewAuthorizedDefaultQos()
		authDefQos.SetArp(*sessionRuleArp)
		rule := models.NewSessionRule("internet-1")
		rule.SetAuthDefQos(*authDefQos)
		decision := models.NewSmPolicyDecision()
		decision.SetSessRules(map[string]*models.SessionRule{"internet-1": rule})
		return decision
	}
	withSubscribedQos := func() *models.SmPolicyContextData {
		ctx := models.SmPolicyContextData{}
		ctx.SetSubsDefQos(*models.NewSubscribedDefaultQos(9, *subscribed))
		return &ctx
	}

	testCases := []struct {
		name     string
		smPolicy *pcfContext.UeSmPolicyData
		want     *models.Arp
	}{
		{
			// The authorized default QoS carries the operator's per-IMSI configuration, which
			// TS 29.513 table 7.3.3-2 puts before anything else.
			name: "authorized default QoS of a session rule first",
			smPolicy: &pcfContext.UeSmPolicyData{
				PolicyContext:  withSubscribedQos(),
				PolicyDecision: withSessionRule(),
			},
			want: sessionRuleArp,
		},
		{
			name: "subscribed default QoS without a session rule ARP",
			smPolicy: &pcfContext.UeSmPolicyData{
				PolicyContext:  withSubscribedQos(),
				PolicyDecision: models.NewSmPolicyDecision(),
			},
			want: subscribed,
		},
		{
			name:     "default without either",
			smPolicy: &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()},
			want:     util.DefaultArp(),
		},
		{
			name: "default without a policy",
			want: util.DefaultArp(),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvePolicyArp(tc.smPolicy)
			if !sameArp(tc.want, got) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
			// The result is a copy, so a PCC rule changing it leaves the policy as it was.
			got.SetPriorityLevel(1)
			if tc.want.GetPriorityLevel() == 1 {
				t.Error("the resolved ARP shares memory with the policy's")
			}
		})
	}
}

// The media component's suggested pre-emption values (TS 29.514 clause 4.2.2.21) replace the
// policy's when "MCPTT-Preemption" (feature 12, TS 29.514 table 5.8-1) was negotiated together with
// MCPTT (9) and PrioritySharing (11), which it requires, and the priority level stays the policy's.
// Without all three, or without suggested values, the policy's ARP is left as it is.
func TestApplyMediaComponentPreemption(t *testing.T) {
	const withMcpttPreemption = "0d00" // features 9, 11 and 12
	suggesting := models.NewMediaComponent(1)
	suggesting.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
	suggesting.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	policy := func() *models.Arp {
		return newPolicyArpTestArp(9, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	}

	testCases := []struct {
		name     string
		medComp  *models.MediaComponent
		suppFeat string
		want     *models.Arp
	}{
		{
			name:     "suggested values with the feature",
			medComp:  suggesting,
			suppFeat: withMcpttPreemption,
			want:     newPolicyArpTestArp(9, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE),
		},
		{
			name:     "suggested values without the feature",
			medComp:  suggesting,
			suppFeat: "0500", // features 9 and 11, MCPTT and PrioritySharing, only
			want:     policy(),
		},
		{
			name:     "MCPTT-Preemption alone",
			medComp:  suggesting,
			suppFeat: "0800", // feature 12 only
			want:     policy(),
		},
		{
			name:     "MCPTT-Preemption without PrioritySharing",
			medComp:  suggesting,
			suppFeat: "0900", // features 9 and 12
			want:     policy(),
		},
		{
			name:     "MCPTT-Preemption without MCPTT",
			medComp:  suggesting,
			suppFeat: "0c00", // features 11 and 12
			want:     policy(),
		},
		{
			name:     "suggested values without negotiated features",
			medComp:  suggesting,
			suppFeat: "",
			want:     policy(),
		},
		{
			name:     "the feature without suggested values",
			medComp:  models.NewMediaComponent(2),
			suppFeat: withMcpttPreemption,
			want:     policy(),
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := applyMediaComponentPreemption(policy(), tc.medComp, tc.suppFeat)
			if !sameArp(tc.want, got) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}
