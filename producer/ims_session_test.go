// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"strconv"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/internal/notifyevent"
)

const (
	audioComp  = `"1":{"medCompN":1,"medType":"AUDIO","fStatus":"ENABLED","medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 5000"]}}}`
	videoComp  = `"2":{"medCompN":2,"medType":"VIDEO","fStatus":"ENABLED","medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 6000"]},"2":{"fNum":2,"flowUsage":"RTCP","fDescs":["permit out 17 from any to 10.0.0.1 6001"]}}}`
	callEvents = `{"notifUri":"http://af/events","events":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"},{"event":"FAILED_RESOURCES_ALLOCATION"}]}`
)

// smfDecisions starts a stand-in SMF for smPolicy and returns the decisions it has been sent.
func smfDecisions(t *testing.T, smPolicy *pcfContext.UeSmPolicyData) *[]models.SmPolicyDecision {
	t.Helper()
	if err := notifyevent.RegisterNotifyDispatcher(); err != nil {
		t.Fatalf("registering the notify dispatcher: %v", err)
	}
	t.Cleanup(notifyevent.UnregisterNotifyDispatcher)
	var sent []models.SmPolicyDecision
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("stand-in SMF: %v", err)
		}
		var notification models.SmPolicyNotification
		if err := json.Unmarshal(body, &notification); err != nil {
			t.Errorf("stand-in SMF: %v", err)
		}
		sent = append(sent, notification.GetSmPolicyDecision())
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	smPolicy.PolicyContext.SetNotificationUri(srv.URL + "/nsmf-callback/sm-policies/ref-1")
	return &sent
}

// postCall creates the application session of an IMS call, with the media components comps and the events
// subscription evSubsc, if any, as JSON.
func postCall(t *testing.T, comps, evSubsc string) (*pcfContext.AppSessionData, *models.ProblemDetails) {
	t.Helper()
	if evSubsc != "" {
		evSubsc = `,"evSubsc":` + evSubsc
	}
	var appSessCtx models.AppSessionContext
	body := fmt.Sprintf(`{"ascReqData":{"notifUri":%q,"suppFeat":"0","ueIpv4":%q,"medComponents":{%s}%s}}`,
		testAfNotifyURI, testArpUeIpv4, comps, evSubsc)
	if err := json.Unmarshal([]byte(body), &appSessCtx); err != nil {
		t.Fatalf("decoding the request: %v", err)
	}
	_, location, problem := postAppSessCtxProcedure(&appSessCtx)
	if problem != nil {
		return nil, problem
	}
	id := path.Base(location)
	t.Cleanup(func() { pcfContext.PCF_Self().AppSessionPool.Delete(id) })
	val, _ := pcfContext.PCF_Self().AppSessionPool.Load(id)
	return val.(*pcfContext.AppSessionData), nil
}

func patchCall(t *testing.T, appSession *pcfContext.AppSessionData, body string) *models.ProblemDetails {
	t.Helper()
	var update models.AppSessionContextUpdateData
	if err := json.Unmarshal([]byte(body), &update); err != nil {
		t.Fatalf("decoding the modification: %v", err)
	}
	problem, _ := ModAppSessionContextProcedure(appSession.AppSessionId, update)
	return problem
}

func mustPost(t *testing.T, comps, evSubsc string) *pcfContext.AppSessionData {
	t.Helper()
	appSession, problem := postCall(t, comps, evSubsc)
	if problem != nil {
		t.Fatalf("creating the session: %s", problem.GetDetail())
	}
	return appSession
}

func mustPatch(t *testing.T, appSession *pcfContext.AppSessionData, body string) {
	t.Helper()
	if problem := patchCall(t, appSession, body); problem != nil {
		t.Fatalf("modifying the session: %s", problem.GetDetail())
	}
}

func rulesIn(smPolicy *pcfContext.UeSmPolicyData) []string {
	return slices.Sorted(maps.Keys(smPolicy.PolicyDecision.GetPccRules()))
}

// allocationsRequested are the PCC rules decision asks the SMF to report the allocation of.
func allocationsRequested(decision models.SmPolicyDecision) []string {
	var ids []string
	for _, requested := range decision.GetLastReqRuleData() {
		if slices.Contains(requested.GetReqData(), models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO) {
			ids = append(ids, requested.GetRefPccRuleIds()...)
		}
	}
	return ids
}

// A modification is a JSON merge patch (TS 29.514, clause 4.2.3.2): a re-INVITE that changes only the media
// used to end the AF's subscription, and only null does.
func TestModAppSessionKeepsTheEventsSubscriptionItDoesNotName(t *testing.T) {
	smPolicy := arpSession(t)
	appSession := mustPost(t, audioComp, callEvents)

	mustPatch(t, appSession, `{"medComponents":{"1":{"medCompN":1,"marBwUl":"50 Kbps"}}}`)
	if len(appSession.Events) != 2 || appSession.EventUri != testAfEventsURI {
		t.Fatalf("subscription after a media change = %v to %q, want it kept", appSession.Events, appSession.EventUri)
	}

	mustPatch(t, appSession, `{"evSubsc":{"events":[{"event":"SUCCESSFUL_RESOURCES_ALLOCATION"}]}}`)
	if len(appSession.Events) != 1 || appSession.EventUri != testAfEventsURI {
		t.Errorf("subscription after a change of its events = %v to %q, want the one event, to the same URI", appSession.Events, appSession.EventUri)
	}

	mustPatch(t, appSession, `{"evSubsc":null}`)
	ascReqData := appSession.AppSessionContext.GetAscReqData()
	if len(appSession.Events) != 0 || appSession.EventUri != "" || ascReqData.HasEvSubsc() {
		t.Errorf("subscription after null = %v to %q, want none", appSession.Events, appSession.EventUri)
	}
	if slices.Contains(smPolicy.PolicyDecision.GetPolicyCtrlReqTriggers(), models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO) {
		t.Error("the trigger only the removed subscription needed is still there")
	}
}

// The rules a modification installs are new to a subscription it leaves as it is.
func TestModAppSessionAppliesTheKeptSubscriptionToItsNewRules(t *testing.T) {
	smPolicy := arpSession(t)
	appSession := mustPost(t, audioComp, `{"notifUri":"http://af/events","events":[{"event":"QOS_NOTIF"}]}`)

	mustPatch(t, appSession, `{"medComponents":{`+videoComp+`}}`)

	for id, qosData := range smPolicy.PolicyDecision.GetQosDecs() {
		if !qosData.GetQnc() {
			t.Errorf("QoS data %s has no notification control", id)
		}
	}
}

func TestEventsSubscriptionNeedsANotifUri(t *testing.T) {
	const noUri = `{"events":[{"event":"PLMN_CHG"}]}`
	smPolicy := arpSession(t)

	if _, problem := postCall(t, audioComp, noUri); problem == nil || problem.GetStatus() != http.StatusBadRequest {
		t.Errorf("POST: problem = %+v, want 400", problem)
	}
	if rules := rulesIn(smPolicy); len(rules) != 0 {
		t.Errorf("the refused session left rules %v", rules)
	}

	appSession := mustPost(t, audioComp, "")
	if problem := patchCall(t, appSession, `{"evSubsc":`+noUri+`}`); problem == nil || problem.GetStatus() != http.StatusBadRequest {
		t.Errorf("PATCH: problem = %+v, want 400", problem)
	}
	req := subscribeTo(models.AFEVENTPCF_PLMN_CHG)
	req.NotifUri = nil
	if _, status, _ := putEventsSubsc(appSession.AppSessionId, req); status != http.StatusBadRequest {
		t.Errorf("PUT: status = %d, want 400", status)
	}
	if appSession.Events != nil {
		t.Errorf("a refused subscription was stored: %v", appSession.Events)
	}
}

// The flows of removed media are not authorized (TS 29.514, clause 5.6.3.12): no rule is left for them, RTCP
// included, and the component can be enabled again.
func TestRemovedMediaHasNoRule(t *testing.T) {
	for name, patch := range map[string]string{
		"component":      `{"medComponents":{"2":{"medCompN":2,"fStatus":"REMOVED"}}}`,
		"sub components": `{"medComponents":{"2":{"medCompN":2,"medSubComps":{"1":{"fNum":1,"fStatus":"REMOVED"},"2":{"fNum":2,"fStatus":"REMOVED"}}}}}`,
		"null":           `{"medComponents":{"2":null}}`,
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			appSession := mustPost(t, audioComp+","+videoComp, "")
			videoRule := appSession.RelatedPccRuleIds["2-1"]
			sent := smfDecisions(t, smPolicy)

			mustPatch(t, appSession, patch)

			if rules := rulesIn(smPolicy); !slices.Equal(rules, []string{appSession.RelatedPccRuleIds["1-1"]}) {
				t.Errorf("rules = %v, want the audio's only, %v", rules, appSession.RelatedPccRuleIds)
			}
			if len(*sent) != 1 {
				t.Fatalf("%d notifications to the SMF, want 1", len(*sent))
			}
			if rule, named := (*sent)[0].GetPccRules()[videoRule]; !named || rule != nil {
				t.Errorf("the SMF is not told that rule %s is gone", videoRule)
			}
		})
	}

	t.Run("enabled again", func(t *testing.T) {
		smPolicy := arpSession(t)
		appSession := mustPost(t, audioComp+","+videoComp, "")
		mustPatch(t, appSession, `{"medComponents":{"2":{"medCompN":2,"fStatus":"REMOVED"}}}`)
		mustPatch(t, appSession, `{"medComponents":{"2":{"medCompN":2,"fStatus":"ENABLED"}}}`)
		if rules := rulesIn(smPolicy); len(rules) != 2 {
			t.Errorf("rules = %v, want the audio's and the video's", rules)
		}
	})

	t.Run("one sub component of two", func(t *testing.T) {
		smPolicy := arpSession(t)
		appSession := mustPost(t, videoComp, "")
		mustPatch(t, appSession, `{"medComponents":{"2":{"medCompN":2,"medSubComps":{"2":{"fNum":2,"fStatus":"REMOVED"}}}}}`)
		rule := smPolicy.PolicyDecision.GetPccRules()[appSession.RelatedPccRuleIds["2-1"]]
		if flows := rule.GetFlowInfos(); len(flows) != 1 {
			t.Errorf("%d flows in the rule, want the one that is left", len(flows))
		}
		if _, mapped := appSession.RelatedPccRuleIds["2-2"]; mapped {
			t.Error("the removed sub component is still mapped to a rule")
		}
	})

	t.Run("removed from the start", func(t *testing.T) {
		smPolicy := arpSession(t)
		mustPost(t, audioComp+`,"3":{"medCompN":3,"medType":"VIDEO","fStatus":"REMOVED","afAppId":"video"}`, "")
		if rules := rulesIn(smPolicy); len(rules) != 1 {
			t.Errorf("rules = %v, want the audio's only", rules)
		}
	})
}

// The SMF takes the identifier for a QFI, 1 to 63. Counted up without end, a PDU session that stayed up was
// refused its media after some 60 rules.
func TestPccRuleIdsStayWithinTheQosFlowIdentifiers(t *testing.T) {
	smPolicy := arpSession(t)
	last := ""
	for call := range 3 * maxQosFlowId {
		appSession := mustPost(t, audioComp, "")
		id := appSession.RelatedPccRuleIds["1-1"]
		if n, err := strconv.Atoi(id); err != nil || n < 1 || n > maxQosFlowId {
			t.Fatalf("call %d was given rule %q, want 1 to %d", call, id, maxQosFlowId)
		}
		if id == last {
			t.Fatalf("call %d was given the identifier call %d has just released, %s", call, call-1, id)
		}
		last = id
		if problem := DeleteAppSessionContextProcedure(appSession.AppSessionId, nil); problem != nil {
			t.Fatalf("ending call %d: %s", call, problem.GetDetail())
		}
	}
	if rules := rulesIn(smPolicy); len(rules) != 0 {
		t.Errorf("rules left after the calls: %v", rules)
	}
}

func TestAllocatePccRuleIdAvoidsWhatTheDecisionHas(t *testing.T) {
	decision := models.NewSmPolicyDecision()
	decision.SetPccRules(map[string]*models.PccRule{"1": {}})
	decision.SetTraffContDecs(map[string]*models.TrafficControlData{"2": {}})
	decision.SetQosDecs(map[string]*models.QosData{"3": {}})
	smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: decision, PccRuleIdGenarator: 1}

	if id, err := allocatePccRuleId(smPolicy); err != nil || id != 4 {
		t.Errorf("identifier = %d, %v, want 4: 1 is a rule, 2 traffic control data and 3 QoS data", id, err)
	}

	for n := range maxQosFlowId {
		decision.GetPccRules()[strconv.Itoa(n+1)] = &models.PccRule{}
	}
	if id, err := allocatePccRuleId(smPolicy); err == nil {
		t.Errorf("identifier = %d with all in use, want an error", id)
	}
}

// The SMF reports the allocation of the rules it is asked about (TS 29.512, clause 4.2.6.5.5): each once, when
// it is installed or the AF subscribes.
func TestAllocationReportsAreRequestedForTheSubscribedRules(t *testing.T) {
	smPolicy := arpSession(t)
	sent := smfDecisions(t, smPolicy)
	lastRequested := func(want int) []string {
		t.Helper()
		if len(*sent) != want {
			t.Fatalf("%d notifications to the SMF, want %d", len(*sent), want)
		}
		return allocationsRequested((*sent)[want-1])
	}

	appSession := mustPost(t, audioComp, callEvents)
	audioRule := appSession.RelatedPccRuleIds["1-1"]
	if got := lastRequested(1); !slices.Equal(got, []string{audioRule}) {
		t.Errorf("POST asks about %v, want the audio's rule %s", got, audioRule)
	}
	mustPatch(t, appSession, `{"medComponents":{`+videoComp+`}}`)
	if got, want := lastRequested(2), []string{appSession.RelatedPccRuleIds["2-1"]}; !slices.Equal(got, want) {
		t.Errorf("PATCH adding video asks about %v, want its rule only, %v", got, want)
	}

	// Another session of the UE, whose subscription comes later, finds the trigger already there.
	other := mustPost(t, `"1":{"medCompN":1,"medType":"AUDIO","medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 7000"]}}}`, "")
	if got := lastRequested(3); len(got) != 0 {
		t.Errorf("a session that did not subscribe asks about %v", got)
	}
	if _, _, problem := putEventsSubsc(other.AppSessionId, subscribeTo(models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION)); problem != nil {
		t.Fatalf("subscribing: %s", problem.GetDetail())
	}
	if got, want := lastRequested(4), []string{other.RelatedPccRuleIds["1-1"]}; !slices.Equal(got, want) {
		t.Errorf("PUT asks about %v, want %v", got, want)
	}
	if smPolicy.PolicyDecision.HasLastReqRuleData() {
		t.Error("the request is in the stored decision, and would be repeated with every later change")
	}
}

// A modification of a rule that failed leaves the rule active as it was (TS 29.512, clause 4.2.4.15). The AF is
// told, and the rule is kept; one that could not be installed is removed.
func TestSmfReportOfAFailedModificationKeepsTheRule(t *testing.T) {
	for _, tc := range []struct {
		status models.RuleStatus
		kept   bool
	}{{models.RULESTATUS_ACTIVE, true}, {models.RULESTATUS_INACTIVE, false}} {
		t.Run(string(tc.status), func(t *testing.T) {
			uri, received := afEventsReceiver(t)
			smPolicy, appSession := reportSession(t, uri, models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION,
				models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION)
			report := models.NewRuleReport([]string{testRuleID}, tc.status)
			report.SetFailureCode(models.FAILURECODE_RES_ALLO_FAIL)
			var request models.SmPolicyUpdateContextData
			request.SetRuleReports([]models.RuleReport{*report})

			if _, problem := updateSmPolicyContextProcedure(request, smPolicyIDOf(smPolicy)); problem != nil {
				t.Fatalf("the report was refused: %s", problem.GetDetail())
			}

			got := received()
			if len(got) != 1 || len(got[0].GetFailedResourcAllocReports()) != 1 || len(got[0].GetEvNotifs()) != 1 {
				t.Errorf("notifications %+v, want one failed resources allocation", got)
			}
			if _, kept := smPolicy.PolicyDecision.GetPccRules()[testRuleID]; kept != tc.kept {
				t.Errorf("rule kept = %v, want %v", kept, tc.kept)
			}
			if _, mapped := appSession.RelatedPccRuleIds[testRuleFlow]; mapped != tc.kept {
				t.Errorf("mapping kept = %v, want %v", mapped, tc.kept)
			}
		})
	}
}

// matchAllRule adds the slice policy's rule for all traffic, as the configuration gives it, to smPolicy.
func matchAllRule(smPolicy *pcfContext.UeSmPolicyData, id string, precedence int32) {
	rule := models.NewPccRule(id)
	rule.SetPrecedence(precedence)
	rule.SetFlowInfos([]models.FlowInformation{{FlowDescription: new("permit out ip from any to assigned")}})
	if !smPolicy.PolicyDecision.HasPccRules() {
		smPolicy.PolicyDecision.SetPccRules(map[string]*models.PccRule{})
	}
	smPolicy.PolicyDecision.GetPccRules()[id] = rule
}

func precedenceOf(smPolicy *pcfContext.UeSmPolicyData, appSession *pcfContext.AppSessionData, key string) int32 {
	return smPolicy.PolicyDecision.GetPccRules()[appSession.RelatedPccRuleIds[key]].GetPrecedence()
}

// The UPF takes a packet for the matching rule with the lowest precedence value (TS 29.244, clause 8.2.11). The
// rules of the media came after the slice policy's, whose rule for all traffic took every packet of a call.
func TestMediaRulesComeBeforeTheSlicePolicys(t *testing.T) {
	smPolicy := arpSession(t)
	matchAllRule(smPolicy, "1", 250)
	appSession := mustPost(t, audioComp+","+videoComp, "")
	audio, video := precedenceOf(smPolicy, appSession, "1-1"), precedenceOf(smPolicy, appSession, "2-1")
	if audio < 1 || audio >= video || video >= 250 {
		t.Errorf("precedence of the audio %d, of the video %d: want the audio first, and both before 250", audio, video)
	}

	mustPatch(t, appSession, `{"medComponents":{"3":{"medCompN":3,"medType":"DATA","afAppId":"shared-screen"}}}`)
	if added := precedenceOf(smPolicy, appSession, "3"); added <= video || added >= 250 {
		t.Errorf("precedence of added media = %d, want it after the video's %d and before 250", added, video)
	}
}

func TestAllocatePrecedence(t *testing.T) {
	smPolicy := arpSession(t)
	matchAllRule(smPolicy, "1", 110)
	for _, tc := range []struct {
		name        string
		after, want int32
	}{
		{"the lowest free", 0, 1},
		{"after the given one", 5, 6},
		{"not one for reflective QoS", 69, 100},
		{"from the start when there is none after", 109, 1},
	} {
		if got, err := allocatePrecedence(smPolicy, tc.after); err != nil || got != tc.want {
			t.Errorf("%s: %d, %v, want %d", tc.name, got, err, tc.want)
		}
	}

	// the precedence the UE chose for a rule it asked for does not push the media out
	matchAllRule(smPolicy, "2", 1)
	smPolicy.MarkDynamicPccRule("2")
	if got, err := allocatePrecedence(smPolicy, 0); err != nil || got != 2 {
		t.Errorf("with a rule of the UE at 1: %d, %v, want 2", got, err)
	}
}

// A refused creation leaves the SM policy as it was, whichever of the two a rule cannot be given.
func TestMediaIsRefusedWithoutAnIdentifierOrAPrecedence(t *testing.T) {
	for name, fill := range map[string]func(*pcfContext.UeSmPolicyData){
		"one identifier for two media": func(smPolicy *pcfContext.UeSmPolicyData) {
			for n := range maxQosFlowId - 1 {
				matchAllRule(smPolicy, strconv.Itoa(n+1), 250)
			}
		},
		"one precedence for two media": func(smPolicy *pcfContext.UeSmPolicyData) { matchAllRule(smPolicy, "1", 2) },
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			fill(smPolicy)
			before := rulesIn(smPolicy)

			_, problem := postCall(t, audioComp+","+videoComp, "")
			if problem == nil || problem.GetStatus() != http.StatusForbidden {
				t.Errorf("POST: problem = %+v, want 403", problem)
			}
			if after := rulesIn(smPolicy); !slices.Equal(after, before) {
				t.Errorf("the refused creation left rules %v, want %v", after, before)
			}

			appSession := mustPost(t, audioComp, "")
			before = rulesIn(smPolicy)
			problem = patchCall(t, appSession, `{"medComponents":{`+videoComp+`}}`)
			if problem == nil || problem.GetStatus() != http.StatusForbidden {
				t.Errorf("PATCH: problem = %+v, want 403", problem)
			}
			if after := rulesIn(smPolicy); !slices.Equal(after, before) || len(appSession.RelatedPccRuleIds) != 1 {
				t.Errorf("the refused modification left rules %v, want %v", after, before)
			}
		})
	}
}

func smPolicyIDOf(smPolicy *pcfContext.UeSmPolicyData) string {
	return fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.GetPduSessionId())
}

func TestUeRuleIsRefusedWithoutAnIdentifier(t *testing.T) {
	smPolicy := arpSession(t)
	for n := range maxQosFlowId {
		matchAllRule(smPolicy, strconv.Itoa(n+1), 250)
	}
	var request models.SmPolicyUpdateContextData
	body := `{"repPolicyCtrlReqTriggers":["RES_MO_RE"],"ueInitResReq":{"ruleOp":"CREATE_PCC_RULE","precedence":9,
		"packFiltInfo":[{"packFiltCont":"permit out 17 from any to assigned 5000"}],"reqQos":{"5qi":9}}}`
	if err := json.Unmarshal([]byte(body), &request); err != nil {
		t.Fatal(err)
	}
	if _, problem := updateSmPolicyContextProcedure(request, smPolicyIDOf(smPolicy)); problem == nil ||
		problem.GetStatus() != http.StatusForbidden {
		t.Errorf("problem = %+v, want 403", problem)
	}
	if rules := rulesIn(smPolicy); len(rules) != maxQosFlowId {
		t.Errorf("%d rules, want the %d there were", len(rules), maxQosFlowId)
	}
}

// What the SMF refused to change is not in the decision any more, whose next notification would ask for it again.
func TestARefusedModificationIsNotNotifiedAgain(t *testing.T) {
	smPolicy := arpSession(t)
	appSession := mustPost(t, audioComp, "")
	rule := appSession.RelatedPccRuleIds["1-1"]
	req := subscribeTo(models.AFEVENTPCF_QOS_NOTIF)
	if _, _, problem := putEventsSubsc(appSession.AppSessionId, req); problem != nil {
		t.Fatal(problem.GetDetail())
	}
	qnc := func(decision *models.SmPolicyDecision) bool { return decision.GetQosDecs()[rule].GetQnc() }
	if !qnc(smPolicy.PolicyDecision) {
		t.Fatal("the subscription did not modify the rule")
	}

	report := models.NewRuleReport([]string{rule}, models.RULESTATUS_ACTIVE)
	report.SetFailureCode(models.FAILURECODE_RES_ALLO_FAIL)
	var request models.SmPolicyUpdateContextData
	request.SetRuleReports([]models.RuleReport{*report})
	answered, problem := updateSmPolicyContextProcedure(request, smPolicyIDOf(smPolicy))
	if problem != nil {
		t.Fatal(problem.GetDetail())
	}
	if qnc(smPolicy.PolicyDecision) || qnc(answered) {
		t.Error("the refused modification is still in the decision")
	}
	if rules := rulesIn(smPolicy); !slices.Equal(rules, []string{rule}) {
		t.Errorf("rules = %v, want %s kept", rules, rule)
	}
}

// One of several forked answers without the video says nothing of the others' (TS 29.514, Annex B.3.1).
func TestAForkedAnswerDoesNotRemoveMedia(t *testing.T) {
	smPolicy := arpSession(t)
	appSession := mustPost(t, audioComp+","+videoComp, "")
	before := rulesIn(smPolicy)
	const removeVideo = `"medComponents":{"2":{"medCompN":2,"fStatus":"REMOVED"}}`

	mustPatch(t, appSession, `{"sipForkInd":"SEVERAL_DIALOGUES",`+removeVideo+`}`)
	if after := rulesIn(smPolicy); !slices.Equal(after, before) {
		t.Errorf("rules after a forked answer = %v, want %v", after, before)
	}
	mustPatch(t, appSession, `{"sipForkInd":"SINGLE_DIALOGUE",`+removeVideo+`}`)
	if after := rulesIn(smPolicy); len(after) != 1 {
		t.Errorf("rules after the final answer = %v, want the audio's only", after)
	}
}

func TestASubComponentOfRemovedMediaCanBeEnabled(t *testing.T) {
	smPolicy := arpSession(t)
	appSession := mustPost(t, videoComp, "")
	mustPatch(t, appSession, `{"medComponents":{"2":{"medCompN":2,"fStatus":"REMOVED","medSubComps":{"1":{"fNum":1,"fStatus":"ENABLED"}}}}}`)
	if rules := rulesIn(smPolicy); len(rules) != 0 {
		t.Fatalf("rules = %v: media removed as a whole has none", rules)
	}

	mustPatch(t, appSession, `{"medComponents":{"2":{"medCompN":2,"medSubComps":{"1":{"fNum":1,"fStatus":"ENABLED"}}}}}`)
	if _, mapped := appSession.RelatedPccRuleIds["2-1"]; !mapped || len(appSession.RelatedPccRuleIds) != 1 {
		t.Errorf("rules = %v, want one for the enabled sub component only", appSession.RelatedPccRuleIds)
	}
}

func TestMergeEvSubscPatchUsageThreshold(t *testing.T) {
	const usage = `{"event":"USAGE_REPORT"}`
	for _, tc := range []struct {
		name, patch string
		want        int64
	}{
		{"not named", `{}`, 100},
		{"kept", `{"evSubsc":{"events":[` + usage + `]}}`, 100},
		{"replaced", `{"evSubsc":{"events":[` + usage + `],"usgThres":{"totalVolume":7}}}`, 7},
		{"null", `{"evSubsc":{"events":[` + usage + `],"usgThres":null}}`, 0},
		{"without its event", `{"evSubsc":{"events":[{"event":"PLMN_CHG"}]}}`, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stored models.AppSessionContextReqData
			var update models.AppSessionContextUpdateData
			if err := json.Unmarshal([]byte(`{"notifUri":"http://af","suppFeat":"0","evSubsc":{"notifUri":"http://af/events",
				"events":[`+usage+`],"usgThres":{"totalVolume":100}}}`), &stored); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal([]byte(tc.patch), &update); err != nil {
				t.Fatal(err)
			}
			merged := mergeEvSubscPatch(&stored, update)
			threshold := merged.GetUsgThres()
			if merged.HasUsgThres() != (tc.want != 0) || threshold.GetTotalVolume() != tc.want {
				t.Errorf("threshold = %+v, want a total volume of %d", merged.UsgThres, tc.want)
			}
			storedSubsc := stored.GetEvSubsc()
			storedThreshold := storedSubsc.GetUsgThres()
			if storedThreshold.GetTotalVolume() != 100 {
				t.Error("the stored subscription was changed")
			}
		})
	}
}

// A null threshold leaves the subscription active with nothing to monitor (TS 29.514, clause 4.2.3.2, NOTE 2):
// it used to be refused for sponsored data, and the SMF to go on monitoring.
func TestANullUsageThresholdStopsTheMonitoring(t *testing.T) {
	smPolicy := arpSession(t)
	smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
	appSession := mustPost(t, audioComp, "")
	const sponsor = `"aspId":"asp","sponId":"sponsor","evSubsc":{"notifUri":"http://af/events","events":[{"event":"USAGE_REPORT"}],"usgThres":`
	mustPatch(t, appSession, `{`+sponsor+`{"totalVolume":100}}}`)
	if len(smPolicy.PolicyDecision.GetUmDecs()) != 1 {
		t.Fatalf("usage monitoring data = %v, want one", smPolicy.PolicyDecision.GetUmDecs())
	}
	umID := slices.Collect(maps.Keys(smPolicy.PolicyDecision.GetUmDecs()))[0]
	sent := smfDecisions(t, smPolicy)

	mustPatch(t, appSession, `{`+sponsor+`null}}`)

	if len(smPolicy.PolicyDecision.GetUmDecs()) != 0 {
		t.Errorf("usage monitoring data = %v, want none", smPolicy.PolicyDecision.GetUmDecs())
	}
	if _, subscribed := appSession.Events[models.AFEVENTPCF_USAGE_REPORT]; !subscribed {
		t.Error("the subscription ended with its threshold")
	}
	if len(*sent) != 1 {
		t.Fatalf("%d notifications to the SMF, want 1", len(*sent))
	}
	if um, named := (*sent)[0].GetUmDecs()[umID]; !named || um != nil {
		t.Errorf("the SMF is not told that %s is gone", umID)
	}
}
