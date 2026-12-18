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
	"net/http/httputil"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	return postCallWith(t, `"suppFeat":"0"`, comps, evSubsc)
}

// postSponsoredCall creates an application session whose connectivity testSponsor sponsors, with no usage
// monitored. The SM policy has to support sponsored connectivity.
func postSponsoredCall(t *testing.T, comps string) (*pcfContext.AppSessionData, *models.ProblemDetails) {
	t.Helper()
	withPolicyAuthorizationFeatures(t, "2") // sponsored connectivity
	return postCallWith(t, `"suppFeat":"2",`+strings.TrimSuffix(namedSponsor, ","), comps, "")
}

func mustPostSponsored(t *testing.T, comps string) *pcfContext.AppSessionData {
	t.Helper()
	appSession, problem := postSponsoredCall(t, comps)
	if problem != nil {
		t.Fatalf("creating the session: %s", problem.GetDetail())
	}
	return appSession
}

// postCallWith creates an application session with the fields, its media components and its event
// subscription, if any, which starts with a comma.
func postCallWith(t *testing.T, fields, comps, evSubsc string) (*pcfContext.AppSessionData, *models.ProblemDetails) {
	t.Helper()
	var appSessCtx models.AppSessionContext
	body := fmt.Sprintf(`{"ascReqData":{"notifUri":%q,%s,"ueIpv4":%q,"medComponents":{%s}%s}}`,
		testAfNotifyURI, fields, testArpUeIpv4, comps, evSubsc)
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

// reportRules has the SMF report the outcome of PCC rules that are active: a failed modification with a failure
// code, a successful allocation with none. It returns what the PCF answers.
func reportRules(t *testing.T, smPolicy *pcfContext.UeSmPolicyData, failure models.FailureCode, ruleIDs ...string) *models.SmPolicyDecision {
	t.Helper()
	report := models.NewRuleReport(ruleIDs, models.RULESTATUS_ACTIVE)
	var request models.SmPolicyUpdateContextData
	if failure != "" {
		report.SetFailureCode(failure)
	} else {
		request.SetRepPolicyCtrlReqTriggers([]models.PolicyControlRequestTrigger{models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO})
	}
	request.SetRuleReports([]models.RuleReport{*report})
	answered, problem := updateSmPolicyContextProcedure(request, smPolicyIDOf(smPolicy))
	if problem != nil {
		t.Fatalf("the report was refused: %s", problem.GetDetail())
	}
	return answered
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
	arpSession(t)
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
// it is installed or the AF subscribes, unless it has yet to report what it was asked before.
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
	reportRules(t, smPolicy, "", audioRule)
	mustPatch(t, appSession, `{"medComponents":{`+videoComp+`}}`)
	if got, want := lastRequested(2), []string{appSession.RelatedPccRuleIds["2-1"]}; !slices.Equal(got, want) {
		t.Errorf("PATCH adding video asks about %v, want its rule only, %v", got, want)
	}

	reportRules(t, smPolicy, "", appSession.RelatedPccRuleIds["2-1"])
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

	answered := reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, rule)
	if qnc(smPolicy.PolicyDecision) || qnc(answered) {
		t.Error("the refused modification is still in the decision")
	}
	if rules := rulesIn(smPolicy); !slices.Equal(rules, []string{rule}) {
		t.Errorf("rules = %v, want %s kept", rules, rule)
	}
}

// One of several forked answers without the video says nothing of the others' (TS 29.514, Annex B.3.1), whether it
// leaves the video out as REMOVED or as null in the merge patch.
func TestAForkedAnswerDoesNotRemoveMedia(t *testing.T) {
	for name, removeVideo := range map[string]string{
		"left out as REMOVED": `"medComponents":{"2":{"medCompN":2,"fStatus":"REMOVED"}}`,
		"left out as null":    `"medComponents":{"2":null}`,
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			appSession := mustPost(t, audioComp+","+videoComp, "")
			before := rulesIn(smPolicy)

			mustPatch(t, appSession, `{"sipForkInd":"SEVERAL_DIALOGUES",`+removeVideo+`}`)
			if after := rulesIn(smPolicy); !slices.Equal(after, before) {
				t.Errorf("rules after a forked answer = %v, want %v", after, before)
			}
			ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
			if _, kept := ascReqData.GetMedComponents()["2"]; !kept {
				t.Error("a forked answer removed the video from the session")
			}
			mustPatch(t, appSession, `{"sipForkInd":"SINGLE_DIALOGUE",`+removeVideo+`}`)
			if after := rulesIn(smPolicy); len(after) != 1 {
				t.Errorf("rules after the final answer = %v, want the audio's only", after)
			}
		})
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

// A threshold that is given completely replaces the one before it (TS 29.514, clause 4.2.3.2): it is not merged
// with it limit by limit.
func TestMergeEvSubscPatchUsageThreshold(t *testing.T) {
	const usage = `{"event":"USAGE_REPORT"}`
	for _, tc := range []struct {
		name, patch string
		want        int64
	}{
		{"not named", `{}`, 100},
		{"kept", `{"evSubsc":{"events":[` + usage + `]}}`, 100},
		{"replaced", `{"evSubsc":{"events":[` + usage + `],"usgThres":{"totalVolume":7}}}`, 7},
		{"replaced by another limit", `{"evSubsc":{"events":[` + usage + `],"usgThres":{"uplinkVolume":7}}}`, 0},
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
			if merged.HasUsgThres() != (tc.want != 0 || threshold.HasUplinkVolume()) || threshold.GetTotalVolume() != tc.want {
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

// The rule two sessions share is monitored for as long as one of them needs it, and for that one only.
func TestTheUsageMonitoringOfASharedRuleIsThatOfItsHolders(t *testing.T) {
	const (
		sponsor   = `"aspId":"asp","sponId":"sponsor","evSubsc":{"notifUri":"http://af/events","events":[{"event":"USAGE_REPORT"}],"usgThres":`
		monitor   = `{` + sponsor + `{"totalVolume":100}}}`
		unmonitor = `{` + sponsor + `null}}`
	)
	end := map[string]func(*testing.T, *pcfContext.AppSessionData){
		"null threshold": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			mustPatch(t, appSession, unmonitor)
		},
		"deletion": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			if problem := DeleteAppSessionContextProcedure(appSession.AppSessionId, nil); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		},
	}
	for name, stop := range end {
		for _, otherNeedsIt := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, needed by the other %v", name, otherNeedsIt), func(t *testing.T) {
				smPolicy := arpSession(t)
				smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
				// Both of the sponsor that monitors: a rule is shared by sessions of one sponsor only.
				appSession, other := mustPostSponsored(t, audioComp), mustPostSponsored(t, audioComp)
				rule := appSession.RelatedPccRuleIds["1-1"]
				if other.RelatedPccRuleIds["1-1"] != rule {
					t.Fatalf("the sessions have rules %v and %v, want the same", appSession.RelatedPccRuleIds, other.RelatedPccRuleIds)
				}
				mustPatch(t, appSession, monitor)
				if otherNeedsIt {
					mustPatch(t, other, monitor)
				}
				umID := smPolicy.PolicyDecision.GetPccRules()[rule].GetRefUmData()[0]
				sent := smfDecisions(t, smPolicy)

				stop(t, appSession)

				if got := len(smPolicy.PolicyDecision.GetPccRules()[rule].GetRefUmData()) == 1; got != otherNeedsIt {
					t.Errorf("rule monitored = %v, want %v", got, otherNeedsIt)
				}
				if got := smPolicy.PolicyDecision.GetUmDecs()[umID] != nil; got != otherNeedsIt {
					t.Errorf("usage monitoring data kept = %v, want %v", got, otherNeedsIt)
				}
				if len(*sent) != 1 {
					t.Fatalf("%d notifications to the SMF, want 1", len(*sent))
				}
				if um, named := (*sent)[0].GetUmDecs()[umID]; !named || (um != nil) != otherNeedsIt {
					t.Errorf("the SMF is told %v of %s (named %v)", um, umID, named)
				}
			})
		}
	}
}

// Two changes of a sponsored session's threshold, of which the SMF holds the second behind the first: each is
// asked about, the answer to the first report does not repeat the second, and the rule ends with what the SMF
// accepted.
func TestThresholdChangesEndAsTheSmfAcceptedThem(t *testing.T) {
	const refused = models.FAILURECODE_RES_ALLO_FAIL
	for _, tc := range []struct {
		name          string
		first, second models.FailureCode
		want          int64
	}{
		{"both refused", refused, refused, 100},
		{"the first refused", refused, "", 300},
		{"the second refused", "", refused, 200},
		{"both accepted", "", "", 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy := arpSession(t)
			smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
			appSession := mustPost(t, audioComp+","+videoComp, "")
			rules := rulesIn(smPolicy)
			sent := smfDecisions(t, smPolicy)
			monitor := func(volume int) {
				t.Helper()
				mustPatch(t, appSession, fmt.Sprintf(`{"aspId":"asp","sponId":"sponsor","evSubsc":{"notifUri":"http://af/events",
					"events":[{"event":"USAGE_REPORT"}],"usgThres":{"totalVolume":%d}}}`, volume))
				if got := allocationsRequested((*sent)[len(*sent)-1]); !slices.Equal(got, rules) {
					t.Errorf("threshold %d: the SMF is asked about %v, want %v", volume, got, rules)
				}
			}
			monitor(100)
			reportRules(t, smPolicy, "", rules...)
			monitor(200)
			monitor(300)

			answered := reportRules(t, smPolicy, tc.first, rules...)
			if len(answered.GetPccRules()) != 0 || len(answered.GetUmDecs()) != 0 || len(answered.GetQosDecs()) != 0 {
				t.Errorf("the answer repeats what the SMF has yet to carry out: %v", answered)
			}
			answered = reportRules(t, smPolicy, tc.second, rules...)

			for name, decision := range map[string]*models.SmPolicyDecision{"stored": smPolicy.PolicyDecision, "answered": answered} {
				if len(decision.GetUmDecs()) != 1 {
					t.Fatalf("%s: usage monitoring data %v, want one", name, decision.GetUmDecs())
				}
				for _, um := range decision.GetUmDecs() {
					if got := um.GetVolumeThreshold(); got != tc.want {
						t.Errorf("%s: threshold = %d, want %d", name, got, tc.want)
					}
				}
			}
		})
	}
}

// The video ranks after the audio when the audio shares the rule another session has.
func TestMediaRanksAfterASharedRule(t *testing.T) {
	add := map[string]func(*testing.T) *pcfContext.AppSessionData{
		"creation": func(t *testing.T) *pcfContext.AppSessionData {
			return mustPost(t, audioComp+","+videoComp, "")
		},
		"modification": func(t *testing.T) *pcfContext.AppSessionData {
			appSession := mustPost(t, `"3":{"medCompN":3,"medType":"AUDIO","medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 7000"]}}}`, "")
			mustPatch(t, appSession, `{"medComponents":{`+audioComp+`,`+videoComp+`}}`)
			return appSession
		},
	}
	for name, media := range add {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			other := mustPost(t, audioComp, "")
			smPolicy.PolicyDecision.GetPccRules()[other.RelatedPccRuleIds["1-1"]].SetPrecedence(5)

			appSession := media(t)

			if appSession.RelatedPccRuleIds["1-1"] != other.RelatedPccRuleIds["1-1"] {
				t.Fatal("the audio does not share the other session's rule")
			}
			if got := precedenceOf(smPolicy, appSession, "2-1"); got <= 5 {
				t.Errorf("video precedence = %d, want it after the audio's 5", got)
			}
		})
	}
}

const (
	testSponsor  = "sponsor"
	namedSponsor = `"aspId":"asp","sponId":"sponsor",`
	usageEvents  = `"evSubsc":{"notifUri":"http://af/events","events":[{"event":"USAGE_REPORT"}],"usgThres":`
)

// sponsoredCall creates the application session of a call whose usage is monitored for a sponsor, up to 100.
func sponsoredCall(t *testing.T, comps string) (*pcfContext.UeSmPolicyData, *pcfContext.AppSessionData) {
	t.Helper()
	smPolicy := arpSession(t)
	smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
	appSession := mustPost(t, comps, "")
	mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`{"totalVolume":100}}}`)
	return smPolicy, appSession
}

// checkSponsored checks that every PCC rule of decision has a sponsor and is monitored up to volume, or not at all
// if that is 0.
func checkSponsored(t *testing.T, decision *models.SmPolicyDecision, rules int, sponsor string, volume int64) {
	t.Helper()
	if len(decision.GetPccRules()) != rules {
		t.Errorf("%d PCC rules, want %d", len(decision.GetPccRules()), rules)
	}
	for id, rule := range decision.GetPccRules() {
		if rule == nil {
			continue
		}
		var got int64
		for _, umID := range rule.GetRefUmData() {
			got = decision.GetUmDecs()[umID].GetVolumeThreshold()
		}
		if got != volume {
			t.Errorf("rule %s is monitored up to %d, want %d", id, got, volume)
		}
		for _, chgID := range rule.GetRefChgData() {
			if got := decision.GetChgDecs()[chgID].GetSponsorId(); got != sponsor {
				t.Errorf("rule %s has sponsor %q, want %q", id, got, sponsor)
			}
		}
		if len(rule.GetRefChgData()) == 0 {
			t.Errorf("rule %s has no charging data", id)
		}
	}
}

// A modification that does not name the sponsor leaves it as it is, for the rules it installs and for a new
// threshold (TS 29.514, clause 4.2.3.2). A subscription of its own gives a threshold too (clause 4.2.6.4).
func TestTheSponsorAppliesToWhatAModificationChanges(t *testing.T) {
	patch := func(body string) func(*testing.T, *pcfContext.AppSessionData) {
		return func(t *testing.T, appSession *pcfContext.AppSessionData) { mustPatch(t, appSession, body) }
	}
	put := func(volume *int64) func(*testing.T, *pcfContext.AppSessionData) {
		return func(t *testing.T, appSession *pcfContext.AppSessionData) {
			req := subscribeTo(models.AFEVENTPCF_USAGE_REPORT)
			if volume != nil {
				threshold := models.NewUsageThreshold()
				threshold.SetTotalVolume(*volume)
				req.SetUsgThres(*threshold)
			}
			if _, _, problem := putEventsSubsc(appSession.AppSessionId, req); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		}
	}
	for _, tc := range []struct {
		name    string
		modify  func(*testing.T, *pcfContext.AppSessionData)
		rules   int
		sponsor string
		volume  int64
	}{
		{"threshold", patch(`{` + usageEvents + `{"totalVolume":200}}}`), 1, testSponsor, 200},
		{"more media", patch(`{"medComponents":{` + videoComp + `}}`), 2, testSponsor, 100},
		{"replaced media", patch(`{"medComponents":{` + audioComp + `}}`), 1, testSponsor, 100},
		{"another sponsor", patch(`{"sponId":"other"}`), 1, "other", 100},
		{"disabled sponsor", patch(`{"sponStatus":"SPONSOR_DISABLED"}`), 1, "", 0},
		{"subscription", put(new(int64(200))), 1, testSponsor, 200},
		{"subscription without a threshold", put(nil), 1, testSponsor, 0},
		{"no subscription", func(t *testing.T, appSession *pcfContext.AppSessionData) {
			if problem := DeleteEventsSubscContextProcedure(appSession.AppSessionId); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		}, 1, testSponsor, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy, appSession := sponsoredCall(t, audioComp)
			monitored := appSession.UsageMonitoringId
			sent := smfDecisions(t, smPolicy)

			tc.modify(t, appSession)

			checkSponsored(t, smPolicy.PolicyDecision, tc.rules, tc.sponsor, tc.volume)
			if len(*sent) != 1 {
				t.Fatalf("%d notifications to the SMF, want 1", len(*sent))
			}
			checkSponsored(t, &(*sent)[0], len((*sent)[0].GetPccRules()), tc.sponsor, tc.volume)
			if um, named := (*sent)[0].GetUmDecs()[monitored]; appSession.UsageMonitoringId != monitored && (!named || um != nil) {
				t.Errorf("the SMF is not told that %s is gone", monitored)
			}
		})
	}
}

// What the modification leaves alone gets no notification, and a disabled sponsor stays so until it is enabled.
func TestASponsorStaysAsTheModificationLeavesIt(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp)
	sent := smfDecisions(t, smPolicy)
	mustPatch(t, appSession, `{`+usageEvents+`{"totalVolume":100}}}`)
	if len(*sent) != 0 {
		t.Errorf("%d notifications of a modification that changes nothing", len(*sent))
	}
	mustPatch(t, appSession, `{"sponStatus":"SPONSOR_DISABLED"}`)
	mustPatch(t, appSession, `{`+usageEvents+`{"totalVolume":200}}}`)
	checkSponsored(t, smPolicy.PolicyDecision, 1, "", 0)
	mustPatch(t, appSession, `{"sponStatus":"SPONSOR_ENABLED"}`)
	checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 200)
}

// A refused modification leaves the sponsor as it was too.
func TestARefusedModificationKeepsTheSponsor(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp)
	smPolicy.PolicyDecision.SetSuppFeat("0")
	if problem := patchCall(t, appSession, `{"sponId":"other"}`); problem == nil {
		t.Fatal("usage monitoring is accepted without the SMF's support")
	}
	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	if got := ascReqData.GetSponId(); got != testSponsor {
		t.Errorf("sponsor = %q, want the one it had", got)
	}
	checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 100)
}

// A threshold the SMF did not get is sent again with the answer to its next request, and asked about.
func TestAnUndeliveredChangeIsInTheNextAnswer(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp)
	smfDecisions(t, smPolicy)
	mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`{"totalVolume":200}}}`)
	rules := rulesIn(smPolicy)
	reportRules(t, smPolicy, "", rules...)
	uri := smPolicy.PolicyContext.GetNotificationUri()
	smPolicy.PolicyContext.SetNotificationUri("http://127.0.0.1:1/unreachable")
	mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`{"totalVolume":300}}}`)
	smPolicy.PolicyContext.SetNotificationUri(uri)

	answered, problem := updateSmPolicyContextProcedure(models.SmPolicyUpdateContextData{}, smPolicyIDOf(smPolicy))
	if problem != nil {
		t.Fatal(problem.GetDetail())
	}

	checkSponsored(t, answered, 1, testSponsor, 300)
	if got := allocationsRequested(*answered); !slices.Equal(got, rules) {
		t.Errorf("the SMF is asked about %v, want %v", got, rules)
	}
	reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, rules...)
	checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 200)
}

// Two rules that share a threshold are refused it in separate reports: no answer repeats it, and it ends as it was.
func TestASharedThresholdRefusedInSeparateReports(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp+","+videoComp)
	rules := rulesIn(smPolicy)
	smfDecisions(t, smPolicy)
	reportRules(t, smPolicy, "", rules...)
	mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`{"totalVolume":200}}}`)
	for n, id := range rules {
		answered := reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, id)
		for _, um := range answered.GetUmDecs() {
			if um.GetVolumeThreshold() != 100 {
				t.Errorf("the answer to report %d repeats the refused threshold", n+1)
			}
		}
	}
	checkSponsored(t, smPolicy.PolicyDecision, len(rules), testSponsor, 100)
}

// Concurrent modifications reach the SMF one at a time, in the order they were made: the last it gets is what the
// PCF has.
func TestConcurrentModificationsReachTheSmfInOrder(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp)
	sent := smfDecisions(t, smPolicy)
	target, err := url.Parse(smPolicy.PolicyContext.GetNotificationUri())
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: target.Scheme, Host: target.Host})
	var busy atomic.Bool
	var received atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if busy.Swap(true) {
			t.Error("a notification overtakes the one before it")
		}
		// The earlier ones take longer, so that any overlap would turn them around.
		time.Sleep(time.Duration(30-5*received.Add(1)) * time.Millisecond)
		busy.Store(false)
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(slow.Close)
	smPolicy.PolicyContext.SetNotificationUri(slow.URL + target.Path)

	const modifications = 4
	var wg sync.WaitGroup
	for n := range modifications {
		wg.Go(func() {
			var update models.AppSessionContextUpdateData
			if err := json.Unmarshal(fmt.Appendf(nil, `{`+namedSponsor+usageEvents+`{"totalVolume":%d}}}`, 200+n), &update); err != nil {
				t.Error(err)
			}
			if problem, _ := ModAppSessionContextProcedure(appSession.AppSessionId, update); problem != nil {
				t.Error(problem.GetDetail())
			}
		})
	}
	wg.Wait()

	if len(*sent) != modifications {
		t.Fatalf("%d notifications to the SMF, want %d", len(*sent), modifications)
	}
	for _, um := range smPolicy.PolicyDecision.GetUmDecs() {
		checkSponsored(t, &(*sent)[modifications-1], 1, testSponsor, um.GetVolumeThreshold())
	}
}

// A report in the same request as a UE-initiated modification is about what the SMF was given before: it does
// not settle the outcome of the modification, which the SMF has yet to receive in the answer. A refusal of that
// one then still puts the rule back as the SMF enforces it.
func TestAReportBesideAUeModificationIsNotAboutIt(t *testing.T) {
	smPolicy := arpSession(t)
	smPolicyID := smPolicyIDOf(smPolicy)
	ueRequest := func(op models.RuleOperation, ruleID string, precedence int32) models.SmPolicyUpdateContextData {
		req := models.NewUeInitiatedResourceRequest(op, nil)
		req.SetPrecedence(precedence)
		req.SetReqQos(*models.NewRequestedQos(9))
		if ruleID != "" {
			req.SetPccRuleId(ruleID)
		} else {
			req.SetPackFiltInfo([]models.PacketFilterInfo{{PackFiltCont: new("permit out ip from any to any")}})
		}
		var request models.SmPolicyUpdateContextData
		request.SetRepPolicyCtrlReqTriggers([]models.PolicyControlRequestTrigger{models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE})
		request.SetUeInitResReq(*req)
		return request
	}
	if _, problem := updateSmPolicyContextProcedure(ueRequest(models.RULEOPERATION_CREATE_PCC_RULE, "", 9), smPolicyID); problem != nil {
		t.Fatalf("creating the rule: %s", problem.GetDetail())
	}
	ruleIDs := rulesIn(smPolicy)
	if len(ruleIDs) != 1 {
		t.Fatalf("rules %v, want the one the UE asked for", ruleIDs)
	}
	ruleID := ruleIDs[0]

	modify := ueRequest(models.RULEOPERATION_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS, ruleID, 12)
	modify.SetRuleReports([]models.RuleReport{*models.NewRuleReport([]string{ruleID}, models.RULESTATUS_ACTIVE)})
	if _, problem := updateSmPolicyContextProcedure(modify, smPolicyID); problem != nil {
		t.Fatalf("modifying the rule: %s", problem.GetDetail())
	}
	smPolicy.PolicyMu.Lock()
	awaited := smPolicy.AwaitsPccRuleOutcome(ruleID)
	smPolicy.PolicyMu.Unlock()
	if !awaited {
		t.Fatal("the report taken for the outcome of the modification the SMF has yet to receive")
	}

	reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, ruleID)
	if got := smPolicy.PolicyDecision.GetPccRules()[ruleID].GetPrecedence(); got != 9 {
		t.Errorf("precedence after the refusal = %d, want 9, which the SMF enforces", got)
	}
}

// A threshold without the usage report event monitors nothing, and is not kept for a later modification that does
// not name the subscription to start the monitoring again with.
func TestAThresholdWithoutItsEventIsNotKept(t *testing.T) {
	t.Run("subscription", func(t *testing.T) {
		smPolicy, appSession := sponsoredCall(t, audioComp)
		req := subscribeTo(models.AFEVENTPCF_PLMN_CHG)
		threshold := models.NewUsageThreshold()
		threshold.SetTotalVolume(100)
		req.SetUsgThres(*threshold)
		if _, _, problem := putEventsSubsc(appSession.AppSessionId, req); problem != nil {
			t.Fatal(problem.GetDetail())
		}
		checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 0)

		mustPatch(t, appSession, `{"medComponents":{`+videoComp+`}}`)

		checkSponsored(t, smPolicy.PolicyDecision, 2, testSponsor, 0)
	})
	t.Run("creation", func(t *testing.T) {
		arpSession(t)
		appSession := mustPost(t, audioComp,
			`{"notifUri":"http://af/events","events":[{"event":"PLMN_CHG"}],"usgThres":{"totalVolume":100}}`)
		if stored := appSession.AppSessionContext.GetAscReqData().EvSubsc; stored.HasUsgThres() {
			t.Errorf("stored threshold %+v without its event", stored.GetUsgThres())
		}
	})
}

// The SMF refuses to stop the monitoring: the rule is monitored as before, and the end of the subscription or of the
// application session stops it still.
func TestARefusedStopOfTheMonitoringIsStoppedLater(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *pcfContext.AppSessionData){
		"no subscription": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			if problem := DeleteEventsSubscContextProcedure(appSession.AppSessionId); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		},
		"subscription without a threshold": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			if _, _, problem := putEventsSubsc(appSession.AppSessionId, subscribeTo(models.AFEVENTPCF_USAGE_REPORT)); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		},
		"null threshold again": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`null}}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy, appSession := sponsoredCall(t, audioComp)
			rules := rulesIn(smPolicy)
			smfDecisions(t, smPolicy)
			reportRules(t, smPolicy, "", rules...)
			mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`null}}`)
			reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, rules...)
			checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 100)

			end(t, appSession)

			checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 0)
			if len(smPolicy.PolicyDecision.GetUmDecs()) != 0 {
				t.Errorf("usage monitoring data %v, want none", smPolicy.PolicyDecision.GetUmDecs())
			}
		})
	}
}

// A session that monitors its usage and lets go of a rule another session keeps takes its monitoring off it: its
// later end of the monitoring goes by the rules it still has.
func TestReleasedSharedRuleIsNotMonitoredForTheSession(t *testing.T) {
	for name, release := range map[string]string{
		"component removed":  `{"medComponents":{"1":{"medCompN":1,"fStatus":"REMOVED"}}}`,
		"component replaced": `{"medComponents":{"1":{"medCompN":1,"medType":"AUDIO","fStatus":"ENABLED","medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 5002"]}}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
			appSession, other := mustPostSponsored(t, audioComp+","+videoComp), mustPostSponsored(t, audioComp)
			shared := other.RelatedPccRuleIds["1-1"]
			if appSession.RelatedPccRuleIds["1-1"] != shared {
				t.Fatalf("the sessions have rules %v and %v, want the audio shared", appSession.RelatedPccRuleIds, other.RelatedPccRuleIds)
			}
			mustPatch(t, appSession, `{`+namedSponsor+usageEvents+`{"totalVolume":100}}}`)
			if len(smPolicy.PolicyDecision.GetPccRules()[shared].GetRefUmData()) != 1 {
				t.Fatal("the shared rule is not monitored")
			}

			mustPatch(t, appSession, release)

			if got := smPolicy.PolicyDecision.GetPccRules()[shared].GetRefUmData(); len(got) != 0 {
				t.Errorf("the rule the session let go of is monitored for %v", got)
			}
			if problem := DeleteAppSessionContextProcedure(appSession.AppSessionId, nil); problem != nil {
				t.Fatal(problem.GetDetail())
			}
			if len(smPolicy.PolicyDecision.GetUmDecs()) != 0 {
				t.Errorf("usage monitoring data %v after the session ended, want none", smPolicy.PolicyDecision.GetUmDecs())
			}
		})
	}
}

// The SMF refuses a new threshold: asked for again, it is provisioned again, though the stored subscription has it.
func TestARefusedThresholdIsProvisionedWhenAskedForAgain(t *testing.T) {
	for name, ask := range map[string]func(*testing.T, *pcfContext.AppSessionData){
		"threshold patched": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			mustPatch(t, appSession, `{`+usageEvents+`{"totalVolume":200}}}`)
		},
		"subscription": func(t *testing.T, appSession *pcfContext.AppSessionData) {
			req := subscribeTo(models.AFEVENTPCF_USAGE_REPORT)
			threshold := models.NewUsageThreshold()
			threshold.SetTotalVolume(200)
			req.SetUsgThres(*threshold)
			if _, _, problem := putEventsSubsc(appSession.AppSessionId, req); problem != nil {
				t.Fatal(problem.GetDetail())
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy, appSession := sponsoredCall(t, audioComp)
			rules := rulesIn(smPolicy)
			sent := smfDecisions(t, smPolicy)
			reportRules(t, smPolicy, "", rules...)
			ask(t, appSession)
			reportRules(t, smPolicy, models.FAILURECODE_RES_ALLO_FAIL, rules...)
			checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 100)
			before := len(*sent)

			ask(t, appSession)

			checkSponsored(t, smPolicy.PolicyDecision, 1, testSponsor, 200)
			if len(*sent) != before+1 {
				t.Fatalf("%d notifications to the SMF for the retry, want 1", len(*sent)-before)
			}
			checkSponsored(t, &(*sent)[len(*sent)-1], 1, testSponsor, 200)
		})
	}
}

// A session that does not subscribe to the successful resource allocation changes the rule it shares with one that
// does: the application function of that one is told when the resources are allocated.
func TestASharedRuleChangeIsReportedToTheSubscribedHolder(t *testing.T) {
	const louderAudio = `"1":{"medCompN":1,"medType":"AUDIO","fStatus":"ENABLED","marBwDl":"200 Kbps","marBwUl":"200 Kbps",` +
		`"medSubComps":{"1":{"fNum":1,"fDescs":["permit out 17 from any to 10.0.0.1 5000"]}}}`
	for name, share := range map[string]func(*testing.T){
		"shared on creation": func(t *testing.T) { mustPost(t, louderAudio, "") },
		"shared on modification": func(t *testing.T) {
			mustPatch(t, mustPost(t, videoComp, ""), `{"medComponents":{`+louderAudio+`}}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			smPolicy := arpSession(t)
			subscribed := mustPost(t, audioComp, callEvents)
			shared := subscribed.RelatedPccRuleIds["1-1"]
			sent := smfDecisions(t, smPolicy)
			reportRules(t, smPolicy, "", rulesIn(smPolicy)...)

			share(t)

			if got := allocationsRequested((*sent)[len(*sent)-1]); !slices.Contains(got, shared) {
				t.Fatalf("the SMF is asked about %v, want the shared rule %s", got, shared)
			}
			smPolicy.PolicyMu.Lock()
			tellAf := smPolicy.ConfirmPccRule(shared)
			smPolicy.PolicyMu.Unlock()
			if !tellAf {
				t.Error("the allocation of the shared rule is not reported to the application functions")
			}
		})
	}
}

// A PCC rule refers to one charging data and one usage monitoring data (TS 29.512, clause 4.2.6.2.1), so the
// application sessions that share a rule share its sponsor. A request that would give a shared rule another sponsor
// than one of its holders has, or none, is refused, and changes nothing.
func TestASharedRuleKeepsTheSponsorOfItsHolders(t *testing.T) {
	for _, tc := range []struct {
		name        string
		bothSponsor bool
		// request is made by a session, sponsored if bothSponsor, of the audio rule another session holds.
		request func(t *testing.T, appSession *pcfContext.AppSessionData) *models.ProblemDetails
		want    string // the rule's sponsor after it
	}{
		{"another sponsor named", true, func(t *testing.T, appSession *pcfContext.AppSessionData) *models.ProblemDetails {
			return patchCall(t, appSession, `{"aspId":"asp","sponId":"another"}`)
		}, testSponsor},
		{"sponsoring disabled", true, func(t *testing.T, appSession *pcfContext.AppSessionData) *models.ProblemDetails {
			return patchCall(t, appSession, `{"sponStatus":"SPONSOR_DISABLED"}`)
		}, testSponsor},
		{"sponsored beside a holder without one", false, func(t *testing.T, appSession *pcfContext.AppSessionData) *models.ProblemDetails {
			return patchCall(t, appSession, `{`+strings.TrimSuffix(namedSponsor, ",")+`}`)
		}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy := arpSession(t)
			smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
			post := func(t *testing.T, comps string) *pcfContext.AppSessionData { return mustPost(t, comps, "") }
			if tc.bothSponsor {
				post = mustPostSponsored
			}
			appSession, other := post(t, audioComp), post(t, audioComp)
			rule := other.RelatedPccRuleIds["1-1"]
			if appSession.RelatedPccRuleIds["1-1"] != rule {
				t.Fatalf("the sessions have rules %v and %v, want the audio shared", appSession.RelatedPccRuleIds, other.RelatedPccRuleIds)
			}
			ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
			before := *ascReqData

			problem := tc.request(t, appSession)

			if problem == nil || problem.GetStatus() != http.StatusForbidden {
				t.Fatalf("problem = %+v, want 403", problem)
			}
			if got := sponsorOfRule(smPolicy, rule); got != tc.want {
				t.Errorf("the shared rule's sponsor = %q, want %q", got, tc.want)
			}
			if ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk(); ascReqData.GetSponId() != before.GetSponId() ||
				ascReqData.GetSponStatus() != before.GetSponStatus() {
				t.Errorf("the session's sponsor changed to %q (%s)", ascReqData.GetSponId(), ascReqData.GetSponStatus())
			}
		})
	}
}

// A session is not created on a rule that another session holds with another sponsor, in either direction.
func TestASessionOfAnotherSponsorDoesNotShareARule(t *testing.T) {
	for _, tc := range []struct {
		name               string
		holder, newSession func(t *testing.T, comps string) (*pcfContext.AppSessionData, *models.ProblemDetails)
	}{
		{"sponsored, beside a holder without one", unsponsoredPost, postSponsoredCall},
		{"without one, beside a sponsored holder", postSponsoredCall, unsponsoredPost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy := arpSession(t)
			smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
			if _, problem := tc.holder(t, audioComp); problem != nil {
				t.Fatal(problem.GetDetail())
			}
			before := rulesIn(smPolicy)

			_, problem := tc.newSession(t, audioComp)

			if problem == nil || problem.GetStatus() != http.StatusForbidden {
				t.Fatalf("problem = %+v, want 403", problem)
			}
			if after := rulesIn(smPolicy); !slices.Equal(after, before) {
				t.Errorf("rules after the refusal = %v, want %v", after, before)
			}
		})
	}
}

// Sessions of the same sponsor share a rule, and naming the sponsor again changes nothing of it.
func TestSessionsOfOneSponsorShareARule(t *testing.T) {
	smPolicy := arpSession(t)
	smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
	appSession, other := mustPostSponsored(t, audioComp), mustPostSponsored(t, audioComp)
	if appSession.RelatedPccRuleIds["1-1"] != other.RelatedPccRuleIds["1-1"] {
		t.Fatalf("the sessions have rules %v and %v, want the audio shared", appSession.RelatedPccRuleIds, other.RelatedPccRuleIds)
	}
	mustPatch(t, appSession, `{`+strings.TrimSuffix(namedSponsor, ",")+`}`)
}

func unsponsoredPost(t *testing.T, comps string) (*pcfContext.AppSessionData, *models.ProblemDetails) {
	t.Helper()
	return postCall(t, comps, "")
}

// sponsorOfRule is the sponsor of the charging data the PCC rule refers to, if any.
func sponsorOfRule(smPolicy *pcfContext.UeSmPolicyData, rule string) string {
	decision := smPolicy.PolicyDecision
	for _, chgID := range decision.GetPccRules()[rule].GetRefChgData() {
		return decision.GetChgDecs()[chgID].GetSponsorId()
	}
	return ""
}

// The rules a session installs at once share their charging data. One it lets go of can stay with another session,
// whose sponsor a later change of the first session's sponsor, made through its other rules, must leave alone.
func TestAChangeOfSponsorLeavesTheChargingDataOfAnotherSession(t *testing.T) {
	for _, tc := range []struct {
		name, patch, want string
	}{
		{"another sponsor", `{"aspId":"asp","sponId":"another"}`, "another"},
		{"sponsoring disabled", `{"sponStatus":"SPONSOR_DISABLED"}`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			smPolicy := arpSession(t)
			smPolicy.PolicyDecision.SetSuppFeat("810") // usage monitoring control and sponsored connectivity
			appSession := mustPostSponsored(t, audioComp+","+videoComp)
			audio, video := appSession.RelatedPccRuleIds["1-1"], appSession.RelatedPccRuleIds["2-1"]
			decision := smPolicy.PolicyDecision
			if !slices.Equal(decision.GetPccRules()[audio].GetRefChgData(), decision.GetPccRules()[video].GetRefChgData()) {
				t.Fatal("the session's rules have charging data of their own, so this test is about nothing")
			}
			other := mustPostSponsored(t, audioComp)
			if other.RelatedPccRuleIds["1-1"] != audio {
				t.Fatalf("the sessions have rules %v and %v, want the audio shared", appSession.RelatedPccRuleIds, other.RelatedPccRuleIds)
			}
			mustPatch(t, appSession, `{"medComponents":{"1":{"medCompN":1,"fStatus":"REMOVED"}}}`)

			mustPatch(t, appSession, tc.patch)

			if got := sponsorOfRule(smPolicy, audio); got != testSponsor {
				t.Errorf("the other session's rule has sponsor %q, want %q", got, testSponsor)
			}
			if got := sponsorOfRule(smPolicy, video); got != tc.want {
				t.Errorf("the session's rule has sponsor %q, want %q", got, tc.want)
			}
		})
	}
}

// A patch can name another sponsor as it disables sponsoring. The rules have the sponsor before it, which is the
// one that stops.
func TestDisablingSponsoringUnderAnotherSponsorEndsTheOneTheRulesHave(t *testing.T) {
	smPolicy, appSession := sponsoredCall(t, audioComp)
	rule := appSession.RelatedPccRuleIds["1-1"]

	mustPatch(t, appSession, `{"aspId":"asp","sponId":"another","sponStatus":"SPONSOR_DISABLED"}`)

	if got := sponsorOfRule(smPolicy, rule); got != "" {
		t.Errorf("the rule is still sponsored by %q", got)
	}
	if got := smPolicy.PolicyDecision.GetPccRules()[rule].GetRefUmData(); len(got) != 0 {
		t.Errorf("the rule is still monitored for %v", got)
	}
}
