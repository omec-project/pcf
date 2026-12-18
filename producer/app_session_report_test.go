// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
)

const (
	testReportAppSessID = "app-report-1"
	// testRuleFlow is what the session's rule carries: sub component 2 of media component 1
	testRuleFlow = "1-2"
	// testVideoFlow is what another rule of the session carries: sub component 1 of media component 2
	testVideoFlow = "2-1"
	testUmID      = "um-1"
	// testVideoRuleID is the rule that carries testVideoFlow
	testVideoRuleID = "rule-of-the-video"
)

// afEventsReceiver starts a stand-in AF that collects the event notifications it is sent.
func afEventsReceiver(t *testing.T) (uri string, received func() []models.EventsNotification) {
	t.Helper()
	var mu sync.Mutex
	var got []models.EventsNotification
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var notif models.EventsNotification
		if err := json.NewDecoder(r.Body).Decode(&notif); err != nil {
			t.Errorf("stand-in AF: %v", err)
		}
		mu.Lock()
		got = append(got, notif)
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/events", func() []models.EventsNotification {
		mu.Lock()
		defer mu.Unlock()
		return got
	}
}

// reportSession is an application session whose one rule carries sub component 2 of media component 1, and
// that subscribed to events, to be told on uri.
func reportSession(t *testing.T, uri string, events ...models.AfEventPcf) (*pcfContext.UeSmPolicyData, *pcfContext.AppSessionData) {
	t.Helper()
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	appSession := appSessionOn(t, smPolicy, testReportAppSessID)
	appSession.RelatedPccRuleIds = map[string]string{testRuleFlow: testRuleID}
	appSession.PccRuleIdMapToCompId = map[string]string{testRuleID: testRuleFlow}
	appSession.EventUri = uri
	appSession.Events = map[models.AfEventPcf]models.AfNotifMethod{}
	for _, event := range events {
		appSession.Events[event] = models.AFNOTIFMETHOD_EVENT_DETECTION
	}
	return smPolicy, appSession
}

// reportToSessions is what the SM policy update does with an SMF report: it removes the failed rules and
// takes what each session's notification is built from under PolicyMu, and sends the notifications once it
// has released it.
func reportToSessions(smPolicy *pcfContext.UeSmPolicyData, notification models.EventsNotification,
	failRules []models.RuleReport,
) {
	smPolicy.PolicyMu.Lock()
	for _, id := range ruleIdsOf(failRules) {
		if _, exists := smPolicy.PolicyDecision.GetPccRules()[id]; !exists {
			continue // the same failure, reported again
		}
		if err := smPolicy.RemovePccRule(id, nil); err != nil {
			panic(err)
		}
	}
	reports := appSessionReports(smPolicy, ruleIdsOf(failRules), nil)
	smPolicy.PolicyMu.Unlock()
	sendSmPolicyRelatedAppSessionNotification(reports, notification, nil)
}

func eventsOf(events ...models.AfEventPcf) models.EventsNotification {
	notification := models.EventsNotification{}
	for _, event := range events {
		notification.SetEvNotifs(append(notification.GetEvNotifs(), *models.NewAfEventNotification(event)))
	}
	return notification
}

// The SMF's QoS notification control reports reach the AF that subscribed to them, those about its own rules
// only, and with only its own rules: a report can be about the rules of other sessions too (TS 29.514, clause
// 4.2.5.4). The PCF used to look for them in the notification it was building, which had none, and so never
// sent any.
func TestSmfReportForwardsTheQosNotificationsOfTheSessionsRules(t *testing.T) {
	const foreignRuleID = "rule-of-another-session"
	uri, received := afEventsReceiver(t)
	smPolicy, _ := reportSession(t, uri, models.AFEVENTPCF_QOS_NOTIF)
	notification := eventsOf(models.AFEVENTPCF_QOS_NOTIF)
	notification.SetQncReports([]models.QosNotificationControlInfo{
		{RefPccRuleIds: []string{testRuleID}, NotifType: models.QOSNOTIFTYPE_NOT_GUARANTEED},
		{RefPccRuleIds: []string{foreignRuleID}, NotifType: models.QOSNOTIFTYPE_NOT_GUARANTEED},
		{RefPccRuleIds: []string{foreignRuleID, testRuleID}, NotifType: models.QOSNOTIFTYPE_GUARANTEED},
	})

	reportToSessions(smPolicy, notification, nil)

	got := received()
	if len(got) != 1 {
		t.Fatalf("%d notifications to the AF, want 1", len(got))
	}
	reports := got[0].GetQncReports()
	if len(reports) != 2 {
		t.Fatalf("QoS notification control reports %+v, want the two about %s", reports, testRuleID)
	}
	for i, wantType := range []models.QosNotifType{models.QOSNOTIFTYPE_NOT_GUARANTEED, models.QOSNOTIFTYPE_GUARANTEED} {
		if ids := reports[i].GetRefPccRuleIds(); len(ids) != 1 || ids[0] != testRuleID || reports[i].GetNotifType() != wantType {
			t.Errorf("report %d is about %v (%s), want only %s (%s)", i, ids, reports[i].GetNotifType(), testRuleID, wantType)
		}
	}
	// what the SMF reported is left as it was, for the other sessions it is about
	if ids := notification.GetQncReports()[2].GetRefPccRuleIds(); len(ids) != 2 {
		t.Errorf("the SMF's report was changed: %v", ids)
	}
}

// A rule the SMF failed to install is reported to the AF as the media flows it carried, and the session's
// mappings of it are released.
func TestSmfReportOfAFailedRuleReportsItsFlows(t *testing.T) {
	uri, received := afEventsReceiver(t)
	smPolicy, appSession := reportSession(t, uri, models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION)
	failed := []models.RuleReport{{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE}}

	reportToSessions(smPolicy, eventsOf(models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION), failed)

	got := received()
	if len(got) != 1 || len(got[0].GetFailedResourcAllocReports()) != 1 {
		t.Fatalf("notifications %+v, want one failed resources allocation report", got)
	}
	flows := got[0].GetFailedResourcAllocReports()[0].GetFlows()
	if len(flows) != 1 || flows[0].GetMedCompN() != 1 || len(flows[0].GetFNums()) != 1 || flows[0].GetFNums()[0] != 2 {
		t.Errorf("flows %+v, want media component 1, flow 2", flows)
	}
	if len(appSession.PccRuleIdMapToCompId) != 0 || len(appSession.RelatedPccRuleIds) != 0 {
		t.Errorf("the session still maps the failed rule: %v %v", appSession.PccRuleIdMapToCompId, appSession.RelatedPccRuleIds)
	}
}

// The rule is gone from the SM policy whether or not the session subscribed to the failure, so its mappings
// go too.
func TestSmfReportOfAFailedRuleReleasesItForAnUnsubscribedSession(t *testing.T) {
	smPolicy, appSession := reportSession(t, "")
	failed := []models.RuleReport{{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE}}

	reportToSessions(smPolicy, eventsOf(models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION), failed)

	if len(appSession.PccRuleIdMapToCompId) != 0 || len(appSession.RelatedPccRuleIds) != 0 {
		t.Errorf("the session still maps the failed rule: %v %v", appSession.PccRuleIdMapToCompId, appSession.RelatedPccRuleIds)
	}
}

// The session's mappings are read and released under PolicyMu, which the application session handlers write
// them under. Run with -race.
func TestSmfReportReadsTheSessionsMappingsUnderPolicyMu(t *testing.T) {
	smPolicy, appSession := reportSession(t, "", models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION)
	failed := []models.RuleReport{{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE}}

	done := make(chan struct{})
	var writer sync.WaitGroup
	writer.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				// as a refused modification puts the session's mappings back
				smPolicy.PolicyMu.Lock()
				appSession.RelatedPccRuleIds = map[string]string{testRuleFlow: testRuleID}
				appSession.PccRuleIdMapToCompId = map[string]string{testRuleID: testRuleFlow}
				smPolicy.PolicyMu.Unlock()
			}
		}
	})
	for range 50 {
		reportToSessions(smPolicy, eventsOf(models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION), failed)
	}
	close(done)
	writer.Wait()
}

// Several sub components of a media component share one rule. A failure of the rule is reported as all of
// their flows, and every mapping to it is released. The reverse map keeps only one of them for the rule, and
// the report was built from it.
func TestSmfReportOfAFailedRuleSharedBySubComponents(t *testing.T) {
	uri, received := afEventsReceiver(t)
	smPolicy, appSession := reportSession(t, uri, models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION)
	appSession.RelatedPccRuleIds = map[string]string{"1-1": testRuleID, testRuleFlow: testRuleID, testVideoFlow: testVideoRuleID}
	appSession.PccRuleIdMapToCompId = map[string]string{testRuleID: testRuleFlow, testVideoRuleID: testVideoFlow}
	failed := []models.RuleReport{{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE}}

	reportToSessions(smPolicy, eventsOf(models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION), failed)

	got := received()
	if len(got) != 1 || len(got[0].GetFailedResourcAllocReports()) != 1 {
		t.Fatalf("notifications %+v, want one failed resources allocation report", got)
	}
	flows := got[0].GetFailedResourcAllocReports()[0].GetFlows()
	if len(flows) != 1 || flows[0].GetMedCompN() != 1 || !slices.Equal(flows[0].GetFNums(), []int32{1, 2}) {
		t.Errorf("flows %+v, want media component 1, flows 1 and 2", flows)
	}
	if want := map[string]string{testVideoFlow: testVideoRuleID}; !maps.Equal(appSession.RelatedPccRuleIds, want) {
		t.Errorf("the session maps %v, want only %v", appSession.RelatedPccRuleIds, want)
	}
}

// A usage report gives the time used in timeUsage, which the notification carries as its duration whether or
// not the report also gives nextTimeUsage.
func TestUsageOfSessionTakesTheTimeUsed(t *testing.T) {
	report := models.AccuUsageReport{RefUmIds: testUmID}
	report.SetTimeUsage(30)
	usage, found := usageOfSession([]models.AccuUsageReport{report}, []string{testUmID})
	if !found || usage.GetDuration() != 30 {
		t.Errorf("usage %+v (found %v), want a duration of 30", usage, found)
	}

	next := models.AccuUsageReport{RefUmIds: testUmID}
	next.SetNextTimeUsage(60)
	if usage, _ := usageOfSession([]models.AccuUsageReport{next}, []string{testUmID}); usage.HasDuration() {
		t.Errorf("a duration of %d made up from nextTimeUsage", usage.GetDuration())
	}
}

// Two sessions have media on a rule the SMF failed to install. The AF of the first holds the PCF's callback
// while a modification of the second maps its media to another rule. The second AF is still told of the
// failure: what each session's notification is built from is taken when the rule is removed, under the same
// lock, not once the callbacks before it are done.
func TestSmfReportOfAFailedRuleIsNotLostToAStalledCallback(t *testing.T) {
	const secondAppSessID = "app-report-2"
	stalled, release := make(chan struct{}), make(chan struct{})
	stallingAf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(stalled)
		<-release
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(stallingAf.Close)
	uri, received := afEventsReceiver(t)

	smPolicy, _ := reportSession(t, stallingAf.URL+"/events", models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION)
	second := appSessionOn(t, smPolicy, secondAppSessID)
	smPolicy.PolicyDecision.GetPccRules()[testRuleID] = models.NewPccRule(testRuleID) // appSessionOn installed it anew
	second.RelatedPccRuleIds = map[string]string{testRuleFlow: testRuleID}
	second.EventUri = uri
	second.Events = map[models.AfEventPcf]models.AfNotifMethod{
		models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION: models.AFNOTIFMETHOD_EVENT_DETECTION,
	}

	request := models.SmPolicyUpdateContextData{RuleReports: []models.RuleReport{
		{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE},
	}}
	done := make(chan *models.ProblemDetails)
	go func() {
		_, problem := updateSmPolicyContextProcedure(request, testEstablishedSupi+"-10")
		done <- problem
	}()
	select {
	case <-stalled:
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("the first AF was not called")
	}
	// a modification of the second session, while the first AF holds the callback
	smPolicy.PolicyMu.Lock()
	second.RelatedPccRuleIds = map[string]string{testRuleFlow: "another-rule"}
	smPolicy.PolicyMu.Unlock()
	close(release)
	if problem := <-done; problem != nil {
		t.Fatalf("update: %+v", problem)
	}

	got := received()
	if len(got) != 1 || len(got[0].GetFailedResourcAllocReports()) != 1 {
		t.Fatalf("notifications to the second AF %+v, want one failed resources allocation report", got)
	}
	if flows := got[0].GetFailedResourcAllocReports()[0].GetFlows(); len(flows) != 1 || flows[0].GetMedCompN() != 1 ||
		!slices.Equal(flows[0].GetFNums(), []int32{2}) {
		t.Errorf("flows %+v, want media component 1, flow 2", flows)
	}
}

// The rule reports of an update are passed on whatever becomes of the rest of it. A UE resource request refused for
// want of a guaranteed bit rate used to answer the SMF before them: the rule the SMF failed to install was removed,
// but its session kept mapping its media to it, and was never told of the failure.
func TestAFailedRuleIsReportedBesideARefusedUeRequest(t *testing.T) {
	uri, received := afEventsReceiver(t)
	smPolicy, appSession := reportSession(t, uri, models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION)
	budget := 1.0
	smPolicy.SeedRemainGbr(&budget, &budget)
	reqQos := models.NewRequestedQos(1)
	reqQos.SetGbrDl("2 Mbps")
	reqQos.SetGbrUl("2 Mbps")
	request := models.SmPolicyUpdateContextData{
		RuleReports: []models.RuleReport{{PccRuleIds: []string{testRuleID}, RuleStatus: models.RULESTATUS_INACTIVE}},
		RepPolicyCtrlReqTriggers: []models.PolicyControlRequestTrigger{
			models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE,
		},
		UeInitResReq: &models.UeInitiatedResourceRequest{
			RuleOp:       models.RULEOPERATION_CREATE_PCC_RULE,
			ReqQos:       reqQos,
			PackFiltInfo: []models.PacketFilterInfo{{PackFiltCont: new("permit out ip from any to any")}},
		},
	}

	if _, problem := updateSmPolicyContextProcedure(request, smPolicyIDOf(smPolicy)); problem == nil {
		t.Fatal("the request over the guaranteed bit rate budget was accepted")
	}

	if got := received(); len(got) != 1 || len(got[0].GetFailedResourcAllocReports()) != 1 {
		t.Errorf("notifications %+v, want one failed resources allocation report", got)
	}
	smPolicy.PolicyMu.Lock()
	defer smPolicy.PolicyMu.Unlock()
	if len(appSession.PccRuleIdMapToCompId) != 0 || len(appSession.RelatedPccRuleIds) != 0 {
		t.Errorf("the session still maps the failed rule: %v %v", appSession.PccRuleIdMapToCompId, appSession.RelatedPccRuleIds)
	}
}
