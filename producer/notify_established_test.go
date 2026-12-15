// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/factory"
	"github.com/omec-project/pcf/internal/notifyevent"
	"github.com/omec-project/pcf/polling"
)

// Literals repeated across the tables below; goconst asks for names, and the package already
// names the rule and QoS identifiers in smpolicy_test.go.
const (
	testSessionAmbr     = "50 Mbps"
	testAppSessionID    = "app-session-1"
	testNotifySession   = "session"
	testEstablishedSupi = "imsi-208930100007487"
)

func decisionWithArp(levels ...int32) *models.SmPolicyDecision {
	qosDecs := map[string]*models.QosData{}
	for i, level := range levels {
		arp := models.NewArpWithDefaults()
		arp.SetPriorityLevel(level)
		qosData := models.NewQosDataWithDefaults()
		qosData.SetArp(*arp)
		qosDecs[string(rune('a'+i))] = qosData
	}
	d := models.NewSmPolicyDecision()
	d.SetQosDecs(qosDecs)
	return d
}

// TS 23.501 clause 5.7.2.2: the ARP priority range is 1 to 15 with 1 as the highest. Sorting the
// wrong way would pace the least important sites first, which is the opposite of what an operator
// re-prioritising during an incident is asking for.
func TestArpPriorityTakesTheMostImportantFlow(t *testing.T) {
	tests := []struct {
		name     string
		decision *models.SmPolicyDecision
		want     int32
	}{
		{"single flow", decisionWithArp(5), 5},
		{"most important of several", decisionWithArp(9, 2, 14), 2},
		{"highest possible", decisionWithArp(1, 15), 1},
		{"no ARP anywhere sorts last", decisionWithArp(), 16},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := defaultQosArpPriority(tc.decision); got != tc.want {
				t.Errorf("arp priority = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestPacedFanOutIsOrderedHighestPriorityFirst(t *testing.T) {
	pending := []pendingNotification{
		{smPolicyID: "low", arpPriority: 12},
		{smPolicyID: "highest", arpPriority: 1},
		{smPolicyID: "middle", arpPriority: 6},
		{smPolicyID: "none", arpPriority: 16},
	}

	sortByPriority(pending)

	want := []string{"highest", "middle", "low", "none"}
	for i, id := range want {
		if pending[i].smPolicyID != id {
			t.Fatalf("position %d = %q, want %q — ARP 1 is the highest priority, so ascending",
				i, pending[i].smPolicyID, id)
		}
	}
}

// Sessions at equal priority keep their relative order, so a slice-wide change does not reshuffle
// subscribers arbitrarily between one poll and the next.
func TestEqualPrioritiesKeepTheirOrder(t *testing.T) {
	pending := []pendingNotification{
		{smPolicyID: "first", arpPriority: 5},
		{smPolicyID: "second", arpPriority: 5},
		{smPolicyID: "third", arpPriority: 5},
	}

	sortByPriority(pending)

	for i, id := range []string{"first", "second", "third"} {
		if pending[i].smPolicyID != id {
			t.Errorf("position %d = %q, want %q", i, pending[i].smPolicyID, id)
		}
	}
}

// establishedSession puts one session in the UE pool with the decision it was given at
// establishment, so a recompute has something to compare against.
func establishedSession(t *testing.T, sessionAmbr *models.Ambr, given *models.SmPolicyDecision) *pcfContext.UeSmPolicyData {
	t.Helper()

	// No per-IMSI session rules configured, which is the ordinary case and the branch that builds
	// the session rule from the subscribed AMBR.
	originalRules := polling.GetImsiSessionRules
	polling.GetImsiSessionRules = func(string, string, *models.Arp) (map[string]*models.SessionRule, error) {
		return nil, errors.New("no imsi session rules configured")
	}
	t.Cleanup(func() { polling.GetImsiSessionRules = originalRules })

	supi := testEstablishedSupi
	smPolicyID := supi + "-10"

	ue := &pcfContext.UeContext{Supi: supi, SmPolicyData: map[string]*pcfContext.UeSmPolicyData{}}
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(8)
	subsDefQos := models.NewSubscribedDefaultQos(9, *arp)
	ctx := models.NewSmPolicyContextDataWithDefaults()
	ctx.SetSupi(supi)
	ctx.SetPduSessionId(10)
	ctx.SetDnn("internet")
	ctx.SetSliceInfo(models.Snssai{Sst: int32(1), Sd: new("010203")})
	ctx.SetNotificationUri("http://smf:29502/nsmf-callback")
	if sessionAmbr == nil {
		sessionAmbr = models.NewAmbr(testSessionAmbr, testSessionAmbr)
	}
	ctx.SetSubsSessAmbr(*sessionAmbr)
	ctx.SetSubsDefQos(*subsDefQos)
	// Stamped the way createSmPolicyContextProcedure stamps it. These fields are per-session and
	// no rebuild from configuration can reproduce them: SuppFeat is the result of negotiating with
	// the SMF that created the session, PolicyCtrlReqTriggers is what that SMF reports on, and
	// Online came from the subscriber's UDR record. A fixture holding an empty decision cannot see
	// them being dropped, which is exactly how it was missed.
	given.SetSuppFeat("0f")
	given.SetPolicyCtrlReqTriggers(slices.Clone(pcfContext.BaselinePolicyCtrlReqTriggers))
	given.SetOnline(true)

	// AppSessions is made by NewUeSmPolicyData in production; a fixture that leaves it nil cannot
	// exercise an application function claiming the session.
	smPolicy := &pcfContext.UeSmPolicyData{
		PolicyContext:  ctx,
		PolicyDecision: given,
		AppSessions:    map[string]bool{},
	}
	ue.SmPolicyData[smPolicyID] = smPolicy
	pcfContext.PCF_Self().UePool.Store(supi, ue)

	t.Cleanup(func() { pcfContext.PCF_Self().UePool.Delete(supi) })
	return smPolicy
}

// runFanOut drives the whole trigger — recompute and delivery — with a sender that records what
// the SMF would have received and answers however the caller says.
//
// The tests go through delivery rather than stopping at the recompute because that is where the
// stored decision is now written. A test that asserted on stored state after recomputing alone
// would be asserting on a step that deliberately does not touch it.
func runFanOut(t *testing.T, sendResult error) []models.SmPolicyNotification {
	t.Helper()

	var sent []models.SmPolicyNotification
	originalSender := sendNotification
	sendNotification = func(_ string, request *models.SmPolicyNotification) error {
		if sendResult == nil {
			sent = append(sent, *request)
		}
		return sendResult
	}
	t.Cleanup(func() { sendNotification = originalSender })

	// Unpaced. The interval exists to protect the air interface, and nothing here is on the air.
	originalConfig := factory.PcfConfig
	factory.PcfConfig = factory.Config{Configuration: &factory.Configuration{
		PolicyNotificationRate: 100000,
	}}
	t.Cleanup(func() { factory.PcfConfig = originalConfig })

	dispatchPaced(recomputeChangedSessions())
	return sent
}

// A slice policy edit must reach a session that is already running, rather than waiting for the
// subscriber to re-establish.
func TestPolicyRuleChangeReachesAnEstablishedSession(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1, Precedence: new(int32(200))}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1, Var5qi: new(int32(10))}},
		}
	}

	// The session was given an empty decision, so anything the new policy produces is a change.
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())

	sent := runFanOut(t, nil)

	if len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the established session to be told", len(sent))
	}
	if decision, _ := sent[0].GetSmPolicyDecisionOk(); len(decision.GetPccRules()) == 0 {
		t.Error("the notification carried no PCC rules, so the SMF was told nothing useful")
	}
	if smPolicy.PolicyDecision == nil || len(smPolicy.PolicyDecision.GetPccRules()) == 0 {
		t.Error("the session's stored decision must be updated once the SMF has been told")
	}
}

// A rating group edit on an otherwise unchanged rule must reach an established session. The PCC
// rule references its charging data by an id that does not change with the rating group, so the
// rules compare equal before and after, and only the charging data says anything changed.
func TestARatingGroupEditReachesAnEstablishedSession(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	ratingGroup := int32(10)
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		rule := models.NewPccRule(testPccRuleId1)
		rule.SetRefQosData([]string{testQosId1})
		rule.SetRefChgData([]string{"1"})
		chg := models.NewChargingData("1")
		chg.SetRatingGroup(ratingGroup)
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: rule},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1, Var5qi: new(int32(9))}},
			ChgDecs:  map[string]*models.ChargingData{"1": chg},
		}
	}
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the session brought onto rating group 10", len(first))
	}

	ratingGroup = 11
	sent := runFanOut(t, nil)

	if len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the established session told of the new rating group", len(sent))
	}
	decision, _ := sent[0].GetSmPolicyDecisionOk()
	if got := decision.GetChgDecs()["1"].GetRatingGroup(); got != 11 {
		t.Errorf("notified rating group = %d, want 11", got)
	}
	if got := smPolicy.PolicyDecision.GetChgDecs()["1"].GetRatingGroup(); got != 11 {
		t.Errorf("stored rating group = %d, want 11 once the SMF has been told", got)
	}
}

// Charging data that did not change must not look changed. The stored decision went through the
// same copy as the recomputed one, so an explicit false, a service id and a metering method all have
// to come back from it equal, or every configuration edit would notify every session with charging.
func TestUnchangedChargingDataSignalsNothing(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		rule := models.NewPccRule(testPccRuleId1)
		rule.SetRefChgData([]string{"1"})
		chg := models.NewChargingData("1")
		chg.SetRatingGroup(10)
		chg.SetServiceId(1)
		chg.SetOffline(false)
		chg.SetMeteringMethod(models.METERINGMETHOD_VOLUME)
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: rule},
			ChgDecs:  map[string]*models.ChargingData{"1": chg},
		}
	}
	establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the initial difference to be seen", len(first))
	}

	if second := runFanOut(t, nil); len(second) != 0 {
		t.Errorf("second fan-out sent %d, want nothing: the charging data did not change", len(second))
	}
}

// A change that leaves a session's decision alone must signal nothing. The cost of a needless
// notification is a radio reconfiguration, not this element's work.
func TestUnchangedDecisionSignalsNothing(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	// Establish, then run the trigger twice: the second pass has nothing to do.
	establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the initial difference to be seen", len(first))
	}

	second := runFanOut(t, nil)

	if len(second) != 0 {
		t.Errorf("second fan-out sent %d, want nothing: the policy did not change between them", len(second))
	}
}

// Session-AMBR cannot be changed mid-session, and this pins why rather than leaving it to a
// reading of the code. It reaches the PCF from the SMF at policy-create time, sourced from
// subscription data, and is not part of the polled configuration — so a recompute reads back the
// value the session already had, whatever the slice policy now says.
func TestSessionAmbrIsNotChangedByAPolicyEdit(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	subscribed := models.NewAmbr(testSessionAmbr, testSessionAmbr)
	smPolicy := establishedSession(t, subscribed, models.NewSmPolicyDecision())

	recomputeChangedSessions()

	for _, rule := range smPolicy.PolicyDecision.GetSessRules() {
		ambr := rule.GetAuthSessAmbr()
		if ambr.GetUplink() != testSessionAmbr || ambr.GetDownlink() != testSessionAmbr {
			t.Errorf("session AMBR = %s/%s, want the subscribed value: a policy edit cannot change it",
				ambr.GetUplink(), ambr.GetDownlink())
		}
	}
}

// The decision a session holds is not only the slice policy: the create path negotiates supported
// features with the SMF, tells it which triggers to report, and carries charging flags from the
// subscriber's UDR record. A policy edit must leave all of that standing.
//
// Rebuilding the whole decision from configuration drops every one of these, and because the
// stored decision always has them and a rebuild never does, it also makes each session differ from
// itself on every edit — so the "did anything change" test stops meaning anything and every
// session gets notified with a downgraded policy.
func TestPerSessionDecisionStateSurvivesAPolicyEdit(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1, Precedence: new(int32(200))}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1, Var5qi: new(int32(10))}},
		}
	}

	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	wantTriggers := len(smPolicy.PolicyDecision.GetPolicyCtrlReqTriggers())

	if sent := runFanOut(t, nil); len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the slice policy change to be seen", len(sent))
	}

	got := smPolicy.PolicyDecision
	if got.GetSuppFeat() != "0f" {
		t.Errorf("SuppFeat = %q, want it preserved: it was negotiated with the SMF, not derived from configuration", got.GetSuppFeat())
	}
	if len(got.GetPolicyCtrlReqTriggers()) != wantTriggers {
		t.Errorf("PolicyCtrlReqTriggers = %d, want %d preserved: dropping them stops the SMF reporting the events this element relies on",
			len(got.GetPolicyCtrlReqTriggers()), wantTriggers)
	}
	if !got.GetOnline() {
		t.Error("Online was lost, so the session's charging flags were reset by an unrelated policy edit")
	}
	// And the slice-derived part did move, so this is not passing by doing nothing.
	if len(got.GetPccRules()) == 0 {
		t.Error("the new slice policy did not reach the session")
	}
}

// A session an application function is managing is left alone. The AF installs its own PCC rules
// into the same decision and nothing records which entries are the AF's, so replacing the
// slice-derived part would take them with it — stranding an app-session that still references them.
func TestAfManagedSessionIsLeftAlone(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	pccRule := models.NewPccRule("af-installed")
	pccRule.SetAppId("ims")
	afRule := map[string]*models.PccRule{"af-installed": pccRule}
	given := models.NewSmPolicyDecision()
	given.SetPccRules(afRule)
	smPolicy := establishedSession(t, nil, given)
	smPolicy.AppSessions = map[string]bool{testAppSessionID: true}

	pending := recomputeChangedSessions()

	if len(pending) != 0 {
		t.Errorf("pending = %d, want 0: an AF-managed session must not be recomputed", len(pending))
	}
	if _, ok := smPolicy.PolicyDecision.GetPccRules()["af-installed"]; !ok {
		t.Error("the AF-installed PCC rule was removed by an operator policy edit")
	}
}

// A session with no notification URI must be left untouched rather than updated and skipped. If
// its stored decision moved and no notification could be sent, the next comparison would match and
// the discrepancy would never be visible again — the session would sit on a policy it was never
// told about, and nothing would say so.
func TestSessionWithNoNotificationUriIsNotSilentlyUpdated(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	smPolicy.PolicyContext.SetNotificationUri("")

	pending := recomputeChangedSessions()

	if len(pending) != 0 {
		t.Errorf("pending = %d, want 0", len(pending))
	}
	if len(smPolicy.PolicyDecision.GetPccRules()) != 0 {
		t.Error("the stored decision was updated for a session that cannot be notified, so the change is now invisible")
	}
}

// A fan-out that cannot start must not have already moved the sessions.
//
// Reported on the pull request. Recomputing writes each changed session's new decision into the
// context; doing that and then finding the in-flight guard held would leave the sessions holding
// decisions the SMF was never told about — and because the next comparison then matches, the
// change would be invisible from then on. The warning promising it would be "picked up by the next
// change" described the one thing that could not happen.
func TestAFanOutThatCannotStartLeavesTheSessionsAlone(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1, Precedence: new(int32(200))}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1, Var5qi: new(int32(10))}},
		}
	}

	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())

	// Another fan-out is already running.
	if !inFlight.CompareAndSwap(false, true) {
		t.Fatal("the guard was already held at the start of the test")
	}
	t.Cleanup(func() { inFlight.Store(false) })

	NotifyEstablishedSessions()

	if len(smPolicy.PolicyDecision.GetPccRules()) != 0 {
		t.Error("the session's decision was updated by a fan-out that never ran; the SMF was not told and the next comparison will match, so the change is now invisible")
	}
}

// Iterating the session map while sessions are created and released must not be a fatal runtime
// error.
//
// Reported on the pull request. The map is a plain Go map: the poll loop iterates it periodically
// while request handlers insert and delete. That is "concurrent map iteration and map write",
// which is not recoverable. The race detector catches the unsynchronised access; without the
// snapshot this test panics outright.
func TestRecomputeToleratesSessionsBeingCreatedAndReleased(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	establishedSession(t, nil, models.NewSmPolicyDecision())
	ue, _ := pcfContext.PCF_Self().UePool.Load(testEstablishedSupi)
	ueCtx := ue.(*pcfContext.UeContext)

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			key := "churn-" + string(rune('a'+i%26))
			ueCtx.SmPolicyDataMu.Lock()
			ueCtx.SmPolicyData[key] = nil
			delete(ueCtx.SmPolicyData, key)
			ueCtx.SmPolicyDataMu.Unlock()
		}
	}()

	for range 200 {
		recomputeChangedSessions()
	}

	close(stop)
	<-done
}

// An application function claiming or releasing a session must not race the fan-out reading it.
//
// The AF-managed check is what keeps an IMS session's PCC rules from being replaced by a
// slice-policy recompute, so the fan-out reads AppSessions for every session it walks, and reads
// it again at send time after pacing. The AF handlers insert into and delete from that same map
// from request goroutines. A Go map read concurrent with a map write is a fatal runtime throw,
// not a recoverable panic, so this pairing would take the PCF down rather than corrupt a value.
func TestAfSessionChurnDoesNotRaceTheFanOut(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}

	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			// What HandlePostAppSessionsContext and the delete handler do to this map.
			appSessionId := "app-" + string(rune('a'+i%26))
			smPolicy.AddAppSession(appSessionId)
			smPolicy.RemoveAppSession(appSessionId)
		}
	}()

	for range 200 {
		recomputeChangedSessions()
	}

	close(stop)
	<-done
}

// simplePolicy installs a slice policy that differs from an empty decision, which is all the
// tests below need — they are about what happens to the notification, not what is in it.
func simplePolicy(t *testing.T) {
	t.Helper()
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1, Precedence: new(int32(200))}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1, Var5qi: new(int32(10))}},
		}
	}
}

// unpaced removes the rate bound for a test that calls dispatchPaced directly.
func unpaced(t *testing.T) {
	t.Helper()
	original := factory.PcfConfig
	factory.PcfConfig = factory.Config{Configuration: &factory.Configuration{
		PolicyNotificationRate: 100000,
	}}
	t.Cleanup(func() { factory.PcfConfig = original })
}

// A notification the SMF never received must not be recorded as delivered.
//
// This is the one that makes the trigger safe to suppress repeats on. Because the next fan-out
// compares against the stored decision, storing before delivery turns a dropped notification into
// a permanent divergence: the session stays on its old policy, the PCF believes otherwise, and
// the difference that would drive a retry has been erased. The application function path can get
// away with storing first because an AF can post its app-session again; nothing re-posts a
// configuration edit.
func TestAFailedDeliveryIsRetriedOnTheNextChange(t *testing.T) {
	simplePolicy(t)
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	before := smPolicy.PolicyDecision

	if sent := runFanOut(t, errors.New("connection refused")); len(sent) != 0 {
		t.Fatalf("the sender was made to fail but %d notifications were recorded as sent", len(sent))
	}

	if smPolicy.PolicyDecision != before {
		t.Fatal("the stored decision moved even though the SMF never received it; the next comparison now matches and the change can never be retried")
	}

	// The proof that it is retried, not merely un-stored.
	if sent := runFanOut(t, nil); len(sent) != 1 {
		t.Errorf("the next fan-out sent %d, want the undelivered session to be tried again", len(sent))
	}
	if len(smPolicy.PolicyDecision.GetPccRules()) == 0 {
		t.Error("the retry succeeded but the decision was still not recorded")
	}
}

// A dead SMF must not cost one client timeout per session. With a thousand established sessions
// and a ten-second timeout, working through the whole list would take hours to discover what the
// first few attempts already showed.
func TestAFanOutGivesUpOnAnSmfThatIsNotAnswering(t *testing.T) {
	unpaced(t)

	attempts := 0
	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		attempts++
		return fmt.Errorf("%w: connection refused", notifyevent.ErrNoAnswer)
	}
	t.Cleanup(func() { sendNotification = original })

	pending := make([]pendingNotification, 50)
	for i := range pending {
		smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   smPolicy,
			basedOn:    smPolicy.PolicyDecision,
			decision:   models.NewSmPolicyDecision(),
		}
	}

	dispatchPaced(pending)

	if attempts != maxConsecutiveNotifyFailures {
		t.Errorf("attempts = %d, want %d: a run of failures means the far end is down, not that these sessions were unlucky",
			attempts, maxConsecutiveNotifyFailures)
	}
}

// A 5xx answered at once does not count either. On a test deployment the SMF answered 503 for
// stale sessions, and three of those at the head of the queue stranded every healthy session
// behind them. A failure that cost nothing is about that session, whatever its status.
func TestSessionsTheSmfAnswersWithAServerErrorDoNotAbandonTheFanOut(t *testing.T) {
	unpaced(t)

	attempts := 0
	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		attempts++
		if attempts <= maxConsecutiveNotifyFailures {
			return errors.New("SMF answered 503 Service Unavailable")
		}
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	pending := make([]pendingNotification, maxConsecutiveNotifyFailures+3)
	stored := make([]*pcfContext.UeSmPolicyData, len(pending))
	for i := range pending {
		stored[i] = &pcfContext.UeSmPolicyData{PolicyDecision: &models.SmPolicyDecision{}}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   stored[i],
			basedOn:    stored[i].PolicyDecision,
			decision:   &models.SmPolicyDecision{},
		}
	}

	dispatchPaced(pending)

	if attempts != len(pending) {
		t.Errorf("attempts = %d, want all %d: an SMF that answers is not an SMF that is down", attempts, len(pending))
	}
	for i := maxConsecutiveNotifyFailures; i < len(pending); i++ {
		if stored[i].PolicyDecision == pending[i].basedOn {
			t.Errorf("healthy session %d was never told, because sessions answered with 503 ahead of it abandoned the fan-out", i)
		}
	}
}

// A slow failure counts, whatever its status. The SD-Core SMF answers 503 only after its PFCP
// retries have run out when the user plane does not answer, so a dead UPF looks like this, and
// working through a thousand sessions at that cost is what the bound exists to prevent.
func TestSlowFailuresAbandonTheFanOutWhateverTheirStatus(t *testing.T) {
	unpaced(t)

	original := slowNotifyFailure
	slowNotifyFailure = 2 * time.Millisecond
	t.Cleanup(func() { slowNotifyFailure = original })

	attempts := 0
	originalSender := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		attempts++
		time.Sleep(5 * time.Millisecond)
		return errors.New("SMF answered 503 Service Unavailable")
	}
	t.Cleanup(func() { sendNotification = originalSender })

	pending := make([]pendingNotification, 2*maxConsecutiveNotifyFailures)
	for i := range pending {
		smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: &models.SmPolicyDecision{}}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   smPolicy,
			basedOn:    smPolicy.PolicyDecision,
			decision:   &models.SmPolicyDecision{},
		}
	}

	dispatchPaced(pending)

	if attempts != maxConsecutiveNotifyFailures {
		t.Errorf("attempts = %d, want %d: a run of slow failures means the far end cannot act", attempts, maxConsecutiveNotifyFailures)
	}
}

// A failed send is paced like a delivered one. Otherwise a run of fast refusals, none of which
// counts toward giving up, reaches the SMF back to back.
func TestFailedSendsArePaced(t *testing.T) {
	original := factory.PcfConfig
	factory.PcfConfig = factory.Config{Configuration: &factory.Configuration{PolicyNotificationRate: 50}}
	t.Cleanup(func() { factory.PcfConfig = original })

	originalSender := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		return errors.New("SMF answered 500 Internal Server Error")
	}
	t.Cleanup(func() { sendNotification = originalSender })

	pending := make([]pendingNotification, 4)
	for i := range pending {
		smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: &models.SmPolicyDecision{}}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   smPolicy,
			basedOn:    smPolicy.PolicyDecision,
			decision:   &models.SmPolicyDecision{},
		}
	}

	start := time.Now()
	dispatchPaced(pending)

	// Three gaps of 20 ms at 50/s. Only the lower bound is asserted, so a slow machine cannot fail it.
	if elapsed := time.Since(start); elapsed < 3*20*time.Millisecond {
		t.Errorf("four failed sends took %v, want at least 60ms: they were not paced", elapsed)
	}
}

// The sender and the fan-out agree on what counts. Through the real sender, an SMF answering 500
// for the first sessions does not stop the rest being told, and an SMF that cannot be reached
// ends the fan-out after three sends.
func TestTheSenderAndTheFanOutAgreeOnWhatCounts(t *testing.T) {
	unpaced(t)

	originalSender := sendNotification
	sendNotification = notifyevent.SendSMPolicyUpdateNotification
	t.Cleanup(func() { sendNotification = originalSender })

	queue := func(n int, uri string) ([]pendingNotification, []*pcfContext.UeSmPolicyData) {
		pending := make([]pendingNotification, n)
		stored := make([]*pcfContext.UeSmPolicyData, n)
		for i := range pending {
			stored[i] = &pcfContext.UeSmPolicyData{PolicyDecision: &models.SmPolicyDecision{}}
			pending[i] = pendingNotification{
				smPolicyID: testNotifySession,
				notifyURI:  uri,
				smPolicy:   stored[i],
				basedOn:    stored[i].PolicyDecision,
				decision:   &models.SmPolicyDecision{},
			}
		}
		return pending, stored
	}

	t.Run("answered 500 for the first sessions", func(t *testing.T) {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if requests.Add(1) <= maxConsecutiveNotifyFailures {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()

		pending, stored := queue(maxConsecutiveNotifyFailures+2, srv.URL+"/nsmf-callback/sm-policies/ref-1")
		dispatchPaced(pending)

		if got := int(requests.Load()); got != len(pending) {
			t.Errorf("the SMF saw %d requests, want all %d", got, len(pending))
		}
		for i := maxConsecutiveNotifyFailures; i < len(pending); i++ {
			if stored[i].PolicyDecision == pending[i].basedOn {
				t.Errorf("session %d was never recorded as told", i)
			}
		}
	})

	t.Run("cannot be reached", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		uri := srv.URL + "/nsmf-callback/sm-policies/ref-1"
		srv.Close()

		attempts := 0
		sendNotification = func(u string, n *models.SmPolicyNotification) error {
			attempts++
			return notifyevent.SendSMPolicyUpdateNotification(u, n)
		}

		pending, _ := queue(2*maxConsecutiveNotifyFailures, uri)
		dispatchPaced(pending)

		if attempts != maxConsecutiveNotifyFailures {
			t.Errorf("attempts = %d, want %d against an SMF that cannot be reached", attempts, maxConsecutiveNotifyFailures)
		}
	})
}

// An application function that claims the session while it is being notified keeps its rules.
//
// The pre-send check cannot cover this: the SMF round trip sits between it and the store, and an
// IMS app-session created in that window writes its PCC rules straight into the decision the store
// would replace. Storing anyway would drop them and strand the app-session on rules the PCF no
// longer holds.
func TestASessionClaimedWhileItIsBeingNotifiedKeepsItsRules(t *testing.T) {
	unpaced(t)

	smPolicy := &pcfContext.UeSmPolicyData{
		PolicyDecision: models.NewSmPolicyDecision(),
		AppSessions:    map[string]bool{},
	}
	wasStored := smPolicy.PolicyDecision

	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		// What HandlePostAppSessionsContext does while the SMF is answering.
		smPolicy.AddAppSession("app-1")
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	dispatchPaced([]pendingNotification{{
		smPolicyID: testNotifySession,
		smPolicy:   smPolicy,
		basedOn:    smPolicy.PolicyDecision,
		decision:   models.NewSmPolicyDecision(),
	}})

	if smPolicy.PolicyDecision != wasStored {
		t.Error("the stored decision was replaced, dropping the PCC rules the application function had just installed")
	}
}

// One failure in the middle is not a dead SMF, and the sessions after it must still be told.
func TestAnIsolatedFailureDoesNotStopTheFanOut(t *testing.T) {
	unpaced(t)

	attempts := 0
	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		attempts++
		if attempts == 2 {
			return errors.New("transient")
		}
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	pending := make([]pendingNotification, 5)
	stored := make([]*pcfContext.UeSmPolicyData, 5)
	for i := range pending {
		stored[i] = &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   stored[i],
			basedOn:    stored[i].PolicyDecision,
			decision:   models.NewSmPolicyDecision(),
		}
	}
	wasNotDelivered := stored[1].PolicyDecision

	dispatchPaced(pending)

	if attempts != 5 {
		t.Errorf("attempts = %d, want all 5: one failure is not grounds for abandoning the rest", attempts)
	}
	if stored[1].PolicyDecision != wasNotDelivered {
		t.Error("the session whose notification failed was recorded as delivered")
	}
	for _, i := range []int{0, 2, 3, 4} {
		if stored[i].PolicyDecision == nil || stored[i].PolicyDecision == pending[i].basedOn {
			t.Errorf("session %d was delivered but not recorded", i)
		}
	}
}

// Pacing means a session can wait minutes in the queue, and an application function that claims it
// meanwhile installs its PCC rules into the very decision this notification would replace. The
// AF check at recompute time is not enough on its own.
func TestASessionClaimedWhileQueuedIsNotOverwritten(t *testing.T) {
	unpaced(t)

	sent := 0
	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		sent++
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()}
	pending := []pendingNotification{{
		smPolicyID: "claimed",
		smPolicy:   smPolicy,
		basedOn:    smPolicy.PolicyDecision,
		decision:   models.NewSmPolicyDecision(),
	}}

	// The AF arrives after the session was queued and before its turn came round.
	smPolicy.AppSessions = map[string]bool{testAppSessionID: true}

	dispatchPaced(pending)

	if sent != 0 {
		t.Error("an AF-managed session was told to replace its policy; the AF's rules would go with it")
	}
}

// The same guard for the other way a queued session goes stale: something replaced its decision
// outright, so the merge this notification carries was computed from state that no longer exists.
func TestAReplacedDecisionIsNotOverwrittenByAQueuedNotification(t *testing.T) {
	unpaced(t)

	sent := 0
	original := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		sent++
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	smPolicy := &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()}
	pending := []pendingNotification{{
		smPolicyID: "replaced",
		smPolicy:   smPolicy,
		basedOn:    smPolicy.PolicyDecision,
		decision:   models.NewSmPolicyDecision(),
	}}

	replacement := models.NewSmPolicyDecision()
	smPolicy.PolicyDecision = replacement

	dispatchPaced(pending)

	if sent != 0 {
		t.Error("a notification computed from a decision that has since been replaced was sent anyway")
	}
	if smPolicy.PolicyDecision != replacement {
		t.Error("the queued notification overwrote the newer decision")
	}
}

// The configuration poll loop must not wait for the fan-out, recompute included.
//
// The poll loop is a single serial goroutine and it is how the PCF sees every configuration
// change. Recomputing a session's decision fetches its session rules from the webconsole — one
// HTTP GET per established session, five second timeout each — so doing it inline would blind the
// PCF for as long as it took, and a degraded webconsole would be both the cause and the thing that
// could no longer be polled.
func TestThePollLoopIsNotBlockedByTheFanOut(t *testing.T) {
	simplePolicy(t)
	unpaced(t)

	release := make(chan struct{})
	originalRules := polling.GetImsiSessionRules
	polling.GetImsiSessionRules = func(string, string, *models.Arp) (map[string]*models.SessionRule, error) {
		<-release
		return nil, errors.New("no imsi session rules configured")
	}
	t.Cleanup(func() { polling.GetImsiSessionRules = originalRules })

	finished := make(chan struct{})
	originalSender := sendNotification
	sendNotification = func(string, *models.SmPolicyNotification) error {
		close(finished)
		return nil
	}
	t.Cleanup(func() { sendNotification = originalSender })

	// establishedSession installs its own stub, so it has to be set up before ours takes over.
	establishedSession(t, nil, models.NewSmPolicyDecision())
	polling.GetImsiSessionRules = func(string, string, *models.Arp) (map[string]*models.SessionRule, error) {
		<-release
		return nil, errors.New("no imsi session rules configured")
	}

	returned := make(chan struct{})
	go func() {
		NotifyEstablishedSessions()
		close(returned)
	}()

	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("NotifyEstablishedSessions did not return while a recompute was in progress; the poll loop is blocked behind per-session webconsole fetches")
	}

	close(release)
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("the fan-out never delivered anything after the recompute was released")
	}

	// Let the goroutine clear the in-flight guard before the stubs are restored.
	for range 100 {
		if !inFlight.Load() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the in-flight guard was never released")
}

// Stale sessions must not abandon a fan-out that is otherwise healthy.
//
// The abandonment bound exists to stop the PCF spending a client timeout per session against an
// SMF that is not answering. A session the SMF no longer holds is a different thing entirely: it
// answers 404 immediately, costs nothing, and says nothing about the other sessions. Counting
// those toward the streak would let three stale sessions strand every healthy session behind them
// — the opposite of what the bound is for.
func TestStaleSessionsDoNotAbandonTheFanOut(t *testing.T) {
	unpaced(t)

	attempts := 0
	original := sendNotification
	sendNotification = func(uri string, _ *models.SmPolicyNotification) error {
		attempts++
		if attempts <= 3 {
			return errors.New("SMF answered 404 Not Found")
		}
		return nil
	}
	t.Cleanup(func() { sendNotification = original })

	pending := make([]pendingNotification, 6)
	stored := make([]*pcfContext.UeSmPolicyData, 6)
	for i := range pending {
		stored[i] = &pcfContext.UeSmPolicyData{PolicyDecision: models.NewSmPolicyDecision()}
		pending[i] = pendingNotification{
			smPolicyID: testNotifySession,
			smPolicy:   stored[i],
			basedOn:    stored[i].PolicyDecision,
			decision:   models.NewSmPolicyDecision(),
		}
	}

	dispatchPaced(pending)

	if attempts != 6 {
		t.Errorf("attempts = %d, want all 6: three stale sessions are not evidence that the SMF is down", attempts)
	}
	for _, i := range []int{3, 4, 5} {
		if stored[i].PolicyDecision == pending[i].basedOn {
			t.Errorf("healthy session %d was never told, because stale sessions ahead of it abandoned the fan-out", i)
		}
	}
}

// The fan-out compares each session's stored decision against a recomputed one, and
// reflect.DeepEqual walks into SessRules, PccRules, QosDecs and TraffContDecs. It walks them
// furthest for a session whose policy did *not* change, because it only stops early where it finds
// a difference — so one slice's configuration edit reads every other session's maps to the end.
//
// The application-function handlers write into those same maps from their own HTTP goroutines. A
// Go map read concurrent with a map write is a fatal runtime throw: before the lock this was
// reproducible as `concurrent map iteration and map write`, which takes the PCF down rather than
// returning a stale value.
//
// The AF-managed skip does not close it. That check happens before the comparison, so an
// application function claiming the session in between leaves the comparison walking maps it is
// writing.
func TestAfDecisionWritesDoNotRaceTheFanOut(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{testPccRuleId1: {PccRuleId: testPccRuleId1}},
			QosDecs:  map[string]*models.QosData{testQosId1: {QosId: testQosId1}},
		}
	}
	smPolicy := establishedSession(t, nil, &models.SmPolicyDecision{})

	// An unchanged session, which is what most sessions are on any one edit and what the
	// comparison walks deepest.
	pending := recomputeChangedSessions()
	if len(pending) != 1 {
		t.Fatalf("fixture: pending = %d, want 1", len(pending))
	}
	smPolicy.PolicyDecision = pending[0].decision
	if got := recomputeChangedSessions(); len(got) != 0 {
		t.Fatalf("fixture: the session should now compare equal, got %d pending", len(got))
	}

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			// What the application-function handlers do, under the lock they now take.
			smPolicy.PolicyMu.Lock()
			smPolicy.PolicyDecision.GetQosDecs()["af-added"] = models.NewQosData("af-added")
			delete(smPolicy.PolicyDecision.GetQosDecs(), "af-added")
			smPolicy.PolicyMu.Unlock()
		}
	}()

	for range 300 {
		recomputeChangedSessions()
	}
	close(stop)
	<-done
}
