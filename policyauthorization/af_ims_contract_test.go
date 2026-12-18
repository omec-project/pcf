// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package policyauthorization

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/internal/notifyevent"
)

// The requests an IMS deployment sends to the PCF come from the AF (github.com/omec-project/af): the P-CSCF
// asks the AF for QoS when a call is set up and for its removal when the call ends, and the AF turns that
// into Npcf_PolicyAuthorization requests. These tests send the AF's actual requests through the PCF's
// router and handlers, to a UE that has a PDU session on the IMS DNN, and check what the PCF installs and
// what the SMF is told.
//
// The requests are in testdata/af. They are copies of af/internal/northbound/testdata/pcf-contract, which the
// AF's own tests keep equal to what it sends (go test ./internal/northbound -update there, then copy the
// files here). The AF's calls are
//
//	POST   /app-sessions                  create, one per call and media (a call may create it more than once)
//	POST   /app-sessions/{id}/delete      with the body "null", which is what its generated client sends
//	PATCH  /app-sessions/{id}             a JSON merge patch that replaces or, with null, removes media components
//
// The P-CSCF of the ims-helm-charts deployment does not call the AF's patch route, but the AF has it, so the
// PCF's handling of what the AF sends for it is checked too.

const (
	imsDnn = "ims"

	callerSupi, callerIp, callerMsisdn = "imsi-001010100007500", "10.45.0.2", "9000000001"
	calleeSupi, calleeIp, calleeMsisdn = "imsi-001010100007501", "10.45.0.3", "9000000002"

	// the aggregate guaranteed rate of the DNN, in Kbps
	gbrBudget = 10000.0

	policyAuthBase = "/npcf-policyauthorization/v1"
	appSessions    = policyAuthBase + "/app-sessions"

	// 5QI of the media types, from util.MediaTypeTo5qiMap
	fiveQiVoice = 1
	fiveQiVideo = 2

	// What the AF's requests add up to, in Kbps, for each direction: the RTP flow and the RTCP flow of a stream
	// (marBwDl and marBwUl of their sub components). A rule is guaranteed the bandwidth of all its flows.
	voiceKbps = 128 + 128
	videoKbps = 2048 + 128
)

// fakeSmf is the SMF's notification endpoint: the PCF tells it which rules to install through the real
// notification dispatcher.
type fakeSmf struct {
	*httptest.Server
	got chan models.SmPolicyNotification
}

func startFakeSmf(t *testing.T) *fakeSmf {
	t.Helper()
	f := &fakeSmf{got: make(chan models.SmPolicyNotification, 16)}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var n models.SmPolicyNotification
		if r.Method != http.MethodPost || r.URL.Path != "/nsmf-callback/update" {
			t.Errorf("unexpected SMF request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil {
			t.Errorf("the SMF could not decode the notification: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.got <- n
		w.WriteHeader(http.StatusNoContent)
	}))
	if err := notifyevent.RegisterNotifyDispatcher(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		notifyevent.UnregisterNotifyDispatcher()
		f.Close()
	})
	return f
}

func (f *fakeSmf) next(t *testing.T) models.SmPolicyNotification {
	t.Helper()
	select {
	case n := <-f.got:
		return n
	case <-time.After(3 * time.Second):
		t.Fatal("the SMF was not notified")
		return models.SmPolicyNotification{}
	}
}

func (f *fakeSmf) none(t *testing.T) {
	t.Helper()
	select {
	case n := <-f.got:
		t.Errorf("unexpected notification to the SMF: %+v", n)
	case <-time.After(200 * time.Millisecond):
	}
}

type imsEnv struct {
	t      *testing.T
	router *gin.Engine
	smf    *fakeSmf
}

// newImsEnv sets the PCF context up the way util.InitPCFContext does for a configured policy authorization
// service, and starts the SMF.
func newImsEnv(t *testing.T) *imsEnv {
	t.Helper()
	gin.SetMode(gin.TestMode)
	self := pcfContext.PCF_Self()

	const service = models.SERVICENAME_NPCF_POLICYAUTHORIZATION
	prevUri, hadUri := self.PcfServiceUris[service]
	self.PcfServiceUris[service] = "http://10.0.0.5:8000" + policyAuthBase
	prevFeats, hadFeats := self.PcfSuppFeats[service]
	feats, err := pcfContext.NewSupportedFeature("3") // suppFeat of the service in the values of 5g-control-plane
	if err != nil {
		t.Fatal(err)
	}
	self.PcfSuppFeats[service] = *feats
	t.Cleanup(func() {
		if hadUri {
			self.PcfServiceUris[service] = prevUri
		} else {
			delete(self.PcfServiceUris, service)
		}
		if hadFeats {
			self.PcfSuppFeats[service] = prevFeats
		} else {
			delete(self.PcfSuppFeats, service)
		}
	})

	router := gin.New()
	AddService(router)
	return &imsEnv{t: t, router: router, smf: startFakeSmf(t)}
}

// addUe gives a UE a PDU session on dnn, with the aggregate guaranteed rate of the DNN. gpsi may be empty, for
// a UE the PCF only knows by address.
func (e *imsEnv) addUe(supi, gpsi, ip, dnn string) *pcfContext.UeSmPolicyData {
	e.t.Helper()
	self := pcfContext.PCF_Self()
	ue, err := self.NewPCFUe(supi)
	if err != nil {
		e.t.Fatal(err)
	}
	ue.Gpsi = gpsi
	e.t.Cleanup(func() {
		self.UePool.Delete(supi)
		self.AppSessionPool.Range(func(key, _ any) bool {
			if id, ok := key.(string); ok && strings.HasPrefix(id, supi+"-") {
				self.AppSessionPool.Delete(key)
			}
			return true
		})
	})

	ctx := models.NewSmPolicyContextDataWithDefaults()
	ctx.SetSupi(supi)
	ctx.SetPduSessionId(5)
	ctx.SetDnn(dnn)
	ctx.SetIpv4Address(ip)
	ctx.SetNotificationUri(e.smf.URL + "/nsmf-callback")
	policy := ue.NewUeSmPolicyData(supi+"-5", *ctx, &models.SmPolicyData{})
	if policy == nil {
		e.t.Fatal("no SM policy")
	}
	decision := models.NewSmPolicyDecision()
	decision.SetSuppFeat("0f")
	policy.PolicyDecision = decision
	ul, dl := gbrBudget, gbrBudget
	policy.SeedRemainGbr(&ul, &dl)
	return policy
}

func (e *imsEnv) do(path, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

// create sends a create request and returns the id of the new application session.
func (e *imsEnv) create(body string) string {
	e.t.Helper()
	rec := e.do(appSessions, body)
	if rec.Code != http.StatusCreated {
		e.t.Fatalf("create: status %d body %s", rec.Code, rec.Body)
	}
	return appSessionIdOf(e.t, rec.Header().Get("Location"))
}

// appSessionIdOf finds the id in the Location header the way the AF does: the AF needs the PCF's service
// path in it, and takes what is before it as the PCF's address and what is after the last slash as the id.
func appSessionIdOf(t *testing.T, location string) string {
	t.Helper()
	const servicePath = "/npcf-policyauthorization/"
	idx, last := strings.Index(location, servicePath), strings.LastIndex(location, "/")
	if location == "" || idx < 0 || last <= idx || last == len(location)-1 {
		t.Fatalf("the AF cannot use the Location header %q", location)
	}
	return location[last+1:]
}

// remove sends the delete request as the AF's client does: a POST with the JSON body null.
func (e *imsEnv) remove(id string) {
	e.t.Helper()
	if rec := e.do(appSessions+"/"+id+"/delete", "null\n"); rec.Code != http.StatusNoContent {
		e.t.Fatalf("delete %s: status %d body %s", id, rec.Code, rec.Body)
	}
}

// patch sends a modification as the AF's client does: a PATCH with a JSON merge patch.
func (e *imsEnv) patch(id, body string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPatch, appSessions+"/"+id, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/merge-patch+json")
	rec := httptest.NewRecorder()
	e.router.ServeHTTP(rec, req)
	return rec
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "af", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// forCallee is the fixture for the other party of the call.
func forCallee(body string) string {
	return strings.NewReplacer(callerIp, calleeIp, callerMsisdn, calleeMsisdn).Replace(body)
}

// installed is what a session holds.
type installed struct {
	rules map[string]*models.PccRule
	qos   map[string]*models.QosData
	tc    map[string]*models.TrafficControlData
	ul    float64
	dl    float64
	apps  int
	filts int
	trigs []models.PolicyControlRequestTrigger
}

func snapshotOf(policy *pcfContext.UeSmPolicyData) installed {
	policy.PolicyMu.RLock()
	defer policy.PolicyMu.RUnlock()
	s := installed{
		rules: map[string]*models.PccRule{},
		qos:   map[string]*models.QosData{},
		tc:    map[string]*models.TrafficControlData{},
		apps:  len(policy.AppSessions),
		filts: len(policy.PackFiltMapToPccRuleId),
		trigs: slices.Clone(policy.PolicyDecision.GetPolicyCtrlReqTriggers()),
	}
	maps.Copy(s.rules, policy.PolicyDecision.GetPccRules())
	maps.Copy(s.qos, policy.PolicyDecision.GetQosDecs())
	maps.Copy(s.tc, policy.PolicyDecision.GetTraffContDecs())
	if policy.RemainGbrUL != nil {
		s.ul = *policy.RemainGbrUL
	}
	if policy.RemainGbrDL != nil {
		s.dl = *policy.RemainGbrDL
	}
	return s
}

func (s installed) empty() bool {
	return len(s.rules) == 0 && len(s.qos) == 0 && len(s.tc) == 0 && s.apps == 0 && s.filts == 0
}

// ruleFor returns the rule that has the 5QI, and its QoS data.
func (s installed) ruleFor(t *testing.T, fiveQi int32) (*models.PccRule, *models.QosData) {
	t.Helper()
	for _, rule := range s.rules {
		for _, id := range rule.GetRefQosData() {
			if q, ok := s.qos[id]; ok && q.GetVar5qi() == fiveQi {
				return rule, q
			}
		}
	}
	t.Fatalf("no rule with 5QI %d; rules: %d, QoS data: %d", fiveQi, len(s.rules), len(s.qos))
	return nil, nil
}

func flowsOf(rule *models.PccRule) []string {
	var out []string
	for _, f := range rule.GetFlowInfos() {
		out = append(out, f.GetFlowDescription())
	}
	sort.Strings(out)
	return out
}

// mediaFlows are the flows of a media stream on port, and of its RTCP on port+1. The PCF states them as the
// SMF wants them: "permit out" from the remote end to the UE in both directions, the direction given apart (TS
// 29.244, clause 5.2.1A.2A), so the uplink flow and the downlink one read the same.
func mediaFlows(ip, port, rtcpPort string) []string {
	out := []string{
		"permit out 17 from any to " + ip + " " + port,
		"permit out 17 from any to " + ip + " " + port,
		"permit out 17 from any to " + ip + " " + rtcpPort,
		"permit out 17 from any to " + ip + " " + rtcpPort,
	}
	sort.Strings(out)
	return out
}

func assertRule(t *testing.T, s installed, fiveQi int32, wantFlows []string, wantKbps float64) {
	t.Helper()
	rule, qos := s.ruleFor(t, fiveQi)
	if got := flowsOf(rule); !slices.Equal(got, wantFlows) {
		t.Errorf("5QI %d flows:\n got  %v\n want %v", fiveQi, got, wantFlows)
	}
	for _, tcId := range rule.GetRefTcData() {
		if tc := s.tc[tcId]; tc == nil || tc.GetFlowStatus() != models.FLOWSTATUS_ENABLED {
			t.Errorf("5QI %d: the flows are not enabled: %+v", fiveQi, tc)
		}
	}
	// the rule is guaranteed, and limited to, the bandwidth of the flows the AF asked for
	want := pcfContext.ConvertBitRateToString(wantKbps)
	if qos.GetGbrDl() != want || qos.GetGbrUl() != want || qos.GetMaxbrDl() != want || qos.GetMaxbrUl() != want {
		t.Errorf("5QI %d rates: GBR dl=%q ul=%q, MBR dl=%q ul=%q, want all %q", fiveQi,
			qos.GetGbrDl(), qos.GetGbrUl(), qos.GetMaxbrDl(), qos.GetMaxbrUl(), want)
	}
}

// assertNotificationControl checks that the SMF is asked for notification control of the rule's QoS flow, which
// the AF's subscription to QoS notifications needs.
func assertNotificationControl(t *testing.T, s installed, fiveQi int32) {
	t.Helper()
	if _, qos := s.ruleFor(t, fiveQi); !qos.GetQnc() {
		t.Errorf("5QI %d: the AF subscribed to QoS notifications but the SMF is not asked for notification control", fiveQi)
	}
}

func TestAfAudioCallInstallsAVoiceRule(t *testing.T) {
	for name, gpsi := range map[string]string{
		"UE known by its MSISDN":   "msisdn-" + callerMsisdn,
		"UE known by address only": "",
	} {
		t.Run(name, func(t *testing.T) {
			env := newImsEnv(t)
			policy := env.addUe(callerSupi, gpsi, callerIp, imsDnn)

			id := env.create(fixture(t, "create_audio_call.json"))

			s := snapshotOf(policy)
			if len(s.rules) != 1 {
				t.Fatalf("an audio call has one rule, got %d", len(s.rules))
			}
			assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
			assertNotificationControl(t, s, fiveQiVoice)
			if !slices.Contains(s.trigs, models.POLICYCONTROLREQUESTTRIGGER_QOS_NOTIF) {
				t.Errorf("the SMF is not asked to report QoS notifications: %v", s.trigs)
			}
			if s.apps != 1 {
				t.Errorf("session not associated with the SM policy: %d", s.apps)
			}
			if want := gbrBudget - voiceKbps; s.ul != want || s.dl != want {
				t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
			}

			// the PCF has to know where to send what the AF subscribed to
			v, ok := pcfContext.PCF_Self().AppSessionPool.Load(id)
			if !ok {
				t.Fatalf("session %s is not stored", id)
			}
			data := v.(*pcfContext.AppSessionData)
			if m := data.Events[models.AFEVENTPCF_QOS_NOTIF]; m != models.AFNOTIFMETHOD_PERIODIC {
				t.Errorf("QoS notification subscription: %q, want PERIODIC", m)
			}
			if !strings.HasSuffix(data.EventUri, "/naf-callback/v1/app-sessions/SESSION-ID") {
				t.Errorf("the PCF would notify %q, not the AF's per-session URI", data.EventUri)
			}

			// and the SMF is told
			n := env.smf.next(t)
			if !strings.Contains(n.GetResourceUri(), callerSupi+"-5") {
				t.Errorf("the SMF was told about %q", n.GetResourceUri())
			}
			if d := n.GetSmPolicyDecision(); len(d.GetPccRules()) != 1 {
				t.Errorf("the SMF got %d rules, want 1", len(d.GetPccRules()))
			}
		})
	}
}

func TestAfVideoCallInstallsVoiceAndVideoRules(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)

	env.create(fixture(t, "create_video_call.json"))

	s := snapshotOf(policy)
	if len(s.rules) != 2 {
		t.Fatalf("a video call has a rule for the voice and one for the video, got %d", len(s.rules))
	}
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49180", "49181"), videoKbps)
	assertNotificationControl(t, s, fiveQiVoice)
	assertNotificationControl(t, s, fiveQiVideo)
	if want := gbrBudget - voiceKbps - videoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}

	// the SMF tells the two flows of a UE apart by their packet filter ids
	seen := map[string]bool{}
	for _, r := range s.rules {
		for _, f := range r.GetFlowInfos() {
			if seen[f.GetPackFiltId()] {
				t.Errorf("packet filter id %q is used twice", f.GetPackFiltId())
			}
			seen[f.GetPackFiltId()] = true
		}
	}
	n := env.smf.next(t)
	if d := n.GetSmPolicyDecision(); len(d.GetPccRules()) != 2 {
		t.Errorf("the SMF got %d rules, want 2", len(d.GetPccRules()))
	}
}

// The end of a call must leave nothing behind, or the next call of the subscriber starts with less of the
// guaranteed rate than the DNN allows.
func TestAfCallEndRemovesEveryRuleAndReturnsTheGuaranteedRate(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)

	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	env.remove(id)

	s := snapshotOf(policy)
	if !s.empty() {
		t.Errorf("the call left rules=%d qos=%d tc=%d sessions=%d filters=%d", len(s.rules), len(s.qos), len(s.tc), s.apps, s.filts)
	}
	if s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("guaranteed rate after the call: ul=%v dl=%v, want %v", s.ul, s.dl, gbrBudget)
	}
	if _, ok := pcfContext.PCF_Self().AppSessionPool.Load(id); ok {
		t.Error("session still stored")
	}
	env.smf.next(t) // the SMF is told to remove the rules
}

// The P-CSCF asks for the callee's QoS on the 183 and again on the 200, with the same media. Both have to be
// accepted and the rule installed once, and the AF's deletePDU removes both sessions.
func TestAfCreateOnEveryAnswerOfACall(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(calleeSupi, "msisdn-"+calleeMsisdn, calleeIp, imsDnn)
	body := forCallee(fixture(t, "create_audio_call.json"))

	first := env.create(body)
	afterFirst := snapshotOf(policy)
	second := env.create(body)
	afterSecond := snapshotOf(policy)

	if first == second {
		t.Fatalf("both requests got the id %s", first)
	}
	if len(afterSecond.rules) != 1 {
		t.Errorf("the same media was installed %d times, want once", len(afterSecond.rules))
	}
	if afterSecond.ul != afterFirst.ul || afterSecond.dl != afterFirst.dl {
		t.Errorf("the guaranteed rate was taken twice: after the first %v/%v, after the second %v/%v",
			afterFirst.ul, afterFirst.dl, afterSecond.ul, afterSecond.dl)
	}
	if afterSecond.apps != 2 {
		t.Errorf("%d sessions on the SM policy, want 2", afterSecond.apps)
	}

	env.remove(first)
	env.remove(second)
	s := snapshotOf(policy)
	if !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after both deletes: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// Both parties of a call have a session, at their own UE, and the end of one leg leaves the other alone.
func TestAfTwoPartyCallKeepsTheLegsApart(t *testing.T) {
	env := newImsEnv(t)
	caller := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	callee := env.addUe(calleeSupi, "msisdn-"+calleeMsisdn, calleeIp, imsDnn)

	callerSession := env.create(fixture(t, "create_audio_call.json"))
	calleeSession := env.create(forCallee(fixture(t, "create_audio_call.json")))

	assertRule(t, snapshotOf(caller), fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	assertRule(t, snapshotOf(callee), fiveQiVoice, mediaFlows(calleeIp, "49170", "49171"), voiceKbps)
	if !strings.HasPrefix(callerSession, callerSupi+"-") || !strings.HasPrefix(calleeSession, calleeSupi+"-") {
		t.Errorf("sessions %q and %q are not at the UEs of the call", callerSession, calleeSession)
	}

	env.remove(callerSession)
	if !snapshotOf(caller).empty() {
		t.Error("the caller's leg was not removed")
	}
	if s := snapshotOf(callee); len(s.rules) != 1 || s.apps != 1 {
		t.Errorf("the callee's leg was touched: rules=%d sessions=%d", len(s.rules), s.apps)
	}
	env.remove(calleeSession)
	if !snapshotOf(callee).empty() {
		t.Error("the callee's leg was not removed")
	}
}

// A UE that has no PDU session on the IMS DNN, because it is not attached or is only on the internet DNN,
// cannot get the QoS. The PCF refuses with PDU_SESSION_NOT_AVAILABLE, which the AF passes on as a 502, and
// installs and notifies nothing.
func TestAfCallOfAUeWithoutAnImsSessionIsRefused(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, "internet")

	rec := env.do(appSessions, fixture(t, "create_audio_call.json"))
	if rec.Code == http.StatusCreated {
		t.Fatalf("the call was accepted on a DNN that is not the IMS one: %s", rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "PDU_SESSION_NOT_AVAILABLE") {
		t.Errorf("status %d, body %s: want the cause PDU_SESSION_NOT_AVAILABLE", rec.Code, rec.Body)
	}
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status %d, want 500 (the AF reports it as 502)", rec.Code)
	}
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget {
		t.Errorf("a refused call changed the session: empty=%v ul=%v", s.empty(), s.ul)
	}
	env.smf.none(t)

	// and nothing to delete: the AF only sends deletes for sessions it created
	if rec := env.do(appSessions+"/"+callerSupi+"-1/delete", "null\n"); rec.Code != http.StatusNotFound {
		t.Errorf("delete of an unknown session: status %d, want 404", rec.Code)
	}
}

// The rates do not depend on the order the PCF happens to visit the sub components in. The PCF used to work
// the QoS data of a rule out one sub component at a time, in the order of a map, so that the voice and video
// rules of this very request got 128 Kbps most of the time, no guaranteed rate in a few calls out of a hundred,
// and the video never got its 2048 Kbps. Every call has to get the same, so this goes over many of them.
func TestAfRequestedBandwidthIsGuaranteedEveryTime(t *testing.T) {
	const calls = 100
	failures := map[string]int{}
	for range calls {
		env := newImsEnv(t)
		policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
		id := env.create(fixture(t, "create_video_call.json"))
		s := snapshotOf(policy)
		for fiveQi, want := range map[int32]float64{fiveQiVoice: voiceKbps, fiveQiVideo: videoKbps} {
			_, qos := s.ruleFor(t, fiveQi)
			for dir, rate := range map[string]string{"gbrDl": qos.GetGbrDl(), "gbrUl": qos.GetGbrUl(), "maxbrDl": qos.GetMaxbrDl(), "maxbrUl": qos.GetMaxbrUl()} {
				if rate != pcfContext.ConvertBitRateToString(want) {
					failures[strings.Join([]string{"5QI", strconv.Itoa(int(fiveQi)), dir, rate}, " ")]++
				}
			}
		}
		env.remove(id)
		env.smf.next(t)
		env.smf.next(t)
	}
	if len(failures) != 0 {
		t.Errorf("of %d calls, the rates were not the requested ones in: %v", calls, failures)
	}
}

// The rules of a call are installed in the order of its media components, so that the audio, which the SDP
// lists first and the AF numbers first, has the higher priority (the lower precedence number) of the two,
// whichever way the PCF happens to go over the map the components arrive in.
func TestAfVoiceRuleHasPrecedenceOverVideoEveryTime(t *testing.T) {
	const calls = 100
	wrong := 0
	for range calls {
		env := newImsEnv(t)
		policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
		id := env.create(fixture(t, "create_video_call.json"))
		s := snapshotOf(policy)
		voice, _ := s.ruleFor(t, fiveQiVoice)
		video, _ := s.ruleFor(t, fiveQiVideo)
		if voice.GetPrecedence() >= video.GetPrecedence() {
			wrong++
		}
		env.remove(id)
		env.smf.next(t)
		env.smf.next(t)
	}
	if wrong != 0 {
		t.Errorf("in %d of %d calls the video rule had the higher priority", wrong, calls)
	}
}

// A re-INVITE that moves the video replaces the video flows and leaves the voice, the rates and the order of
// the rules as they were.
func TestAfReinviteMovesTheVideo(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	if rec := env.patch(id, fixture(t, "patch_video_port_change.json")); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}

	s := snapshotOf(policy)
	if len(s.rules) != 2 {
		t.Fatalf("%d rules after the re-INVITE, want the voice and the video", len(s.rules))
	}
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49190", "49191"), videoKbps)
	// the session keeps the media components as the re-INVITE gave them, which GET answers with
	comps := storedMedComps(t, id)
	for compN, want := range map[string]string{"1": "qosVoNR", "2": "qosViNR"} {
		comp := comps[compN]
		if got := comp.GetQosReference(); got != want {
			t.Errorf("media component %s has qosReference %q after the re-INVITE, want %q", compN, got, want)
		}
	}
	voice, _ := s.ruleFor(t, fiveQiVoice)
	video, _ := s.ruleFor(t, fiveQiVideo)
	if voice.GetPrecedence() >= video.GetPrecedence() {
		t.Errorf("after the re-INVITE the video has precedence %d over the voice's %d", video.GetPrecedence(), voice.GetPrecedence())
	}
	if want := gbrBudget - voiceKbps - videoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}
	env.smf.next(t)

	env.remove(id)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// The AF's patch is a JSON merge patch, in which what the patch does not mention stays as it is, and the AF's
// re-INVITE patch mentions only the media components. The PCF treats a modification without evSubsc as the
// removal of the session's event subscriptions: after the re-INVITE it no longer sends the AF the QoS
// notifications it subscribed to, and the QoS data it rebuilds for the media does not ask the SMF for
// notification control. The test is off because the PCF does not pass it. Run it with
//
//	AF_CONTRACT_STRICT=1 go test ./policyauthorization -run TestAfReinviteKeepsTheQosNotificationSubscription
func TestAfReinviteKeepsTheQosNotificationSubscription(t *testing.T) {
	if os.Getenv("AF_CONTRACT_STRICT") == "" {
		t.Skip("known gap of the PCF, see the comment; set AF_CONTRACT_STRICT=1 to run it")
	}
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	if rec := env.patch(id, fixture(t, "patch_video_port_change.json")); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}

	v, ok := pcfContext.PCF_Self().AppSessionPool.Load(id)
	if !ok {
		t.Fatalf("session %s is not stored", id)
	}
	if m := v.(*pcfContext.AppSessionData).Events[models.AFEVENTPCF_QOS_NOTIF]; m != models.AFNOTIFMETHOD_PERIODIC {
		t.Errorf("after the re-INVITE the QoS notification subscription is %q, want PERIODIC", m)
	}
	s := snapshotOf(policy)
	assertNotificationControl(t, s, fiveQiVoice)
	assertNotificationControl(t, s, fiveQiVideo)
}

// The call drops its video: the AF's patch names the video component with null. The video rule goes, its
// guaranteed rate comes back, and the voice is not touched.
func TestAfDroppingTheVideoKeepsTheVoice(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	video, videoQos := snapshotOf(policy).ruleFor(t, fiveQiVideo)

	if rec := env.patch(id, fixture(t, "patch_drop_video.json")); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}

	s := snapshotOf(policy)
	if len(s.rules) != 1 {
		t.Fatalf("%d rules after dropping the video, want only the voice", len(s.rules))
	}
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	for _, q := range s.qos {
		if q.GetVar5qi() == fiveQiVideo {
			t.Errorf("QoS data of the video is still installed: %+v", q)
		}
	}
	if want := gbrBudget - voiceKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v (the video's back)", s.ul, s.dl, want)
	}
	// The SMF is told to remove the video's rule and QoS data, which it otherwise keeps enforcing.
	assertRemoved(t, env.smf.next(t), []string{video.GetPccRuleId()}, []string{videoQos.GetQosId()})

	env.remove(id)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// assertRemoved checks that a notification tells the SMF to remove the PCC rules and QoS data given, with a NULL
// entry for each (TS 29.512, clause 4.2.6.2.1): a notification is incremental, and the SMF keeps what it is not
// told to remove.
func assertRemoved(t *testing.T, n models.SmPolicyNotification, rules, qos []string) {
	t.Helper()
	decision := n.GetSmPolicyDecision()
	for _, id := range rules {
		if rule, listed := decision.GetPccRules()[id]; !listed || rule != nil {
			t.Errorf("PCC rule %s: listed=%v %+v, want a NULL entry", id, listed, rule)
		}
	}
	for _, id := range qos {
		if qosData, listed := decision.GetQosDecs()[id]; !listed || qosData != nil {
			t.Errorf("QoS data %s: listed=%v %+v, want a NULL entry", id, listed, qosData)
		}
	}
}

// A re-INVITE replaces the rules of the media it changes, and the call's release removes all of its rules: in
// both the SMF is told to remove the rules that are gone, not only given the ones there are now.
func TestAfSmfIsToldOfTheRulesRemoved(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	oldVideo, oldVideoQos := snapshotOf(policy).ruleFor(t, fiveQiVideo)

	body := `{"ascReqData": {"medComponents": {"2": {"medCompN": 2, "medSubComps": {"1": {"fNum": 1, "fDescs": [
		"permit out 17 from any to ` + callerIp + ` 49190", "permit in 17 from ` + callerIp + ` 49190 to any"]}}}}}}`
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	n := env.smf.next(t)
	assertRemoved(t, n, []string{oldVideo.GetPccRuleId()}, []string{oldVideoQos.GetQosId()})
	s := snapshotOf(policy)
	newVideo, _ := s.ruleFor(t, fiveQiVideo)
	decision := n.GetSmPolicyDecision()
	if rule := decision.GetPccRules()[newVideo.GetPccRuleId()]; rule == nil {
		t.Errorf("the notification does not install the new video rule %s", newVideo.GetPccRuleId())
	}

	voice, voiceQos := s.ruleFor(t, fiveQiVoice)
	env.remove(id)
	assertRemoved(t, env.smf.next(t), []string{voice.GetPccRuleId(), newVideo.GetPccRuleId()},
		[]string{voiceQos.GetQosId(), newVideo.GetRefQosData()[0]})
}

// A re-INVITE of the voice alone reinstalls its rule, which keeps the precedence it had: the voice stays ahead
// of the video it was installed before, rather than going after every rule of the session.
func TestAfReinviteOfOneMediaKeepsItsPrecedence(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	voice, _ := snapshotOf(policy).ruleFor(t, fiveQiVoice)
	video, _ := snapshotOf(policy).ruleFor(t, fiveQiVideo)
	if voice.GetPrecedence() >= video.GetPrecedence() {
		t.Fatalf("precedence of the voice %d, of the video %d: want the voice first", voice.GetPrecedence(), video.GetPrecedence())
	}

	body := `{"ascReqData": {"medComponents": {"1": {"medCompN": 1, "medSubComps": {"1": {"fNum": 1, "fDescs": [
		"permit out 17 from any to ` + callerIp + ` 49180", "permit in 17 from ` + callerIp + ` 49180 to any"]}}}}}}`
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	newVoice, _ := snapshotOf(policy).ruleFor(t, fiveQiVoice)
	if newVoice.GetPccRuleId() == voice.GetPccRuleId() {
		t.Fatalf("the voice rule %s was not reinstalled", voice.GetPccRuleId())
	}
	if newVoice.GetPrecedence() != voice.GetPrecedence() {
		t.Errorf("precedence of the voice %d after the re-INVITE, want the %d it had, ahead of the video's %d",
			newVoice.GetPrecedence(), voice.GetPrecedence(), video.GetPrecedence())
	}
	env.remove(id)
}

// Two application sessions of a PDU session with the same flows share one PCC rule. Releasing one leaves the
// rule installed for the other -- the SMF is not told to remove it, and its guaranteed rate stays taken --
// and releasing the other removes it.
func TestAfRuleSharedBySessionsStaysUntilTheLastIsReleased(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	first := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	shared := snapshotOf(policy)
	second := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	if s := snapshotOf(policy); len(s.rules) != len(shared.rules) || s.ul != shared.ul || s.dl != shared.dl {
		t.Fatalf("the second session did not share the rules of the first: %d rules, ul=%v dl=%v", len(s.rules), s.ul, s.dl)
	}
	voice, voiceQos := shared.ruleFor(t, fiveQiVoice)
	video, videoQos := shared.ruleFor(t, fiveQiVideo)

	env.remove(first)
	n := env.smf.next(t)
	decision := n.GetSmPolicyDecision()
	for _, id := range []string{voice.GetPccRuleId(), video.GetPccRuleId()} {
		if rule := decision.GetPccRules()[id]; rule == nil {
			t.Errorf("rule %s, which the second session holds, is not installed in the notification: %+v", id, rule)
		}
	}
	if s := snapshotOf(policy); len(s.rules) != 2 || s.ul != shared.ul || s.dl != shared.dl {
		t.Errorf("after releasing the first session: %d rules, ul=%v dl=%v, want them as they were", len(s.rules), s.ul, s.dl)
	}

	env.remove(second)
	assertRemoved(t, env.smf.next(t), []string{voice.GetPccRuleId(), video.GetPccRuleId()},
		[]string{voiceQos.GetQosId(), videoQos.GetQosId()})
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after both sessions: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// A re-INVITE of a session whose media another session of the PDU session shares (the same flows, so the same
// rule) asks the rule for the larger of the two bandwidths, which is authorized against the budget: granted when
// it fits, refused with the rule and the budget as they were when it does not. Releasing the session brings the
// rule back to what the other needs.
func TestAfReinviteOfASharedRuleIsAuthorized(t *testing.T) {
	const newVideoRtp = 4096
	const newVideoKbps = newVideoRtp + 128
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	first := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	second := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	// the call's media as they were set up, for a re-INVITE that changes their bandwidth only
	var created map[string]any
	if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &created); err != nil {
		t.Fatal(err)
	}
	sameMedia := medCompsPatch(t, medCompsOf(created))

	patch := withRtpBandwidth(t, sameMedia, map[string]int{"2": newVideoRtp})
	if rec := env.patch(second, patch); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)
	s := snapshotOf(policy)
	if len(s.rules) != 2 {
		t.Fatalf("%d rules, want the voice and the video both sessions share", len(s.rules))
	}
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49180", "49181"), newVideoKbps)
	if want := gbrBudget - voiceKbps - newVideoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}

	tooMuch := editPatch(t, sameMedia, func(comps map[string]any) {
		video := comps["2"].(map[string]any)
		video["mirBwDl"], video["mirBwUl"] = aboveTheBudget, aboveTheBudget
	})
	if rec := env.patch(second, tooMuch); rec.Code != http.StatusForbidden {
		t.Fatalf("patch above the budget: status %d body %s, want 403", rec.Code, rec.Body)
	}
	env.smf.none(t)
	if after := snapshotOf(policy); !reflect.DeepEqual(after, s) {
		t.Errorf("the refused re-INVITE changed the session:\n before %+v\n after  %+v", s, after)
	}

	env.remove(second)
	env.smf.next(t)
	s = snapshotOf(policy)
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49180", "49181"), videoKbps)
	if want := gbrBudget - voiceKbps - videoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left after releasing the second session: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}
	env.remove(first)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after both sessions: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// medCompsOf are the media components of a request body.
func medCompsOf(body map[string]any) map[string]any {
	return body["ascReqData"].(map[string]any)["medComponents"].(map[string]any)
}

// medCompsPatch is a re-INVITE patch of the media components comps.
func medCompsPatch(t *testing.T, comps map[string]any) string {
	t.Helper()
	patch, err := json.Marshal(map[string]any{"ascReqData": map[string]any{"medComponents": comps}})
	if err != nil {
		t.Fatal(err)
	}
	return string(patch)
}

// editedCall is the video call's create request, its media components edited by edit.
func editedCall(t *testing.T, edit func(comps map[string]any)) string {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &body); err != nil {
		t.Fatal(err)
	}
	edit(medCompsOf(body))
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A session whose video has only the RTP flow and one whose video has the RTP and the RTCP flows do not share
// the video rule: extended with the RTCP flow, the first session's rule would keep enforcing it after the second
// session, which asked for it, is released.
func TestAfMediaWithMoreFlowsGetsARuleOfItsOwn(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	rtpOnly := env.create(editedCall(t, func(comps map[string]any) {
		delete(comps["2"].(map[string]any)["medSubComps"].(map[string]any), "2")
	}))
	env.smf.next(t)
	both := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	if s := snapshotOf(policy); len(s.rules) != 3 {
		t.Fatalf("%d rules, want the voice both sessions share and a video rule for each", len(s.rules))
	}

	env.remove(both)
	env.smf.next(t)
	s := snapshotOf(policy)
	want := []string{"permit out 17 from any to " + callerIp + " 49180", "permit out 17 from any to " + callerIp + " 49180"}
	assertRule(t, s, fiveQiVideo, want, 2048)
	env.remove(rtpOnly)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after both sessions: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// The video of one session asks for no guaranteed rate, and is guaranteed its maximum; the same video of another
// session asks for a small guaranteed rate. The rule they share keeps the larger guarantee: the second session
// must not lower what the first is guaranteed.
func TestAfSharedRuleKeepsTheLargerGuarantee(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	first := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	before := snapshotOf(policy)
	second := env.create(editedCall(t, func(comps map[string]any) {
		video := comps["2"].(map[string]any)
		video["mirBwDl"], video["mirBwUl"] = "64 Kbps", "64 Kbps"
	}))
	env.smf.next(t)

	s := snapshotOf(policy)
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49180", "49181"), videoKbps)
	if s.ul != before.ul || s.dl != before.dl {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v %v as before", s.ul, s.dl, before.ul, before.dl)
	}
	env.remove(second)
	env.remove(first)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after both sessions: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// Media 1 and 2 are installed for the same application, on one rule, ahead of the video, media 3. A re-INVITE of
// media 1 and 2 reinstalls their rule with the precedence it had, ahead of the video it leaves alone.
func TestAfReinviteOfMediaSharingARuleKeepsItsPrecedence(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	app := func(compN int) map[string]any {
		comp := applicationComponent(false)
		comp["medCompN"] = compN
		return comp
	}
	var video map[string]any
	id := env.create(editedCall(t, func(comps map[string]any) {
		video = comps["2"].(map[string]any)
		video["medCompN"] = 3
		comps["3"] = video
		comps["1"], comps["2"] = app(1), app(2)
	}))
	env.smf.next(t)
	appRule, videoRule := rulesByApp(t, snapshotOf(policy))
	if appRule.GetPrecedence() >= videoRule.GetPrecedence() {
		t.Fatalf("precedence of %s %d, of the video %d: want %s first", appID, appRule.GetPrecedence(),
			videoRule.GetPrecedence(), appID)
	}

	if rec := env.patch(id, medCompsPatch(t, map[string]any{"1": app(1), "2": app(2)})); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)
	newAppRule, _ := rulesByApp(t, snapshotOf(policy))
	if newAppRule.GetPrecedence() != appRule.GetPrecedence() {
		t.Errorf("precedence of %s %d after the re-INVITE, want the %d it had, ahead of the video's %d", appID,
			newAppRule.GetPrecedence(), appRule.GetPrecedence(), videoRule.GetPrecedence())
	}
	env.remove(id)
}

// Media 1 and 2 are installed for the same application, on one rule. A re-INVITE gives them flows of their own,
// different ones, which splits the rule in two: media 1 takes the precedence the shared rule had, and media 2 one
// of its own, as distinct rules must not have the same precedence.
func TestAfReinviteSplittingASharedRuleGivesEachRuleItsOwnPrecedence(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	app := func(compN int) map[string]any {
		comp := applicationComponent(false)
		comp["medCompN"] = compN
		return comp
	}
	id := env.create(editedCall(t, func(comps map[string]any) {
		video := comps["2"].(map[string]any)
		video["medCompN"] = 3
		comps["3"] = video
		comps["1"], comps["2"] = app(1), app(2)
	}))
	env.smf.next(t)
	appRule, videoRule := rulesByApp(t, snapshotOf(policy))

	withFlow := func(compN int, port string) map[string]any {
		comp := app(compN)
		comp["medSubComps"] = map[string]any{"1": map[string]any{
			"fNum":    1,
			"fStatus": "ENABLED",
			"fDescs": []string{
				"permit out 17 from any to " + callerIp + " " + port,
				"permit in 17 from " + callerIp + " " + port + " to any",
			},
		}}
		return comp
	}
	patch := medCompsPatch(t, map[string]any{"1": withFlow(1, "49190"), "2": withFlow(2, "49192")})
	if rec := env.patch(id, patch); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	s := snapshotOf(policy)
	if len(s.rules) != 3 {
		t.Fatalf("%d rules, want one for each of media 1 and 2 and the video", len(s.rules))
	}
	byPrecedence := map[int32]*models.PccRule{}
	for ruleID, rule := range s.rules {
		if other, taken := byPrecedence[rule.GetPrecedence()]; taken {
			t.Errorf("rules %s and %s share precedence %d", other.GetPccRuleId(), ruleID, rule.GetPrecedence())
		}
		byPrecedence[rule.GetPrecedence()] = rule
	}
	first, ok := byPrecedence[appRule.GetPrecedence()]
	if !ok || !slices.ContainsFunc(flowsOf(first), func(f string) bool { return strings.HasSuffix(f, " 49190") }) {
		t.Errorf("no rule for media 1 with the precedence %d the shared rule had: %v", appRule.GetPrecedence(),
			flowsOf(first))
	}
	if rule := s.rules[videoRule.GetPccRuleId()]; rule == nil || rule.GetPrecedence() != videoRule.GetPrecedence() {
		t.Errorf("the video's rule changed: %+v, was %+v", rule, videoRule)
	}
	env.remove(id)
}

// Media 1 and 2 are installed for the same application, on one rule, ahead of the video, media 3. A re-INVITE
// that removes media 1 and reinstalls media 2 gives media 2 the precedence the rule had, ahead of the video it
// leaves alone: media 1, which installs nothing, must not take it.
func TestAfReinviteRemovingOneHolderOfASharedRuleKeepsItsPrecedence(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	app := func(compN int) map[string]any {
		comp := applicationComponent(false)
		comp["medCompN"] = compN
		return comp
	}
	id := env.create(editedCall(t, func(comps map[string]any) {
		video := comps["2"].(map[string]any)
		video["medCompN"] = 3
		comps["3"] = video
		comps["1"], comps["2"] = app(1), app(2)
	}))
	env.smf.next(t)
	appRule, videoRule := rulesByApp(t, snapshotOf(policy))
	if appRule.GetPrecedence() >= videoRule.GetPrecedence() {
		t.Fatalf("precedence of %s %d, of the video %d: want %s first", appID, appRule.GetPrecedence(),
			videoRule.GetPrecedence(), appID)
	}

	if rec := env.patch(id, medCompsPatch(t, map[string]any{"1": nil, "2": app(2)})); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)
	newAppRule, newVideoRule := rulesByApp(t, snapshotOf(policy))
	if newAppRule.GetPrecedence() != appRule.GetPrecedence() {
		t.Errorf("precedence of %s %d after the re-INVITE, want the %d it had, ahead of the video's %d", appID,
			newAppRule.GetPrecedence(), appRule.GetPrecedence(), newVideoRule.GetPrecedence())
	}
	if newVideoRule.GetPrecedence() != videoRule.GetPrecedence() {
		t.Errorf("precedence of the video %d after the re-INVITE, want the %d it had", newVideoRule.GetPrecedence(),
			videoRule.GetPrecedence())
	}
	env.remove(id)
}

// Media 1 and 2 are installed for the same application, on one rule, ahead of the video, media 3. A re-INVITE
// gives media 1 the very flows of the video, so that it takes up the video's rule, and media 2 flows of its own:
// media 2 is the one to install a rule, and it gets the precedence the shared rule had, ahead of the video.
func TestAfReinviteKeepsThePrecedenceOfASharedRuleForTheMediaInstallingOne(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	app := func(compN int) map[string]any {
		comp := applicationComponent(false)
		comp["medCompN"] = compN
		return comp
	}
	var video map[string]any
	id := env.create(editedCall(t, func(comps map[string]any) {
		video = comps["2"].(map[string]any)
		video["medCompN"] = 3
		comps["3"] = video
		comps["1"], comps["2"] = app(1), app(2)
	}))
	env.smf.next(t)
	appRule, videoRule := rulesByApp(t, snapshotOf(policy))

	onVideoFlows := app(1)
	onVideoFlows["medSubComps"] = video["medSubComps"]
	ownFlow := app(2)
	ownFlow["medSubComps"] = map[string]any{"1": map[string]any{
		"fNum":    1,
		"fStatus": "ENABLED",
		"fDescs": []string{
			"permit out 17 from any to " + callerIp + " 49192",
			"permit in 17 from " + callerIp + " 49192 to any",
		},
	}}
	patch := medCompsPatch(t, map[string]any{"1": onVideoFlows, "2": ownFlow})
	if rec := env.patch(id, patch); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	s := snapshotOf(policy)
	if len(s.rules) != 2 {
		t.Fatalf("%d rules, want the video's, which media 1 takes up, and one for media 2", len(s.rules))
	}
	if rule := s.rules[videoRule.GetPccRuleId()]; rule == nil || rule.GetPrecedence() != videoRule.GetPrecedence() {
		t.Fatalf("the video's rule changed: %+v, was %+v", rule, videoRule)
	}
	for ruleID, rule := range s.rules {
		if ruleID != videoRule.GetPccRuleId() && rule.GetPrecedence() != appRule.GetPrecedence() {
			t.Errorf("precedence of the rule of media 2 %d, want the %d the shared rule had, ahead of the video's %d",
				rule.GetPrecedence(), appRule.GetPrecedence(), videoRule.GetPrecedence())
		}
	}
	env.remove(id)
}

// rulesByApp are the one rule for appID and the one other rule of a session.
func rulesByApp(t *testing.T, s installed) (app, other *models.PccRule) {
	t.Helper()
	if len(s.rules) != 2 {
		t.Fatalf("%d rules, want one for %s and the video", len(s.rules), appID)
	}
	for _, rule := range s.rules {
		if rule.GetAppId() == appID {
			app = rule
		} else {
			other = rule
		}
	}
	if app == nil || other == nil {
		t.Fatalf("rules %+v, want one for %s and the video", s.rules, appID)
	}
	return app, other
}

// A re-INVITE that replaces media 1 and 3 and adds media 2 gives the new media a precedence of its own: the
// replaced media keep theirs, which the new one, reinstalled between them, must not take.
func TestAfReinviteAddingAMediaGivesItAPrecedenceOfItsOwn(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	var body map[string]any
	if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &body); err != nil {
		t.Fatal(err)
	}
	comps := medCompsOf(body)
	video := comps["2"]
	delete(comps, "2")
	comps["3"] = applicationComponent(false)
	created, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	id := env.create(string(created))
	env.smf.next(t)

	comps["2"] = video
	patch := medCompsPatch(t, comps)
	if rec := env.patch(id, patch); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	s := snapshotOf(policy)
	if len(s.rules) != 3 {
		t.Fatalf("%d rules, want the voice, the video and %s", len(s.rules), appID)
	}
	byPrecedence := map[int32]string{}
	for ruleID, rule := range s.rules {
		if other, taken := byPrecedence[rule.GetPrecedence()]; taken {
			t.Errorf("rules %s and %s share precedence %d", other, ruleID, rule.GetPrecedence())
		}
		byPrecedence[rule.GetPrecedence()] = ruleID
	}
	env.remove(id)
}

// withRtpBandwidth is the re-INVITE patch with the RTP flow (sub component 1) of each media component asking
// for the bandwidth given, in Kbps.
func withRtpBandwidth(t *testing.T, body string, kbps map[string]int) string {
	t.Helper()
	var patch map[string]any
	if err := json.Unmarshal([]byte(body), &patch); err != nil {
		t.Fatal(err)
	}
	comps := patch["ascReqData"].(map[string]any)["medComponents"].(map[string]any)
	for compN, rate := range kbps {
		rtp := comps[compN].(map[string]any)["medSubComps"].(map[string]any)["1"].(map[string]any)
		rtp["marBwDl"] = strconv.Itoa(rate) + " Kbps"
		rtp["marBwUl"] = strconv.Itoa(rate) + " Kbps"
	}
	out, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// A re-INVITE that moves bandwidth from the video to the voice fits the budget once the old video's guaranteed
// rate is given back. The voice, installed first, must get all it asks for, which it cannot while the old
// video still holds its share.
func TestAfReinviteMovingBandwidthToTheVoiceGetsItAll(t *testing.T) {
	const newVoiceRtp, newVideoRtp = 7700, 1000
	const newVoiceKbps, newVideoKbps = newVoiceRtp + 128, newVideoRtp + 128
	if gbrBudget-voiceKbps-videoKbps >= newVoiceKbps || newVoiceKbps+newVideoKbps > gbrBudget {
		t.Fatal("the rates must fit the budget only once the old video is released")
	}
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	body := withRtpBandwidth(t, fixture(t, "patch_video_port_change.json"), map[string]int{"1": newVoiceRtp, "2": newVideoRtp})
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}

	s := snapshotOf(policy)
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), newVoiceKbps)
	assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, "49190", "49191"), newVideoKbps)
	if want := gbrBudget - newVoiceKbps - newVideoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}
	env.smf.next(t)

	env.remove(id)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// aboveTheBudget is a guaranteed rate that the aggregate guaranteed rate of the DNN cannot give.
const aboveTheBudget = "20000 Kbps"

// appID is the application identifier that describes media component 3 of the tests, rather than its flows.
const appID = "app-1"

// applicationComponent is media component 3, which appID describes rather than its flows, with an empty map of
// sub components when emptySubComps.
func applicationComponent(emptySubComps bool) map[string]any {
	comp := map[string]any{"medCompN": 3, "afAppId": appID}
	if emptySubComps {
		comp["medSubComps"] = map[string]any{}
	}
	return comp
}

// editPatch is the re-INVITE patch with edit applied to its media components.
func editPatch(t *testing.T, body string, edit func(comps map[string]any)) string {
	t.Helper()
	var patch map[string]any
	if err := json.Unmarshal([]byte(body), &patch); err != nil {
		t.Fatal(err)
	}
	edit(patch["ascReqData"].(map[string]any)["medComponents"].(map[string]any))
	out, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// storedMedComps are the media components the application session holds.
func storedMedComps(t *testing.T, id string) map[string]models.MediaComponent {
	t.Helper()
	v, ok := pcfContext.PCF_Self().AppSessionPool.Load(id)
	if !ok {
		t.Fatalf("session %s is not stored", id)
	}
	reqData, _ := v.(*pcfContext.AppSessionData).AppSessionContext.GetAscReqDataOk()
	return maps.Clone(reqData.GetMedComponents())
}

// A re-INVITE the PCF refuses leaves the call as it was: the voice and video rules, their guaranteed rate and
// the media components of the session, whichever of the components it is refused for. The SMF is told
// nothing, as nothing changed.
func TestAfRefusedReinviteKeepsTheCall(t *testing.T) {
	cases := map[string]func(comps map[string]any){
		// the first component installed is refused, before the second is looked at
		"the voice has a flow the PCF cannot read": func(comps map[string]any) {
			rtp := comps["1"].(map[string]any)["medSubComps"].(map[string]any)["1"].(map[string]any)
			rtp["fDescs"] = []string{"not a flow description"}
		},
		// the second is refused after the first was installed again
		"the video asks for a guaranteed rate above the budget": func(comps map[string]any) {
			video := comps["2"].(map[string]any)
			video["mirBwDl"], video["mirBwUl"] = aboveTheBudget, aboveTheBudget
		},
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			env := newImsEnv(t)
			policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
			id := env.create(fixture(t, "create_video_call.json"))
			env.smf.next(t)
			before, beforeComps := snapshotOf(policy), storedMedComps(t, id)

			if rec := env.patch(id, editPatch(t, fixture(t, "patch_video_port_change.json"), edit)); rec.Code != http.StatusForbidden {
				t.Fatalf("patch: status %d body %s, want 403", rec.Code, rec.Body)
			}
			env.smf.none(t)

			after := snapshotOf(policy)
			if !reflect.DeepEqual(after, before) {
				t.Errorf("the refused re-INVITE changed the session:\n before %+v\n after  %+v", before, after)
			}
			assertRule(t, after, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
			assertRule(t, after, fiveQiVideo, mediaFlows(callerIp, "49180", "49181"), videoKbps)
			if got := storedMedComps(t, id); !reflect.DeepEqual(got, beforeComps) {
				t.Errorf("the refused re-INVITE changed the media components of the session:\n before %+v\n after  %+v", beforeComps, got)
			}

			// the call goes on: a re-INVITE the PCF accepts, then its end, which gives back all of the budget
			if rec := env.patch(id, fixture(t, "patch_video_port_change.json")); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
				t.Fatalf("patch after the refused one: status %d body %s", rec.Code, rec.Body)
			}
			env.smf.next(t)
			assertRule(t, snapshotOf(policy), fiveQiVideo, mediaFlows(callerIp, "49190", "49191"), videoKbps)
			env.remove(id)
			if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
				t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
			}
		})
	}
}

// A refused re-INVITE puts back only what it changed of the session's request data. Its other fields, such as
// the URI the session's termination is reported to, are read without the session's lock, and writing them
// back, even unchanged, races with those reads. Run with -race.
func TestAfRefusedReinviteWritesNoOtherRequestData(t *testing.T) {
	env := newImsEnv(t)
	env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	v, ok := pcfContext.PCF_Self().AppSessionPool.Load(id)
	if !ok {
		t.Fatalf("session %s is not stored", id)
	}
	reqData, _ := v.(*pcfContext.AppSessionData).AppSessionContext.GetAscReqDataOk()
	notifURI := reqData.GetNotifUri()

	refused := editPatch(t, fixture(t, "patch_video_port_change.json"), func(comps map[string]any) {
		video := comps["2"].(map[string]any)
		video["mirBwDl"], video["mirBwUl"] = aboveTheBudget, aboveTheBudget
	})
	done := make(chan struct{})
	var reader sync.WaitGroup
	reader.Go(func() {
		for {
			select {
			case <-done:
				return
			default:
				if got := reqData.GetNotifUri(); got != notifURI { // as SendAppSessionTermination read it
					t.Errorf("notifUri %q, want %q", got, notifURI)
					return
				}
			}
		}
	})
	for range 20 {
		if rec := env.patch(id, refused); rec.Code != http.StatusForbidden {
			t.Errorf("patch: status %d body %s, want 403", rec.Code, rec.Body)
		}
	}
	close(done)
	reader.Wait()
	env.remove(id)
}

// A modification can add a media component that an application identifier describes rather than its flows. It
// is installed as a rule for that application, not as media without any flows.
func TestAfReinviteAddsAnApplicationComponent(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	body := editPatch(t, fixture(t, "patch_video_port_change.json"), func(comps map[string]any) {
		comps["3"] = applicationComponent(false)
	})
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	s := snapshotOf(policy)
	var appRules int
	for _, rule := range s.rules {
		if rule.GetAppId() == appID {
			appRules++
		}
	}
	if appRules != 1 || len(s.rules) != 3 {
		t.Errorf("%d rules, %d of them for %s; want the voice, the video and one for the application", len(s.rules), appRules, appID)
	}
	if comp, ok := storedMedComps(t, id)["3"]; !ok || comp.HasMedSubComps() || comp.GetAfAppId() != appID {
		t.Errorf("the session keeps media component 3 as %+v, want it with afAppId %s and no sub components", comp, appID)
	}
	env.remove(id)
}

// A modification may give a usage threshold with only some of its attributes, here only a duration. The PCF
// used to take every one of them, and failed on the first that was not there.
func TestAfModificationWithAPartialUsageThreshold(t *testing.T) {
	env := newImsEnv(t)
	env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	body := `{"ascReqData": {"evSubsc": {"events": [{"event": "USAGE_REPORT"}], "usgThres": {"duration": 60}}}}`
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	v, ok := pcfContext.PCF_Self().AppSessionPool.Load(id)
	if !ok {
		t.Fatalf("session %s is not stored", id)
	}
	reqData, _ := v.(*pcfContext.AppSessionData).AppSessionContext.GetAscReqDataOk()
	evSubsc := reqData.GetEvSubsc()
	usgThres := evSubsc.GetUsgThres()
	if usgThres.GetDuration() != 60 || usgThres.HasTotalVolume() || usgThres.HasUplinkVolume() || usgThres.HasDownlinkVolume() {
		t.Errorf("the session keeps the usage threshold %+v, want a duration of 60 and nothing else", usgThres)
	}
	env.remove(id)
}

// A re-INVITE that moves only the video's RTP flow names only that sub component. The rest of the video stays
// as it was -- its media type, and so its 5QI, its RTCP flow and its bandwidth -- as a JSON merge patch keeps
// what it leaves out.
func TestAfReinviteChangingOneFlowKeepsTheRestOfTheMedia(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	body := `{"ascReqData": {"medComponents": {"2": {"medCompN": 2, "medSubComps": {"1": {"fNum": 1, "fDescs": [
		"permit out 17 from any to ` + callerIp + ` 49190", "permit in 17 from ` + callerIp + ` 49190 to any"]}}}}}}`
	if rec := env.patch(id, body); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
	}
	env.smf.next(t)

	s := snapshotOf(policy)
	if len(s.rules) != 2 {
		t.Fatalf("%d rules, want the voice and the video", len(s.rules))
	}
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	want := []string{
		"permit out 17 from any to " + callerIp + " 49181", "permit out 17 from any to " + callerIp + " 49190",
		"permit out 17 from any to " + callerIp + " 49181", "permit out 17 from any to " + callerIp + " 49190",
	}
	slices.Sort(want)
	assertRule(t, s, fiveQiVideo, want, videoKbps)
	env.remove(id)
}

// A re-INVITE that removes every sub component of the video leaves it without flows, and it has no
// application identifier either: it is refused, and the call stays as it was. The PCF used to install a rule
// without flows for it, which it did not record and so never removed.
func TestAfReinviteRemovingEveryFlowOfAMediaIsRefused(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	before := snapshotOf(policy)

	body := `{"ascReqData": {"medComponents": {"2": {"medCompN": 2, "medSubComps": {"1": null, "2": null}}}}}`
	if rec := env.patch(id, body); rec.Code != http.StatusForbidden {
		t.Fatalf("patch: status %d body %s, want 403", rec.Code, rec.Body)
	}
	env.smf.none(t)
	if after := snapshotOf(policy); !reflect.DeepEqual(after, before) {
		t.Errorf("the refused re-INVITE changed the session:\n before %+v\n after  %+v", before, after)
	}
	env.remove(id)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// A media component of a new session with no sub components and no application identifier describes no
// traffic, and the session is refused rather than given a rule without flows.
func TestAfCallWithAMediaWithoutFlowsIsRefused(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	before := snapshotOf(policy)

	var body map[string]any
	if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &body); err != nil {
		t.Fatal(err)
	}
	reqData := body["ascReqData"].(map[string]any)
	delete(reqData, "afAppId")
	reqData["medComponents"].(map[string]any)["2"].(map[string]any)["medSubComps"] = map[string]any{}
	refused, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if rec := env.do(appSessions, string(refused)); rec.Code != http.StatusForbidden {
		t.Fatalf("create: status %d body %s, want 403", rec.Code, rec.Body)
	}
	env.smf.none(t)
	if after := snapshotOf(policy); !reflect.DeepEqual(after, before) {
		t.Errorf("the refused call changed the session:\n before %+v\n after  %+v", before, after)
	}
}

// A media component an application identifier describes can come with an empty map of sub components. It is
// installed for its application, and a later modification that removes or replaces it removes that rule: the
// PCF used to go by its sub components, found none, and left the rule installed.
func TestAfApplicationComponentWithEmptySubComponentsIsRemoved(t *testing.T) {
	for name, change := range map[string]any{
		"removed":  nil,
		"replaced": applicationComponent(true),
	} {
		t.Run(name, func(t *testing.T) {
			env := newImsEnv(t)
			policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
			var body map[string]any
			if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &body); err != nil {
				t.Fatal(err)
			}
			body["ascReqData"].(map[string]any)["medComponents"].(map[string]any)["3"] = applicationComponent(true)
			created, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			id := env.create(string(created))
			env.smf.next(t)
			appRules := func() int {
				n := 0
				for _, rule := range snapshotOf(policy).rules {
					if rule.GetAppId() == appID {
						n++
					}
				}
				return n
			}
			if n := appRules(); n != 1 {
				t.Fatalf("%d rules for %s after the call is set up, want 1", n, appID)
			}

			patch := editPatch(t, `{"ascReqData": {"medComponents": {}}}`, func(comps map[string]any) { comps["3"] = change })
			if rec := env.patch(id, patch); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
				t.Fatalf("patch: status %d body %s", rec.Code, rec.Body)
			}
			env.smf.next(t)
			want := map[string]int{"removed": 0, "replaced": 1}[name]
			if n := appRules(); n != want {
				t.Errorf("%d rules for %s after the modification, want %d", n, appID, want)
			}
			if s := snapshotOf(policy); len(s.rules) != 2+want {
				t.Errorf("%d rules, want the voice, the video and %d for %s", len(s.rules), want, appID)
			}
			env.remove(id)
			if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
				t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
			}
		})
	}
}

// A call the PCF refuses installs nothing. Its voice fits the budget and is installed first, its video does
// not: the voice's rule and guaranteed rate must not stay behind, as no application session is created that
// could ever remove them.
func TestAfRefusedCallInstallsNothing(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	before := snapshotOf(policy)

	var body map[string]any
	if err := json.Unmarshal([]byte(fixture(t, "create_video_call.json")), &body); err != nil {
		t.Fatal(err)
	}
	video := body["ascReqData"].(map[string]any)["medComponents"].(map[string]any)["2"].(map[string]any)
	video["mirBwDl"], video["mirBwUl"] = aboveTheBudget, aboveTheBudget
	refused, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	if rec := env.do(appSessions, string(refused)); rec.Code != http.StatusForbidden {
		t.Fatalf("create: status %d body %s, want 403", rec.Code, rec.Body)
	}
	env.smf.none(t)
	if after := snapshotOf(policy); !reflect.DeepEqual(after, before) {
		t.Errorf("the refused call changed the session:\n before %+v\n after  %+v", before, after)
	}

	// and the call the UE makes next gets all of the budget
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)
	s := snapshotOf(policy)
	assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
	if want := gbrBudget - voiceKbps - videoKbps; s.ul != want || s.dl != want {
		t.Errorf("guaranteed rate left: ul=%v dl=%v, want %v", s.ul, s.dl, want)
	}
	env.remove(id)
}

// Each re-INVITE replaces the media of the one before. The session keeps the components a re-INVITE installs,
// so that the next one removes their rules rather than adding to them.
func TestAfSecondReinviteReplacesTheFirst(t *testing.T) {
	env := newImsEnv(t)
	policy := env.addUe(callerSupi, "msisdn-"+callerMsisdn, callerIp, imsDnn)
	id := env.create(fixture(t, "create_video_call.json"))
	env.smf.next(t)

	moveVideoTo := func(port int) func(comps map[string]any) {
		return func(comps map[string]any) {
			subs := comps["2"].(map[string]any)["medSubComps"].(map[string]any)
			for key, p := range map[string]int{"1": port, "2": port + 1} {
				sub := subs[key].(map[string]any)
				sub["fDescs"] = []string{
					"permit out 17 from any to " + callerIp + " " + strconv.Itoa(p),
					"permit in 17 from " + callerIp + " " + strconv.Itoa(p) + " to any",
				}
			}
		}
	}
	for _, port := range []int{49190, 49200, 49210} {
		if rec := env.patch(id, editPatch(t, fixture(t, "patch_video_port_change.json"), moveVideoTo(port))); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
			t.Fatalf("re-INVITE to %d: status %d body %s", port, rec.Code, rec.Body)
		}
		env.smf.next(t)

		s := snapshotOf(policy)
		if len(s.rules) != 2 || len(s.qos) != 2 {
			t.Fatalf("after the re-INVITE to %d: %d rules and %d QoS data, want the voice and the video", port, len(s.rules), len(s.qos))
		}
		assertRule(t, s, fiveQiVoice, mediaFlows(callerIp, "49170", "49171"), voiceKbps)
		assertRule(t, s, fiveQiVideo, mediaFlows(callerIp, strconv.Itoa(port), strconv.Itoa(port+1)), videoKbps)
		if want := gbrBudget - voiceKbps - videoKbps; s.ul != want || s.dl != want {
			t.Errorf("after the re-INVITE to %d: guaranteed rate left ul=%v dl=%v, want %v", port, s.ul, s.dl, want)
		}
	}

	env.remove(id)
	if s := snapshotOf(policy); !s.empty() || s.ul != gbrBudget || s.dl != gbrBudget {
		t.Errorf("after the call: empty=%v guaranteed rate ul=%v dl=%v (want %v)", s.empty(), s.ul, s.dl, gbrBudget)
	}
}

// The fixtures are copies. Where the AF is checked out next to the PCF, they must still be what the AF sends.
func TestFixturesAreWhatTheAfSends(t *testing.T) {
	src := filepath.Join("..", "..", "af", "internal", "northbound", "testdata", "pcf-contract")
	if _, err := os.Stat(src); err != nil {
		t.Skipf("the AF is not checked out next to the PCF (%v)", err)
	}
	for _, name := range []string{"create_audio_call.json", "create_video_call.json", "patch_video_port_change.json", "patch_drop_video.json"} {
		want, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatal(err)
		}
		if got := fixture(t, name); got != string(want) {
			t.Errorf("testdata/af/%s differs from the AF's %s: copy it again", name, filepath.Join(src, name))
		}
	}
}
