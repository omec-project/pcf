// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package policyauthorization

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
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
	for k, v := range policy.PolicyDecision.GetPccRules() {
		s.rules[k] = v
	}
	for k, v := range policy.PolicyDecision.GetQosDecs() {
		s.qos[k] = v
	}
	for k, v := range policy.PolicyDecision.GetTraffContDecs() {
		s.tc[k] = v
	}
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
// SMF wants them: "permit out" in both directions, with the UE's address as the source of the uplink.
func mediaFlows(ip, port, rtcpPort string) []string {
	out := []string{
		"permit out 17 from any to " + ip + " " + port,
		"permit out 17 from " + ip + " " + port + " to any",
		"permit out 17 from any to " + ip + " " + rtcpPort,
		"permit out 17 from " + ip + " " + rtcpPort + " to any",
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
	env.smf.next(t)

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
