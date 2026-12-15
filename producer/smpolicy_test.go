// SPDX-FileCopyrightText: 2025 Canonical Ltd.
//
// SPDX-License-Identifier: Apache-2.0
//
/*
 * SM Policy Unit Tests
 *
 */

package producer

import (
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/pcf/factory"
	"github.com/omec-project/pcf/polling"
	"github.com/omec-project/pcf/util"
)

var testSnssai = func() models.Snssai {
	snssai := models.NewSnssai(1)
	snssai.SetSd("010203")
	return *snssai
}()

var (
	testDnn  = "internet"
	testImsi = "imsi-001010123456789"
	testAmbr = models.NewAmbr("500 Mbps", "250 Mbps")
)

var testQos = func() *models.SubscribedDefaultQos {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(10)
	qos := models.NewSubscribedDefaultQos(6, *arp)
	qos.SetPriorityLevel(8)
	return qos
}()

const applicationJson = "application/json"

const (
	testPccRuleId1          = "rule1"
	testQosId1              = "qos1"
	testTcId1               = "tc1"
	testSessRuleIdInternet1 = "internet-1"
)

func TestBuildSmPolicyDecision_FoundInLocalPolicy(t *testing.T) {
	originalGetSlicePccPolicy := getSlicePccPolicy
	originalPcfConfig := factory.PcfConfig
	defer func() {
		getSlicePccPolicy = originalGetSlicePccPolicy
		factory.PcfConfig = originalPcfConfig
	}()

	getSlicePccPolicy = func(snssai models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{
				testPccRuleId1: models.NewPccRule(testPccRuleId1),
			},
			QosDecs: map[string]*models.QosData{
				testQosId1: models.NewQosData(testQosId1),
			},
			TraffContDecs: map[string]*models.TrafficControlData{
				testTcId1: models.NewTrafficControlData(testTcId1),
			},
		}
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		accept := r.Header.Get("Accept")
		if accept != applicationJson {
			t.Fail()
		}
		w.Header().Set("Content-Type", applicationJson)
		w.WriteHeader(http.StatusOK)
		retrievedSessionRules := []nfConfigApi.ImsiQos{{
			MbrUplink:        "55 Mbps",
			MbrDownlink:      "515 Mbps",
			FiveQi:           7,
			ArpPriorityLevel: 9,
		}}
		jsonData, err := json.Marshal(retrievedSessionRules)
		if err != nil {
			log.Println("Error serializing data:", err)
			t.Fail()
			return
		}
		_, err = w.Write(jsonData)
		if err != nil {
			log.Println("Error writing data:", err)
			t.Fail()
		}
	}
	server := httptest.NewServer(http.HandlerFunc(handler))
	defer server.Close()

	factory.PcfConfig = factory.Config{
		Configuration: &factory.Configuration{
			WebuiUri: server.URL,
		},
	}
	decision, problem := buildSmPolicyDecision(testImsi, testSnssai, testDnn, testAmbr, testQos)

	if problem != nil {
		t.Errorf("expected problem details to be nil, but got %+v", problem)
	}
	if decision == nil {
		t.Error("expected decision to be not nil, but got nil")
	}

	qosDecs := map[string]*models.QosData{
		testQosId1: models.NewQosData(testQosId1),
	}
	traffContDecs := map[string]*models.TrafficControlData{
		testTcId1: models.NewTrafficControlData(testTcId1),
	}
	authSessAmbr := models.NewAmbr("55 Mbps", "515 Mbps")
	authDefQos := models.NewAuthorizedDefaultQos()
	authDefQos.SetVar5qi(7)
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(9)
	arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	authDefQos.SetArp(*arp)
	sessRule := models.NewSessionRule(testSessRuleIdInternet1)
	sessRule.SetAuthSessAmbr(*authSessAmbr)
	sessRule.SetAuthDefQos(*authDefQos)

	expectedDecision := models.NewSmPolicyDecision()
	expectedDecision.SetPccRules(map[string]*models.PccRule{
		testPccRuleId1: models.NewPccRule(testPccRuleId1),
	})
	expectedDecision.SetQosDecs(qosDecs)
	expectedDecision.SetTraffContDecs(traffContDecs)
	expectedDecision.SetSessRules(map[string]*models.SessionRule{
		testSessRuleIdInternet1: sessRule,
	})
	expectedDecision.SetOfflineChOnly(false)

	if !util.CompareViaJSON(decision, expectedDecision) {
		t.Errorf("SmPolicyDecision mismatch")
		expectedJSON, err := json.MarshalIndent(expectedDecision, "", "  ")
		if err != nil {
			t.Logf("Failed to marshal expected Decision: %v", err)
		} else {
			t.Logf("Expected Decision: %s", expectedJSON)
		}
		actualJSON, err := json.MarshalIndent(decision, "", "  ")
		if err != nil {
			t.Logf("Failed to marshal actual Decision: %v", err)
		} else {
			t.Logf("Actual Decision: %s", actualJSON)
		}
		t.Logf("Expected SmPolicyDecision: %s", expectedJSON)
		t.Logf("Actual SmPolicyDecision: %s", actualJSON)
	}
}

func TestBuildSmPolicyDecision_SlicePolicyNotFound(t *testing.T) {
	originalGetSlicePccPolicy := getSlicePccPolicy
	defer func() { getSlicePccPolicy = originalGetSlicePccPolicy }()

	getSlicePccPolicy = func(snssai models.Snssai) *polling.PccPolicy {
		return nil
	}

	decision, problem := buildSmPolicyDecision(testImsi, testSnssai, testDnn, testAmbr, testQos)

	if problem == nil {
		t.Fatal("expected problem details not to be nil")
	}
	if problem.GetCause() != "USER_UNKNOWN" {
		t.Errorf("expected cause to be %s, but got %s", "USER_UNKNOWN", problem.GetCause())
	}
	if decision != nil {
		t.Errorf("expected decision to be nil, but got %+v", decision)
	}
}

func TestBuildSmPolicyDecision_SessionRulesEmpty(t *testing.T) {
	originalGetSlicePccPolicy := getSlicePccPolicy
	originalPcfConfig := factory.PcfConfig
	defer func() {
		getSlicePccPolicy = originalGetSlicePccPolicy
		factory.PcfConfig = originalPcfConfig
	}()

	getSlicePccPolicy = func(snssai models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules:      map[string]*models.PccRule{},
			QosDecs:       map[string]*models.QosData{},
			TraffContDecs: map[string]*models.TrafficControlData{},
		}
	}

	handler := func(w http.ResponseWriter, r *http.Request) {
		accept := r.Header.Get("Accept")
		if accept != applicationJson {
			t.Fail()
		}
		w.Header().Set("Content-Type", applicationJson)
		w.WriteHeader(http.StatusOK)
		retrievedSessionRules := []nfConfigApi.ImsiQos{}
		jsonData, err := json.Marshal(retrievedSessionRules)
		if err != nil {
			log.Println("Error serializing data:", err)
			t.Fail()
			return
		}
		_, err = w.Write(jsonData)
		if err != nil {
			log.Println("Error writing data:", err)
			t.Fail()
		}
	}
	server := httptest.NewServer(http.HandlerFunc(handler))
	defer server.Close()

	factory.PcfConfig = factory.Config{
		Configuration: &factory.Configuration{
			WebuiUri: server.URL,
		},
	}

	decision, problem := buildSmPolicyDecision(testImsi, testSnssai, testDnn, testAmbr, testQos)

	if problem == nil {
		t.Fatal("expected problem details not to be nil")
	}
	if problem.GetCause() != "USER_UNKNOWN" {
		t.Errorf("expected cause to be %s, but got %s", "USER_UNKNOWN", problem.GetCause())
	}
	if decision != nil {
		t.Errorf("expected decision to be nil, but got %+v", decision)
	}
}

// newFallbackAuthorizedQos builds the AuthorizedDefaultQos expected when buildDefaultSessionRule
// falls back to a given/default 5QI and ARP priority level.
// newFallbackAuthorizedQos is the authorized default QoS of a fallback session rule: the ARP has
// the given priority level and, as testQos gives none, the pre-emption values of util.DefaultArp.
func newFallbackAuthorizedQos(var5qi, priorityLevel int32) *models.AuthorizedDefaultQos {
	q := models.NewAuthorizedDefaultQos()
	q.SetVar5qi(var5qi)
	arp := util.DefaultArp()
	arp.SetPriorityLevel(priorityLevel)
	q.SetArp(*arp)
	return q
}

func TestBuildSmPolicyDecision_FallbackToDefault(t *testing.T) {
	originalGetSlicePccPolicy := getSlicePccPolicy
	originalPcfConfig := factory.PcfConfig
	defer func() {
		getSlicePccPolicy = originalGetSlicePccPolicy
		factory.PcfConfig = originalPcfConfig
	}()

	testCases := []struct {
		name         string
		inputAmbr    *models.Ambr
		inputQos     *models.SubscribedDefaultQos
		expectedQos  *models.AuthorizedDefaultQos
		expectedAmbr *models.Ambr
	}{
		{
			name:         "fallback with given QoS and ambr",
			inputAmbr:    testAmbr,
			inputQos:     testQos,
			expectedQos:  newFallbackAuthorizedQos(6, 10),
			expectedAmbr: models.NewAmbr("500 Mbps", "250 Mbps"),
		},
		{
			name:         "fallback without QoS nor ambr",
			inputAmbr:    nil,
			inputQos:     nil,
			expectedQos:  newFallbackAuthorizedQos(5, 15),
			expectedAmbr: models.NewAmbr(defaultFallbackAmbrRate, defaultFallbackAmbrRate),
		},
		{
			name:         "fallback with QoS but no ambr",
			inputAmbr:    nil,
			inputQos:     testQos,
			expectedQos:  newFallbackAuthorizedQos(6, 10),
			expectedAmbr: models.NewAmbr(defaultFallbackAmbrRate, defaultFallbackAmbrRate),
		},
		{
			name:         "fallback without QoS but with ambr",
			inputAmbr:    testAmbr,
			inputQos:     nil,
			expectedQos:  newFallbackAuthorizedQos(5, 15),
			expectedAmbr: models.NewAmbr("500 Mbps", "250 Mbps"),
		},
	}

	getSlicePccPolicy = func(snssai models.Snssai) *polling.PccPolicy {
		return &polling.PccPolicy{
			PccRules: map[string]*models.PccRule{
				testPccRuleId1: models.NewPccRule(testPccRuleId1),
			},
			QosDecs: map[string]*models.QosData{
				testQosId1: models.NewQosData(testQosId1),
			},
			TraffContDecs: map[string]*models.TrafficControlData{
				testTcId1: models.NewTrafficControlData(testTcId1),
			},
		}
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				accept := r.Header.Get("Accept")
				if accept != applicationJson {
					t.Fail()
				}
				w.Header().Set("Content-Type", applicationJson)
				w.WriteHeader(http.StatusBadRequest)
			}
			server := httptest.NewServer(http.HandlerFunc(handler))
			defer server.Close()

			factory.PcfConfig = factory.Config{
				Configuration: &factory.Configuration{
					WebuiUri: server.URL,
				},
			}

			decision, problem := buildSmPolicyDecision(testImsi, testSnssai, testDnn, tc.inputAmbr, tc.inputQos)

			if problem != nil {
				t.Errorf("expected problem details to be nil, but got %+v", problem)
			}
			if decision == nil {
				t.Error("expected decision to be not nil, but got nil")
			}

			qosDecs := map[string]*models.QosData{
				testQosId1: models.NewQosData(testQosId1),
			}
			traffContDecs := map[string]*models.TrafficControlData{
				testTcId1: models.NewTrafficControlData(testTcId1),
			}
			sessRule := models.NewSessionRule(testSessRuleIdInternet1)
			sessRule.SetAuthDefQos(*tc.expectedQos)
			sessRule.SetAuthSessAmbr(*tc.expectedAmbr)
			sessRules := map[string]*models.SessionRule{
				testSessRuleIdInternet1: sessRule,
			}

			expectedDecision := models.NewSmPolicyDecision()
			expectedDecision.SetPccRules(map[string]*models.PccRule{
				testPccRuleId1: models.NewPccRule(testPccRuleId1),
			})
			expectedDecision.SetQosDecs(qosDecs)
			expectedDecision.SetTraffContDecs(traffContDecs)
			expectedDecision.SetSessRules(sessRules)
			expectedDecision.SetOfflineChOnly(false)

			// CompareViaJSON cannot see ARP priority levels, so they are compared here.
			if rule, ok := decision.GetSessRules()[testSessRuleIdInternet1]; !ok {
				t.Errorf("no session rule %s", testSessRuleIdInternet1)
			} else {
				gotQos, wantQos := rule.GetAuthDefQos(), *tc.expectedQos
				gotArp, wantArp := gotQos.GetArp(), wantQos.GetArp()
				if !sameArp(&wantArp, &gotArp) {
					t.Errorf("authorized default QoS ARP: got %+v, want %+v", gotArp, wantArp)
				}
			}
			if !util.CompareViaJSON(decision, expectedDecision) {
				t.Errorf("SmPolicyDecision mismatch")
				expectedJSON, err := json.MarshalIndent(expectedDecision, "", "  ")
				if err != nil {
					t.Logf("Failed to marshal expected Decision: %v", err)
				} else {
					t.Logf("Expected Decision: %s", expectedJSON)
				}
				actualJSON, err := json.MarshalIndent(decision, "", "  ")
				if err != nil {
					t.Logf("Failed to marshal actual Decision: %v", err)
				} else {
					t.Logf("Actual Decision: %s", actualJSON)
				}
				t.Logf("Expected SmPolicyDecision: %s", expectedJSON)
				t.Logf("Actual SmPolicyDecision: %s", actualJSON)
			}
		})
	}
}

// TestInitSmPolicyDecisionPreservesNullableFields guards against silent loss of openapi
// Nullable* fields when the cached PccPolicy is copied into the SmPolicyDecision. The
// QoS max-bitrates (NullableString) and ARP priority (NullableInt32) must survive the
// JSON deep copy used in initSmPolicyDecisionFromPccPolicy.
func TestInitSmPolicyDecisionPreservesNullableFields(t *testing.T) {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(5)
	arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	qos := models.NewQosData(testQosId1)
	qos.SetMaxbrUl("100 Mbps")
	qos.SetMaxbrDl("200 Mbps")
	qos.SetArp(*arp)
	pccPolicy := &polling.PccPolicy{
		PccRules:      map[string]*models.PccRule{},
		QosDecs:       map[string]*models.QosData{testQosId1: qos},
		TraffContDecs: map[string]*models.TrafficControlData{},
	}

	decision := initSmPolicyDecisionFromPccPolicy(pccPolicy)

	got, ok := decision.GetQosDecs()[testQosId1]
	if !ok {
		t.Fatal("qos1 missing from decision QosDecs")
	}
	if v, _ := got.GetMaxbrUlOk(); v == nil || *v != "100 Mbps" {
		t.Errorf("MaxbrUl lost in copy: got %v, want \"100 Mbps\"", v)
	}
	if v, _ := got.GetMaxbrDlOk(); v == nil || *v != "200 Mbps" {
		t.Errorf("MaxbrDl lost in copy: got %v, want \"200 Mbps\"", v)
	}
	arp, hasArp := got.GetArpOk()
	if !hasArp {
		t.Fatal("Arp lost in copy")
	}
	if v, _ := arp.GetPriorityLevelOk(); v == nil || *v != 5 {
		t.Errorf("Arp.PriorityLevel lost in copy: got %v, want 5", v)
	}
}

func TestSessionRulesToUpdate(t *testing.T) {
	legacy := models.NewSessionRule("SessRuleId-1")
	other := models.NewSessionRule(testSessRuleIdInternet1)
	another := models.NewSessionRule("SessRuleId-other")

	tests := []struct {
		name  string
		rules map[string]*models.SessionRule
		want  []*models.SessionRule
	}{
		{"legacy key preferred", map[string]*models.SessionRule{"SessRuleId-1": legacy, testSessRuleIdInternet1: other}, []*models.SessionRule{legacy}},
		{"falls back to all rules", map[string]*models.SessionRule{testSessRuleIdInternet1: other, "SessRuleId-other": another}, []*models.SessionRule{other, another}},
		{"nil legacy entry falls back", map[string]*models.SessionRule{"SessRuleId-1": nil, testSessRuleIdInternet1: other}, []*models.SessionRule{other}},
		{"nil entries skipped", map[string]*models.SessionRule{testSessRuleIdInternet1: nil}, nil},
		{"no rules", map[string]*models.SessionRule{}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			decision := models.NewSmPolicyDecision()
			decision.SetSessRules(tt.rules)
			got := sessionRulesToUpdate(decision, 1)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d rules, want %d", len(got), len(tt.want))
			}
			// map iteration order is random, so compare as a set by identity
			gotSet := make(map[*models.SessionRule]bool, len(got))
			for _, r := range got {
				gotSet[r] = true
			}
			for _, w := range tt.want {
				if !gotSet[w] {
					t.Errorf("expected rule %q missing from result", w.GetSessRuleId())
				}
			}
		})
	}
}

// The decision carries the slice's charging data as copies: the SMF and the application function
// paths write into a session's decision, and those writes must not reach the cached policy every
// other session is built from.
func TestTheDecisionCarriesCopiesOfTheChargingData(t *testing.T) {
	chg := models.NewChargingData("1")
	chg.SetRatingGroup(10)
	chg.SetOnline(true)
	rule := models.NewPccRule("1")
	rule.SetRefChgData([]string{"1"})
	policy := &polling.PccPolicy{
		PccRules: map[string]*models.PccRule{testPccRuleId1: rule},
		ChgDecs:  map[string]*models.ChargingData{"1": chg},
	}

	decision := initSmPolicyDecisionFromPccPolicy(policy)

	got := decision.GetChgDecs()["1"]
	if got == nil {
		t.Fatalf("chgDecs = %v, want the rule's charging data", decision.GetChgDecs())
		return
	}
	if got.GetRatingGroup() != 10 || !got.GetOnline() || got.HasOffline() {
		t.Errorf("charging data = %+v, want rating group 10, online true and offline unset", got)
	}
	got.SetRatingGroup(99)
	if chg.GetRatingGroup() != 10 {
		t.Error("writing the session's charging data changed the cached policy")
	}
}

func TestADecisionWithoutChargingDataCarriesNoChgDecs(t *testing.T) {
	policy := &polling.PccPolicy{
		PccRules: map[string]*models.PccRule{testPccRuleId1: models.NewPccRule("1")},
	}

	decision := initSmPolicyDecisionFromPccPolicy(policy)

	if decision.HasChgDecs() {
		t.Errorf("chgDecs = %v, want none", decision.GetChgDecs())
	}
}
