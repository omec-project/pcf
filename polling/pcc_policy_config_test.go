// SPDX-FileCopyrightText: 2025 Canonical Ltd.
//
// SPDX-License-Identifier: Apache-2.0
//
/*
 * PCC Policy construction Unit Tests
 *
 */
package polling

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/idgenerator"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// pccPoliciesForDebug converts SnssaiKey map keys to strings so the map can be JSON-marshaled for logging.
func pccPoliciesForDebug(policies map[SnssaiKey]*PccPolicy) map[string]*PccPolicy {
	debugMap := make(map[string]*PccPolicy, len(policies))
	for key, policy := range policies {
		debugMap[fmt.Sprintf("%+v", key)] = policy
	}
	return debugMap
}

const (
	testPccRuleId1 = "rule1"
	testQosId1     = "qos1"
	testTcId1      = "tc1"
)

func TestGetSlicePccPolicy_Found(t *testing.T) {
	originalPccPolicies := pccPolicies
	defer func() { pccPolicies = originalPccPolicies }()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)
	snssai := models.Snssai{Sst: 1, Sd: new("010203")}

	testPolicy := &PccPolicy{
		PccRules: map[string]*models.PccRule{
			testPccRuleId1: {PccRuleId: testPccRuleId1},
		},
		QosDecs: map[string]*models.QosData{
			testQosId1: {QosId: testQosId1},
		},
		TraffContDecs: map[string]*models.TrafficControlData{
			testTcId1: {TcId: testTcId1},
		},
	}

	pccPolicies[SnssaiToKey(snssai)] = testPolicy

	result := GetSlicePccPolicy(snssai)
	if !reflect.DeepEqual(testPolicy, result) {
		t.Errorf("expected %+v config, received %+v", testPolicy, result)
	}
}

func TestGetSlicePccPolicy_NotFound(t *testing.T) {
	originalPccPolicies := pccPolicies
	defer func() { pccPolicies = originalPccPolicies }()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)
	snssai := models.Snssai{Sst: 2, Sd: new("040506")}

	result := GetSlicePccPolicy(snssai)

	if result != nil {
		t.Errorf("expected nil when policy not found, got %+v", result)
	}
}

func TestUpdatePolicyControl_EmptyInputClearsPolicies(t *testing.T) {
	originalPccPolicies := pccPolicies

	defer func() { pccPolicies = originalPccPolicies }()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)

	snssai := models.Snssai{Sst: 1, Sd: new("010203")}
	pccPolicies[SnssaiToKey(snssai)] = &PccPolicy{}

	updatePccPolicy([]nfConfigApi.PolicyControl{})

	if len(pccPolicies) != 0 {
		t.Errorf("expected pccPolicies to be empty, got %d entries", len(pccPolicies))
	}
}

func TestUpdatePolicyControl_CreatesPolicies(t *testing.T) {
	originalCreate := createPccPolicies
	originalPccPolicies := pccPolicies
	defer func() {
		createPccPolicies = originalCreate
		pccPolicies = originalPccPolicies
	}()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)
	createPccPolicies = func(idGenerator *idgenerator.IDGenerator, pc nfConfigApi.PolicyControl) {
		snssai := models.Snssai{Sst: 1, Sd: new("abc123")}
		pccPolicies[SnssaiToKey(snssai)] = &PccPolicy{}
	}

	updatePccPolicy([]nfConfigApi.PolicyControl{{}})

	if len(pccPolicies) != 1 {
		t.Errorf("expected 1 entry in pccPolicies, got %d", len(pccPolicies))
	}
}

func TestCreatePccPolicies_OnePolicyControlElement(t *testing.T) {
	originalPccPolicies := pccPolicies
	defer func() { pccPolicies = originalPccPolicies }()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)

	testCases := []struct {
		name               string
		initialPccPolicies map[SnssaiKey]*PccPolicy
	}{
		{
			name:               "empty initial pcc policies",
			initialPccPolicies: map[SnssaiKey]*PccPolicy{},
		},
		{
			name: "not empty initial pcc policies",
			initialPccPolicies: map[SnssaiKey]*PccPolicy{
				{Sst: 1, Sd: "22"}: {
					PccRules: map[string]*models.PccRule{
						testPccRuleId1: {PccRuleId: testPccRuleId1},
					},
					QosDecs: map[string]*models.QosData{
						testQosId1: {QosId: testQosId1},
					},
					TraffContDecs: map[string]*models.TrafficControlData{
						testTcId1: {TcId: testTcId1},
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			input := nfConfigApi.PolicyControl{
				Snssai: nfConfigApi.Snssai{
					Sst: 1,
					Sd:  new("112233"),
				},
				PccRules: []nfConfigApi.PccRule{
					{
						RuleId:     testPccRuleId1,
						Precedence: 255,
						Qos: nfConfigApi.PccQos{
							FiveQi:  9,
							MaxBrUl: new("500Mbps"),
							MaxBrDl: new("1Gbps"),
							Arp: nfConfigApi.Arp{
								PriorityLevel: 5,
								PreemptCap:    nfConfigApi.PREEMPTCAP_MAY_PREEMPT,
								PreemptVuln:   nfConfigApi.PREEMPTVULN_PREEMPTABLE,
							},
						},
						Flows: []nfConfigApi.PccFlow{
							{
								Description: "permit out ip from any to any",
								Direction:   nfConfigApi.DIRECTION_BIDIRECTIONAL,
								Status:      nfConfigApi.STATUS_ENABLED,
							},
						},
					},
				},
			}
			idGenerator := idgenerator.NewGenerator(1, math.MaxInt64)
			createPccPolicies(idGenerator, input)

			snssai := models.Snssai{Sst: 1, Sd: new("112233")}
			flowInformation := models.NewFlowInformation()
			flowInformation.SetFlowDescription("permit out ip from any to any")
			flowInformation.SetPackFiltId("2")
			flowInformation.SetFlowDirection(models.FLOWDIRECTIONRM_BIDIRECTIONAL)
			pccRule := models.NewPccRule("1")
			pccRule.SetPrecedence(255)
			pccRule.SetRefQosData([]string{"1"})
			pccRule.SetRefTcData([]string{"2"})
			pccRule.SetFlowInfos([]models.FlowInformation{*flowInformation})
			arp := models.NewArpWithDefaults()
			arp.SetPriorityLevel(5)
			arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
			arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
			qosData := models.NewQosData("1")
			qosData.SetVar5qi(9)
			qosData.SetMaxbrUl("500Mbps")
			qosData.SetMaxbrDl("1Gbps")
			qosData.SetArp(*arp)
			trafficControlData := models.NewTrafficControlData("2")
			trafficControlData.SetFlowStatus(models.FLOWSTATUS_ENABLED)

			expectedPccPolicies := map[SnssaiKey]*PccPolicy{
				SnssaiToKey(snssai): {
					PccRules:      map[string]*models.PccRule{testPccRuleId1: pccRule},
					QosDecs:       map[string]*models.QosData{"1": qosData},
					TraffContDecs: map[string]*models.TrafficControlData{"2": trafficControlData},
				},
			}

			if !reflect.DeepEqual(pccPolicies, expectedPccPolicies) {
				t.Errorf("expected %+v got %+v", expectedPccPolicies, pccPolicies)
			}
		})
	}
}

func TestCreatePccPolicies_MultiplePolicyControlElement(t *testing.T) {
	originalPccPolicies := pccPolicies
	defer func() {
		pccPolicies = originalPccPolicies
	}()
	pccPolicies = make(map[SnssaiKey]*PccPolicy)

	input := []nfConfigApi.PolicyControl{
		{
			Snssai: nfConfigApi.Snssai{Sst: 1, Sd: new("112233")},
			PccRules: []nfConfigApi.PccRule{
				{
					RuleId:     "rule55",
					Precedence: 10,
					Qos: nfConfigApi.PccQos{
						FiveQi:  5,
						MaxBrUl: new("200Mbps"),
						MaxBrDl: new("300Mbps"),
						Arp: nfConfigApi.Arp{
							PriorityLevel: 88,
							PreemptCap:    nfConfigApi.PREEMPTCAP_NOT_PREEMPT,
							PreemptVuln:   nfConfigApi.PREEMPTVULN_NOT_PREEMPTABLE,
						},
					},
					Flows: []nfConfigApi.PccFlow{
						{
							Description: "flow-A1",
							Direction:   nfConfigApi.DIRECTION_UPLINK,
							Status:      nfConfigApi.STATUS_ENABLED,
						},
						{
							Description: "permit out ip from any to assigned",
							Direction:   nfConfigApi.DIRECTION_DOWNLINK,
							Status:      nfConfigApi.STATUS_DISABLED,
						},
					},
				},
			},
		},
		{
			Snssai: nfConfigApi.Snssai{Sst: 2, Sd: new("445566")},
			PccRules: []nfConfigApi.PccRule{
				{
					RuleId:     "rule2",
					Precedence: 20,
					Qos: nfConfigApi.PccQos{
						FiveQi: 7,
						Arp: nfConfigApi.Arp{
							PriorityLevel: 3,
							PreemptCap:    nfConfigApi.PREEMPTCAP_MAY_PREEMPT,
							PreemptVuln:   nfConfigApi.PREEMPTVULN_PREEMPTABLE,
						},
					},
					Flows: []nfConfigApi.PccFlow{
						{
							Description: "flow-B1",
							Direction:   nfConfigApi.DIRECTION_BIDIRECTIONAL,
							Status:      nfConfigApi.STATUS_ENABLED_DOWNLINK,
						},
					},
				},
			},
		},
	}

	updatePccPolicy(input)

	if len(pccPolicies) != 2 {
		t.Errorf("expected two pcc policies, got %d", len(pccPolicies))
	}

	snssai1 := models.Snssai{Sst: 1, Sd: new("112233")}
	snssai2 := models.Snssai{Sst: 2, Sd: new("445566")}

	flowInfoA1 := models.NewFlowInformation()
	flowInfoA1.SetFlowDescription("flow-A1")
	flowInfoA1.SetPackFiltId("2")
	flowInfoA1.SetFlowDirection(models.FLOWDIRECTIONRM_UPLINK)
	flowInfoAssigned := models.NewFlowInformation()
	flowInfoAssigned.SetFlowDescription("permit out ip from any to assigned")
	flowInfoAssigned.SetPackFiltId("3")
	flowInfoAssigned.SetFlowDirection(models.FLOWDIRECTIONRM_DOWNLINK)

	pccRule55 := models.NewPccRule("1")
	pccRule55.SetPrecedence(10)
	pccRule55.SetRefQosData([]string{"1"})
	pccRule55.SetRefTcData([]string{"2", "3"})
	pccRule55.SetFlowInfos([]models.FlowInformation{*flowInfoA1, *flowInfoAssigned})

	arp1 := models.NewArpWithDefaults()
	arp1.SetPriorityLevel(88)
	arp1.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	arp1.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	qosData1 := models.NewQosData("1")
	qosData1.SetDefQosFlowIndication(true)
	qosData1.SetVar5qi(5)
	qosData1.SetMaxbrUl("200Mbps")
	qosData1.SetMaxbrDl("300Mbps")
	qosData1.SetArp(*arp1)

	tcData2 := models.NewTrafficControlData("2")
	tcData2.SetFlowStatus(models.FLOWSTATUS_ENABLED)
	tcData3 := models.NewTrafficControlData("3")
	tcData3.SetFlowStatus(models.FLOWSTATUS_DISABLED)

	flowInfoB1 := models.NewFlowInformation()
	flowInfoB1.SetFlowDescription("flow-B1")
	flowInfoB1.SetPackFiltId("5")
	flowInfoB1.SetFlowDirection(models.FLOWDIRECTIONRM_BIDIRECTIONAL)

	pccRule2 := models.NewPccRule("4")
	pccRule2.SetPrecedence(20)
	pccRule2.SetRefQosData([]string{"4"})
	pccRule2.SetRefTcData([]string{"5"})
	pccRule2.SetFlowInfos([]models.FlowInformation{*flowInfoB1})

	arp4 := models.NewArpWithDefaults()
	arp4.SetPriorityLevel(3)
	arp4.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
	arp4.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	qosData4 := models.NewQosData("4")
	qosData4.SetVar5qi(7)
	qosData4.SetArp(*arp4)

	tcData5 := models.NewTrafficControlData("5")
	tcData5.SetFlowStatus(models.FLOWSTATUS_ENABLED_DOWNLINK)

	expectedPccPolicies := map[SnssaiKey]*PccPolicy{
		SnssaiToKey(snssai1): {
			PccRules:      map[string]*models.PccRule{"rule55": pccRule55},
			QosDecs:       map[string]*models.QosData{"1": qosData1},
			TraffContDecs: map[string]*models.TrafficControlData{"2": tcData2, "3": tcData3},
		},
		SnssaiToKey(snssai2): {
			PccRules:      map[string]*models.PccRule{"rule2": pccRule2},
			QosDecs:       map[string]*models.QosData{"4": qosData4},
			TraffContDecs: map[string]*models.TrafficControlData{"5": tcData5},
		},
	}

	if !util.CompareViaJSON(expectedPccPolicies, pccPolicies) {
		t.Errorf("PccPolicy mismatch")
		expectedJSON, err := json.MarshalIndent(pccPoliciesForDebug(expectedPccPolicies), "", "  ")
		if err != nil {
			t.Logf("Failed to marshal expected PccPolicy: %v", err)
		} else {
			t.Logf("Expected PccPolicy: %s", expectedJSON)
		}
		actualJSON, err := json.MarshalIndent(pccPoliciesForDebug(pccPolicies), "", "  ")
		if err != nil {
			t.Logf("Failed to marshal actual PccPolicy: %v", err)
		} else {
			t.Logf("Actual PccPolicy: %s", actualJSON)
		}
	}
}

// A slice policy can express a floor and not only a ceiling. makeQosDesc dropped the guaranteed
// rates the operator configured, so a configured CIR never left the PCF.
func TestMakeQosDescCarriesGuaranteedBitRates(t *testing.T) {
	qos := makeQosDesc(1, nfConfigApi.PccQos{
		FiveQi:  66,
		MaxBrUl: new("200 Mbps"),
		MaxBrDl: new("300 Mbps"),
		GbrUl:   new("20 Mbps"),
		GbrDl:   new("30 Mbps"),
		Arp: nfConfigApi.Arp{
			PriorityLevel: 8,
			PreemptCap:    nfConfigApi.PREEMPTCAP_NOT_PREEMPT,
			PreemptVuln:   nfConfigApi.PREEMPTVULN_NOT_PREEMPTABLE,
		},
	})

	if got, want := qos.GetGbrUl(), "20 Mbps"; got != want {
		t.Errorf("GbrUl = %q, want %q", got, want)
	}
	if got, want := qos.GetGbrDl(), "30 Mbps"; got != want {
		t.Errorf("GbrDl = %q, want %q", got, want)
	}
	if got, want := qos.GetMaxbrUl(), "200 Mbps"; got != want {
		t.Errorf("MaxbrUl = %q, want %q", got, want)
	}
}

// An operator who configures no floor must not be given one. A guaranteed rate is a commitment
// the datapath then has to honour, so it is left unset rather than defaulted to the maximum.
func TestMakeQosDescLeavesUnconfiguredGuaranteedRatesUnset(t *testing.T) {
	qos := makeQosDesc(1, nfConfigApi.PccQos{
		FiveQi:  66,
		MaxBrUl: new("200 Mbps"),
		MaxBrDl: new("300 Mbps"),
		Arp: nfConfigApi.Arp{
			PriorityLevel: 8,
			PreemptCap:    nfConfigApi.PREEMPTCAP_NOT_PREEMPT,
			PreemptVuln:   nfConfigApi.PREEMPTVULN_NOT_PREEMPTABLE,
		},
	})

	if got := qos.GetGbrUl(); got != "" {
		t.Errorf("GbrUl = %q, want it unset", got)
	}
	if got := qos.GetGbrDl(); got != "" {
		t.Errorf("GbrDl = %q, want it unset", got)
	}
}

// captureWarnings substitutes the package logger with an observer for the duration of one test.
// The logger is a package-level variable and the tests in this package do not run in parallel, so
// the substitution is contained; it is restored through Cleanup either way.
func captureWarnings(t *testing.T) *observer.ObservedLogs {
	t.Helper()

	core, logs := observer.New(zapcore.WarnLevel)
	original := logger.PollConfigLog
	logger.PollConfigLog = zap.New(core).Sugar()
	t.Cleanup(func() { logger.PollConfigLog = original })

	return logs
}

func nonGbrRuleQos(fiveQI int32, gbrUl, gbrDl string) nfConfigApi.PccQos {
	qos := nfConfigApi.PccQos{
		FiveQi:  fiveQI,
		MaxBrUl: new("200 Mbps"),
		MaxBrDl: new("300 Mbps"),
		Arp: nfConfigApi.Arp{
			PriorityLevel: 8,
			PreemptCap:    nfConfigApi.PREEMPTCAP_NOT_PREEMPT,
			PreemptVuln:   nfConfigApi.PREEMPTVULN_NOT_PREEMPTABLE,
		},
	}
	if gbrUl != "" {
		qos.GbrUl = new(gbrUl)
	}
	if gbrDl != "" {
		qos.GbrDl = new(gbrDl)
	}

	return qos
}

func buildPolicyForRule(t *testing.T, ruleID string, qos nfConfigApi.PccQos) *PccPolicy {
	t.Helper()

	snssai := models.Snssai{Sst: 1, Sd: new("010203")}

	return makePccPolicy(idgenerator.NewGenerator(1, math.MaxInt64), snssai, []nfConfigApi.PccRule{{
		RuleId:     ruleID,
		Precedence: 10,
		Qos:        qos,
	}})
}

// The operator gets no other signal that this is wrong: the rate is accepted, the session is set
// up, and nothing guarantees anything.
//
// Driven through makePccPolicy rather than the check itself, so that what is under test includes
// the wiring: a check nothing calls looks exactly like a check that passes.
func TestAGuaranteedRateAgainstANonGbr5QIIsWarnedAbout(t *testing.T) {
	logs := captureWarnings(t)

	policy := buildPolicyForRule(t, "rule55", nonGbrRuleQos(9, "10 Mbps", "20 Mbps"))

	entries := logs.FilterMessageSnippet("Non-GBR resource type").All()
	if len(entries) != 1 {
		t.Fatalf("warnings mentioning the resource type = %d, want 1; all entries: %v", len(entries), logs.All())
	}
	// The identifier has to be the one the operator wrote, not the generated QoS id, or the
	// warning names something they cannot find in their own configuration.
	if !strings.Contains(entries[0].Message, `"rule55"`) {
		t.Errorf("warning = %q, want it to name the operator's rule id", entries[0].Message)
	}
	// And the slice with it: a rule id is only unique within one slice, so naming the rule alone
	// leaves an operator running several of them unable to tell which one to fix.
	if !strings.Contains(entries[0].Message, "SST 1 SD 010203") {
		t.Errorf("warning = %q, want it to name the slice the rule belongs to", entries[0].Message)
	}
	// Warned, not enforced: the rate is still carried, because the SMF decides on the presence of
	// the rates and dropping them here would quietly change what the user plane is programmed with.
	qos := policy.QosDecs["1"]
	if qos == nil {
		t.Fatal("no QoS data was built for the rule")
		return
	}
	if qos.GetGbrUl() != "10 Mbps" || qos.GetGbrDl() != "20 Mbps" {
		t.Errorf("GBR = (%q, %q), want the configured rates carried unchanged",
			qos.GetGbrUl(), qos.GetGbrDl())
	}
}

// 5QI 10 is the standardised Non-GBR value for satellite access — TS 23.501 table 5.7.4-1 gives it
// a 1100 ms packet delay budget under NOTE 17 — and it is what a geostationary deployment runs, so
// it is the value this warning most needs to cover.
func TestAGuaranteedRateAgainstTheSatelliteNonGbr5QIIsWarnedAbout(t *testing.T) {
	logs := captureWarnings(t)

	buildPolicyForRule(t, "geo-cir", nonGbrRuleQos(10, "10 Mbps", ""))

	if got := logs.FilterMessageSnippet("5QI 10").Len(); got != 1 {
		t.Errorf("warnings naming 5QI 10 = %d, want 1; all entries: %v", got, logs.All())
	}
}

// The other direction, and the reason the check is not "not a GBR 5QI": a dynamically assigned
// value carries its own QoS characteristics, and is how a guarantee has to be expressed over a
// link that no standardised GBR 5QI fits. Warning there would train the operator to ignore this.
func TestAGuaranteedRateAgainstADynamicallyAssigned5QIIsNotWarnedAbout(t *testing.T) {
	logs := captureWarnings(t)

	buildPolicyForRule(t, "geo-dynamic", nonGbrRuleQos(130, "10 Mbps", "20 Mbps"))

	if got := logs.Len(); got != 0 {
		t.Errorf("warnings = %d, want none for a dynamically assigned 5QI; all entries: %v", got, logs.All())
	}
}

// The SD is optional in an S-NSSAI, and a slice without one is the ordinary case for an
// SST-only deployment, so it is named by its SST alone rather than with an empty SD hung off it.
func TestTheWarningNamesASliceWithNoSdBySstAlone(t *testing.T) {
	logs := captureWarnings(t)

	makePccPolicy(idgenerator.NewGenerator(1, math.MaxInt64), models.Snssai{Sst: 2},
		[]nfConfigApi.PccRule{{RuleId: "rule1", Precedence: 10, Qos: nonGbrRuleQos(9, "10 Mbps", "")}})

	entries := logs.FilterMessageSnippet("Non-GBR resource type").All()
	if len(entries) != 1 {
		t.Fatalf("warnings = %d, want 1; all entries: %v", len(entries), logs.All())
	}
	if !strings.Contains(entries[0].Message, "in slice SST 2 configures") {
		t.Errorf("warning = %q, want the slice named by SST alone", entries[0].Message)
	}
}

func TestANonGbr5QIWithNoGuaranteedRateIsNotWarnedAbout(t *testing.T) {
	logs := captureWarnings(t)

	buildPolicyForRule(t, "plain-internet", nonGbrRuleQos(9, "", ""))

	if got := logs.Len(); got != 0 {
		t.Errorf("warnings = %d, want none when no guarantee is configured; all entries: %v", got, logs.All())
	}
}

func ruleWithChargingData(ruleID string, chg *nfConfigApi.ChargingData) nfConfigApi.PccRule {
	rule := nfConfigApi.PccRule{RuleId: ruleID, Precedence: 10, Qos: nonGbrRuleQos(9, "", "")}
	if chg != nil {
		rule.SetChargingData(*chg)
	}
	return rule
}

func buildPolicyForRules(rules ...nfConfigApi.PccRule) *PccPolicy {
	return makePccPolicy(idgenerator.NewGenerator(1, math.MaxInt64), models.Snssai{Sst: 1, Sd: new("010203")}, rules)
}

// TS 29.512 Table 5.6.2.4-1 and 5.6.2.6-1: chgDecs holds the charging data keyed by chgId, and a
// PCC rule names its own in refChgData.
func TestARuleWithChargingDataReferencesItsChargingDecision(t *testing.T) {
	chg := nfConfigApi.NewChargingData()
	chg.SetRatingGroup(10)
	chg.SetServiceId(1)
	chg.SetOnline(true)
	chg.SetOffline(false)
	chg.SetMeteringMethod(nfConfigApi.METERINGMETHOD_DURATION_VOLUME)

	policy := buildPolicyForRules(ruleWithChargingData(testPccRuleId1, chg))

	rule := policy.PccRules[testPccRuleId1]
	if rule == nil {
		t.Fatal("no PCC rule was built")
		return
	}
	if len(rule.GetRefChgData()) != 1 {
		t.Fatalf("refChgData = %v, want one reference", rule.GetRefChgData())
	}
	got := policy.ChgDecs[rule.GetRefChgData()[0]]
	if got == nil {
		t.Fatalf("the rule references %q, which chgDecs %v does not hold", rule.GetRefChgData()[0], policy.ChgDecs)
		return
	}
	want := models.NewChargingData(rule.GetRefChgData()[0])
	want.SetRatingGroup(10)
	want.SetServiceId(1)
	want.SetOnline(true)
	want.SetOffline(false)
	want.SetMeteringMethod(models.METERINGMETHOD_DURATION_VOLUME)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("charging data = %+v, want %+v", got, want)
	}
}

func TestARuleWithoutChargingDataReferencesNone(t *testing.T) {
	policy := buildPolicyForRules(ruleWithChargingData(testPccRuleId1, nil))

	if rule := policy.PccRules[testPccRuleId1]; rule == nil || rule.HasRefChgData() {
		t.Errorf("rule = %+v, want it built with no charging reference", rule)
	}
	if policy.ChgDecs != nil {
		t.Errorf("chgDecs = %v, want none", policy.ChgDecs)
	}
}

// TS 29.512 Table 5.6.2.11-1 NOTE 1: with neither flag present the PDU session's default charging
// method applies, so a flag the operator left unset must arrive unset, never as false; and a flag
// set to false is a decision of its own and must arrive as false.
func TestChargingAttributesLeftUnsetStayAbsent(t *testing.T) {
	onlyRatingGroup := nfConfigApi.NewChargingData()
	onlyRatingGroup.SetRatingGroup(10)
	offlineFalse := nfConfigApi.NewChargingData()
	offlineFalse.SetRatingGroup(20)
	offlineFalse.SetOffline(false)

	policy := buildPolicyForRules(
		ruleWithChargingData("rule-a", onlyRatingGroup),
		ruleWithChargingData("rule-b", offlineFalse),
	)

	a := policy.ChgDecs[policy.PccRules["rule-a"].GetRefChgData()[0]]
	if a.GetRatingGroup() != 10 {
		t.Errorf("rating group = %d, want 10", a.GetRatingGroup())
	}
	if a.HasOnline() || a.HasOffline() || a.HasServiceId() || a.HasMeteringMethod() {
		t.Errorf("charging data = %+v, want only the rating group set", a)
	}
	b := policy.ChgDecs[policy.PccRules["rule-b"].GetRefChgData()[0]]
	if offline, ok := b.GetOfflineOk(); !ok || *offline {
		t.Errorf("offline = %v (set %t), want it set to false", offline, ok)
	}
	if b.HasOnline() {
		t.Errorf("online = %t, want it unset", b.GetOnline())
	}
}

// WebConsole refuses both when a slice is posted, so these reach the PCF only from configuration
// stored before it did. The PCF still must not send them: the rule goes out without charging data
// and the operator is told which rule in which slice.
func TestChargingDataThatCannotBeServedIsLeftOut(t *testing.T) {
	const noRatingGroup = "without a positive rating group"
	tests := []struct {
		name    string
		chg     func(*nfConfigApi.ChargingData)
		warning string
	}{
		{"no rating group", func(c *nfConfigApi.ChargingData) { c.SetOnline(true) }, noRatingGroup},
		{"rating group 0", func(c *nfConfigApi.ChargingData) { c.SetRatingGroup(0) }, noRatingGroup},
		{"negative rating group", func(c *nfConfigApi.ChargingData) { c.SetRatingGroup(-1) }, noRatingGroup},
		{"both flags true", func(c *nfConfigApi.ChargingData) {
			c.SetRatingGroup(10)
			c.SetOnline(true)
			c.SetOffline(true)
		}, "both to true"},
		{"both flags false", func(c *nfConfigApi.ChargingData) {
			c.SetRatingGroup(10)
			c.SetOnline(false)
			c.SetOffline(false)
		}, "both to false"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureWarnings(t)
			chg := nfConfigApi.NewChargingData()
			tc.chg(chg)

			policy := buildPolicyForRules(ruleWithChargingData("rule9", chg))

			if rule := policy.PccRules["rule9"]; rule == nil || rule.HasRefChgData() {
				t.Errorf("rule = %+v, want it installed without a charging reference", rule)
			}
			if policy.ChgDecs != nil {
				t.Errorf("chgDecs = %v, want none", policy.ChgDecs)
			}
			entries := logs.FilterMessageSnippet(tc.warning).All()
			if len(entries) != 1 {
				t.Fatalf("warnings mentioning %q = %d, want 1; all entries: %v", tc.warning, len(entries), logs.All())
			}
			if !strings.Contains(entries[0].Message, `"rule9" in slice SST 1 SD 010203`) {
				t.Errorf("warning = %q, want it to name the rule and its slice", entries[0].Message)
			}
		})
	}
}
