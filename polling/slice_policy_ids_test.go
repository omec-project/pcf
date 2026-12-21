// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package polling

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	"go.uber.org/zap/zapcore"
)

// Flow descriptions of the configured rules below.
const (
	flowWeb = "permit out tcp from 10.0.0.1 80 to assigned"
	flowDNS = "permit out udp from 10.0.0.2 53 to assigned"
	flowSIP = "permit out udp from 10.0.0.3 5060 to assigned"
)

// ruleNumbers is every identifier a slice policy gives one configured rule.
type ruleNumbers struct {
	rule, qos, chg string
	// flows holds the identifiers of the rule's flows, in the order configured, by description.
	flows map[string][]string
}

// configured is a rule of a slice configuration, with charging data. Its precedence is what the
// tests find it by in the policy built, which does not have its name.
func configured(name string, precedence int32, flows ...string) nfConfigApi.PccRule {
	chg := nfConfigApi.NewChargingData()
	chg.SetRatingGroup(precedence)
	rule := nfConfigApi.PccRule{RuleId: name, Precedence: precedence, Qos: nfConfigApi.PccQos{FiveQi: 9}}
	rule.SetChargingData(*chg)
	for _, description := range flows {
		rule.Flows = append(rule.Flows, nfConfigApi.PccFlow{
			Description: description,
			Direction:   nfConfigApi.DIRECTION_BIDIRECTIONAL,
			Status:      nfConfigApi.STATUS_ENABLED,
		})
	}
	return rule
}

func sliceConfig(sst int32, rules ...nfConfigApi.PccRule) nfConfigApi.PolicyControl {
	return nfConfigApi.PolicyControl{Snssai: nfConfigApi.Snssai{Sst: sst}, PccRules: rules}
}

// startUnnumbered gives the test a PCF that has polled no slice policy, and leaves one behind.
func startUnnumbered(t *testing.T) {
	t.Helper()
	updatePccPolicy(nil)
	t.Cleanup(func() { updatePccPolicy(nil) })
}

// numbersOf returns the identifiers of the slice's rules, by precedence, having checked that the
// policy is consistent: each rule keyed by its pccRuleId, what it refers to present under the
// identifiers it refers to it by, and no number given to two rules or flows.
func numbersOf(t *testing.T, sst int32) map[int32]ruleNumbers {
	t.Helper()
	policy := GetSlicePccPolicy(models.Snssai{Sst: sst})
	if policy == nil {
		t.Fatalf("no policy for slice %d", sst)
		return nil
	}
	numbers := map[int32]ruleNumbers{}
	given := map[string]bool{}
	for key, rule := range policy.PccRules {
		if key != rule.GetPccRuleId() {
			t.Errorf("a rule is keyed %q, want its pccRuleId %q", key, rule.GetPccRuleId())
		}
		n := ruleNumbers{
			rule:  rule.GetPccRuleId(),
			qos:   rule.GetRefQosData()[0],
			chg:   rule.GetRefChgData()[0],
			flows: map[string][]string{},
		}
		if policy.QosDecs[n.qos].GetQosId() != n.qos || policy.ChgDecs[n.chg].GetChgId() != n.chg {
			t.Errorf("rule %s refers to QoS data %s and charging data %s, which the policy lacks", n.rule, n.qos, n.chg)
		}
		if given[n.rule] {
			t.Errorf("rule %s has a number something else in the slice has", n.rule)
		}
		given[n.rule] = true
		for i, flow := range rule.GetFlowInfos() {
			id := flow.GetPackFiltId()
			if given[id] {
				t.Errorf("flow %s of rule %s has a number something else in the slice has", id, n.rule)
			}
			given[id] = true
			if ref := rule.GetRefTcData()[i]; ref != id || policy.TraffContDecs[id].GetTcId() != id {
				t.Errorf("flow %s of rule %s refers to traffic-control data %s, want its own", id, n.rule, ref)
			}
			n.flows[flow.GetFlowDescription()] = append(n.flows[flow.GetFlowDescription()], id)
		}
		numbers[rule.GetPrecedence()] = n
	}
	return numbers
}

func wantSameNumbers(t *testing.T, what string, before, after ruleNumbers) {
	t.Helper()
	if !reflect.DeepEqual(before, after) {
		t.Errorf("%s has the identifiers %+v, want those it had: %+v", what, after, before)
	}
}

func TestARuleAddedAheadOfOthersLeavesTheirIdentifiers(t *testing.T) {
	startUnnumbered(t)
	a, b := configured("a", 10, flowWeb), configured("b", 20, flowDNS)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, a, b)})
	before := numbersOf(t, 1)

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("x", 5, flowSIP), a, b)})
	after := numbersOf(t, 1)

	wantSameNumbers(t, "rule a", before[10], after[10])
	wantSameNumbers(t, "rule b", before[20], after[20])
	// a and b have 1 and 2, and their flows 65 and 66.
	want := ruleNumbers{rule: "3", qos: "3", chg: "3", flows: map[string][]string{flowSIP: {"67"}}}
	if got := after[5]; !reflect.DeepEqual(got, want) {
		t.Errorf("the added rule has the identifiers %+v, want the lowest free: %+v", got, want)
	}
}

func TestARuleDroppedAheadOfOthersLeavesTheirIdentifiers(t *testing.T) {
	startUnnumbered(t)
	b, c := configured("b", 20, flowDNS), configured("c", 30, flowSIP)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowWeb), b, c)})
	before := numbersOf(t, 1)

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, b, c)})
	after := numbersOf(t, 1)

	if len(after) != 2 {
		t.Fatalf("the policy has %d rules, want 2", len(after))
	}
	wantSameNumbers(t, "rule b", before[20], after[20])
	wantSameNumbers(t, "rule c", before[30], after[30])
}

// A rule keeps its identifiers through a change of its own settings: established sessions then see
// the same rule and data modified.
func TestAnEditedRuleKeepsItsIdentifiers(t *testing.T) {
	startUnnumbered(t)
	b := configured("b", 20, flowDNS)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowWeb), b)})
	before := numbersOf(t, 1)

	edited := configured("a", 15, flowWeb)
	edited.Qos.FiveQi = 5
	edited.Flows[0].Status = nfConfigApi.STATUS_DISABLED
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, b, edited)})
	after := numbersOf(t, 1)

	wantSameNumbers(t, "the edited rule", before[10], after[15])
	wantSameNumbers(t, "the rule listed before it now", before[20], after[20])
}

func TestAFlowAddedOrDroppedLeavesTheRulesOtherFlows(t *testing.T) {
	startUnnumbered(t)
	b := configured("b", 20, flowWeb)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowWeb, flowDNS), b)})
	before := numbersOf(t, 1)

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowSIP, flowWeb, flowDNS), b)})
	added := numbersOf(t, 1)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowDNS), b)})
	dropped := numbersOf(t, 1)

	for _, flow := range []string{flowWeb, flowDNS} {
		if got, want := added[10].flows[flow], before[10].flows[flow]; !slices.Equal(got, want) {
			t.Errorf("with a flow added ahead of it, flow %q has %v, want %v", flow, got, want)
		}
	}
	if got, want := dropped[10].flows[flowDNS], before[10].flows[flowDNS]; !slices.Equal(got, want) {
		t.Errorf("with the flows ahead of it dropped, flow %q has %v, want %v", flowDNS, got, want)
	}
	wantSameNumbers(t, "the other rule, a flow added", before[20], added[20])
	wantSameNumbers(t, "the other rule, a flow dropped", before[20], dropped[20])
}

// Flows are told apart by direction as well as description, and equal ones by their order.
func TestFlowsOfOneDescriptionAreToldApart(t *testing.T) {
	startUnnumbered(t)
	rule := configured("a", 10, flowWeb, flowWeb, flowWeb)
	rule.Flows[0].Direction = nfConfigApi.DIRECTION_UPLINK
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, rule)})
	if got, want := numbersOf(t, 1)[10].flows[flowWeb], []string{"65", "66", "67"}; !slices.Equal(got, want) {
		t.Fatalf("the flows have %v, want %v", got, want)
	}

	// The uplink flow is dropped, and the two equal ones keep their numbers.
	rule.Flows = rule.Flows[1:]
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, rule)})
	if got, want := numbersOf(t, 1)[10].flows[flowWeb], []string{"66", "67"}; !slices.Equal(got, want) {
		t.Errorf("the flows left have %v, want the %v they had", got, want)
	}
}

func TestSlicesAreNumberedApart(t *testing.T) {
	startUnnumbered(t)
	a, b := configured("a", 10, flowWeb), configured("b", 10, flowWeb)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, a), sliceConfig(2, b)})

	first, second := numbersOf(t, 1)[10], numbersOf(t, 2)[10]
	if first.rule != "1" {
		t.Errorf("the first slice's rule is %s, want 1", first.rule)
	}
	wantSameNumbers(t, "the second slice's rule", first, second)

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("x", 5), a), sliceConfig(2, b)})
	wantSameNumbers(t, "the second slice's rule, the first slice edited", second, numbersOf(t, 2)[10])
}

// A number the update frees is not given to a rule the same update adds: the two could not be told
// apart from one rule changed. The next update may give it. A rule renamed is a
// rule dropped and one added.
func TestAFreedNumberIsGivenAgainFromTheNextUpdateOn(t *testing.T) {
	startUnnumbered(t)
	b := configured("b", 20)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10), b)})

	renamed := configured("renamed", 10)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, renamed, b)})
	if got := numbersOf(t, 1)[10].rule; got != "3" {
		t.Errorf("the renamed rule is %s, want 3: 1 was freed by the same update", got)
	}

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, renamed, b, configured("x", 30))})
	if got := numbersOf(t, 1)[30].rule; got != "1" {
		t.Errorf("the rule added by the next update is %s, want the 1 freed before it", got)
	}
}

// The SMF takes a rule's number for the QFI of its flow, which goes to 63. Flows take none of those.
func TestARuleThatWouldPassTheLastQFIIsLeftOut(t *testing.T) {
	startUnnumbered(t)
	logs := captureWarnings(t)
	var rules []nfConfigApi.PccRule
	for i := range int32(64) {
		rules = append(rules, configured(fmt.Sprintf("rule-%d", i+1), i+1, flowWeb))
	}

	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, rules...)})

	numbers := numbersOf(t, 1)
	if len(numbers) != 63 {
		t.Errorf("the policy has %d rules, want 63", len(numbers))
	}
	for i := range int32(63) {
		if got, want := numbers[i+1].rule, strconv.Itoa(int(i+1)); got != want {
			t.Errorf("rule-%d has the number %q, want %s", i+1, got, want)
		}
	}
	if got, want := numbers[63].flows[flowWeb], []string{"127"}; !slices.Equal(got, want) {
		t.Errorf("the last rule's flow has %v, want %v", got, want)
	}
	if got := len(GetSlicePccPolicy(models.Snssai{Sst: 1}).TraffContDecs); got != 63 {
		t.Errorf("the policy has traffic-control data for %d flows, want 63, none for the rule left out", got)
	}
	entries := logs.FilterMessageSnippet("left out").All()
	if len(entries) != 1 {
		t.Fatalf("messages of a rule left out = %d, want 1", len(entries))
	}
	if entries[0].Level != zapcore.ErrorLevel {
		t.Errorf("the rule left out is logged at level %s, want error", entries[0].Level)
	}
	for _, name := range []string{`"rule-64"`, "SST 1"} {
		if !strings.Contains(entries[0].Message, name) {
			t.Errorf("the message %q does not name %s", entries[0].Message, name)
		}
	}
}

func TestAnEmptyConfigurationReleasesEveryNumber(t *testing.T) {
	startUnnumbered(t)
	b := configured("b", 20, flowDNS)
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowWeb), b)})
	updatePccPolicy([]nfConfigApi.PolicyControl{})
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, b)})

	if got := numbersOf(t, 1)[20]; got.rule != "1" || !slices.Equal(got.flows[flowDNS], []string{"65"}) {
		t.Errorf("rule b has %+v, want 1 and flow 65, as at start", got)
	}
}

// So does a slice that leaves the configuration, for its own.
func TestASliceThatLeavesTheConfigurationReleasesItsNumbers(t *testing.T) {
	startUnnumbered(t)
	b, other := configured("b", 20, flowDNS), sliceConfig(2, configured("c", 30, flowSIP))
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, configured("a", 10, flowWeb), b), other})
	updatePccPolicy([]nfConfigApi.PolicyControl{other})
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, b), other})

	if got := numbersOf(t, 1)[20]; got.rule != "1" || !slices.Equal(got.flows[flowDNS], []string{"65"}) {
		t.Errorf("rule b has %+v, want 1 and flow 65, as at start", got)
	}
}

// A rule that carried the default flow keeps its numbers after it is dropped, since established sessions
// keep it: no rule or flow added gets them, and it has them again if it is configured again.
func TestADroppedDefaultRuleKeepsItsNumbers(t *testing.T) {
	startUnnumbered(t)
	def := configured("default", 200, "permit out ip from any to assigned")
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, def)})
	was := numbersOf(t, 1)[200]
	for _, rules := range [][]nfConfigApi.PccRule{
		{configured("a", 10, flowWeb)},
		{configured("a", 10, flowWeb), configured("b", 20, flowDNS)},
		{configured("b", 20, flowDNS)},
	} {
		updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, rules...)})
		for precedence, is := range numbersOf(t, 1) {
			for _, flows := range is.flows {
				if is.rule == was.rule || slices.Contains(flows, "65") {
					t.Errorf("the rule of precedence %d has a number of the dropped default rule: %+v", precedence, is)
				}
			}
		}
	}
	updatePccPolicy([]nfConfigApi.PolicyControl{sliceConfig(1, def)})
	if is := numbersOf(t, 1)[200]; !reflect.DeepEqual(is, was) {
		t.Errorf("the default rule configured again has %+v, want %+v as before", is, was)
	}
}
