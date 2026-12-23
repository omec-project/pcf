// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/polling"
)

// The rules the slice policy holds before and after an edit.
const (
	keptRule    = "kept-rule"
	droppedRule = "dropped-rule"
	addedRule   = "added-rule"
)

// slicePolicyWith is a slice policy holding the named rules. Each rule refers to QoS,
// traffic-control and charging data of its own, except that the rules in sharing all refer to the
// same data, named after sharedID. The identifiers do not change from one policy to the next.
func slicePolicyWith(ruleIDs []string, sharedID string, sharing ...string) *polling.PccPolicy {
	policy := &polling.PccPolicy{
		PccRules:      map[string]*models.PccRule{},
		QosDecs:       map[string]*models.QosData{},
		TraffContDecs: map[string]*models.TrafficControlData{},
		ChgDecs:       map[string]*models.ChargingData{},
	}
	for i, id := range ruleIDs {
		qosID, tcID, chgID := "qos-"+id, "tc-"+id, "chg-"+id
		if slices.Contains(sharing, id) {
			qosID, tcID, chgID = "qos-"+sharedID, "tc-"+sharedID, "chg-"+sharedID
		}
		rule := models.NewPccRule(id)
		rule.SetPrecedence(int32(100 + i))
		rule.SetRefQosData([]string{qosID})
		rule.SetRefTcData([]string{tcID})
		rule.SetRefChgData([]string{chgID})
		policy.PccRules[id] = rule
		tc := models.NewTrafficControlData(tcID)
		tc.SetFlowStatus(models.FLOWSTATUS_ENABLED)
		policy.TraffContDecs[tcID] = tc
		qos := models.NewQosData(qosID)
		qos.SetVar5qi(9)
		policy.QosDecs[qosID] = qos
		chg := models.NewChargingData(chgID)
		chg.SetRatingGroup(int32(10 + i))
		policy.ChgDecs[chgID] = chg
	}
	return policy
}

// A rule dropped from the slice policy is withdrawn from an established session. The notification is
// incremental, and the SMF removes an entry of a decision's maps only when it is NULL (TS 29.512,
// clause 4.2.6.1; clause 4.2.6.2.1 for a PCC rule): a rule merely absent from the decision is one that
// did not change, so the SMF kept enforcing it -- its PDRs and its QoS flow.
func TestARuleDroppedFromTheSlicePolicyIsWithdrawnFromTheSession(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	policy := slicePolicyWith([]string{keptRule, droppedRule}, "")
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy { return policy }
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the session brought onto both rules", len(first))
	}

	policy = slicePolicyWith([]string{keptRule}, "")
	sent := runFanOut(t, nil)

	if len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the session told the rule was withdrawn", len(sent))
	}
	decision, _ := sent[0].GetSmPolicyDecisionOk()
	wantNulls(t, "the notification's PCC rules", decision.GetPccRules(), droppedRule)
	wantNulls(t, "the notification's QoS data", decision.GetQosDecs(), "qos-"+droppedRule)
	wantNulls(t, "the notification's traffic-control data", decision.GetTraffContDecs(), "tc-"+droppedRule)
	wantNulls(t, "the notification's charging data", decision.GetChgDecs(), "chg-"+droppedRule)
	body, err := json.Marshal(sent[0])
	if err != nil {
		t.Fatalf("marshalling the notification: %v", err)
	}
	if !strings.Contains(string(body), `"`+droppedRule+`":null`) {
		t.Errorf("the notification body does not withdraw the rule as NULL: %s", body)
	}

	// What the PCF stores is the decision in force, with no NULL in it: the next recompute compares
	// against it, and a NULL there would read as a rule.
	stored := smPolicy.PolicyDecision
	if _, held := stored.GetPccRules()[droppedRule]; held {
		t.Error("the stored decision still holds the withdrawn rule")
	}
	wantNulls(t, "the stored PCC rules", stored.GetPccRules())
	wantNulls(t, "the stored QoS data", stored.GetQosDecs())
	wantNulls(t, "the stored traffic-control data", stored.GetTraffContDecs())
	wantNulls(t, "the stored charging data", stored.GetChgDecs())

	// Nor is it withdrawn again with the next change.
	policy = slicePolicyWith([]string{keptRule, addedRule}, "")
	again := runFanOut(t, nil)
	if len(again) != 1 {
		t.Fatalf("notifications sent = %d, want the session told of the added rule", len(again))
	}
	decision, _ = again[0].GetSmPolicyDecisionOk()
	wantNulls(t, "a later notification's PCC rules", decision.GetPccRules())
}

// Data a kept rule referred to stays, here even though the recomputed policy refers the kept rule to
// other data: data is withdrawn only with the rules that were dropped.
func TestDataAKeptRuleReferredToIsNotWithdrawn(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })

	policy := slicePolicyWith([]string{keptRule, droppedRule}, "shared", keptRule, droppedRule)
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy { return policy }
	establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the session brought onto both rules", len(first))
	}

	policy = slicePolicyWith([]string{keptRule}, "other", keptRule)
	sent := runFanOut(t, nil)

	if len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the session told the rule was withdrawn", len(sent))
	}
	decision, _ := sent[0].GetSmPolicyDecisionOk()
	wantNulls(t, "the notification's PCC rules", decision.GetPccRules(), droppedRule)
	// None: the data was the kept rule's as well.
	wantNulls(t, "the notification's QoS data", decision.GetQosDecs())
	wantNulls(t, "the notification's traffic-control data", decision.GetTraffContDecs())
	wantNulls(t, "the notification's charging data", decision.GetChgDecs())
}

// numberedRule is a rule as polling.makePccPolicy numbers it: its number identifies the PCC rule, its QoS
// data and its charging data, and each flow's number that flow's traffic-control data.
type numberedRule struct {
	number string
	flows  []string
	// defaultFlow is whether one of the flows is the default flow's "any to assigned".
	defaultFlow bool
}

func numberedPolicy(rules ...numberedRule) *polling.PccPolicy {
	policy := &polling.PccPolicy{
		PccRules:      map[string]*models.PccRule{},
		QosDecs:       map[string]*models.QosData{},
		TraffContDecs: map[string]*models.TrafficControlData{},
		ChgDecs:       map[string]*models.ChargingData{},
	}
	for _, r := range rules {
		for _, flow := range r.flows {
			tc := models.NewTrafficControlData(flow)
			tc.SetFlowStatus(models.FLOWSTATUS_ENABLED)
			policy.TraffContDecs[flow] = tc
		}
		qos := models.NewQosData(r.number)
		qos.SetVar5qi(9)
		if r.defaultFlow {
			qos.SetDefQosFlowIndication(true)
		}
		policy.QosDecs[r.number] = qos
		chg := models.NewChargingData(r.number)
		chg.SetRatingGroup(10)
		policy.ChgDecs[r.number] = chg
		rule := models.NewPccRule(r.number)
		rule.SetRefTcData(r.flows)
		rule.SetRefQosData([]string{r.number})
		rule.SetRefChgData([]string{r.number})
		policy.PccRules[r.number] = rule
	}
	return policy
}

// withdrawnOnEdit brings an established session onto the policy before, edits it to each of edits in
// turn, and returns the decision the last one notified. The deliveries of the others fail.
func withdrawnOnEdit(t *testing.T, before *polling.PccPolicy, edits ...*polling.PccPolicy) *models.SmPolicyDecision {
	t.Helper()
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	policy := before
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy { return policy }
	establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the session brought onto the policy", len(first))
	}
	last := len(edits) - 1
	for _, policy = range edits[:last] {
		runFanOut(t, errors.New("the SMF did not answer"))
	}
	policy = edits[last]
	sent := runFanOut(t, nil)
	if len(sent) != 1 {
		t.Fatalf("notifications sent = %d, want the session told of the edit", len(sent))
	}
	decision, _ := sent[0].GetSmPolicyDecisionOk()
	return decision
}

// A rule goes with its data, that of each of its flows included, and with nothing the default rule has.
func TestADroppedRuleIsWithdrawnWithTheDataOfAllItsFlows(t *testing.T) {
	app := numberedRule{number: "1", flows: []string{"65", "66"}}
	def := numberedRule{number: "2", flows: []string{"67"}, defaultFlow: true}
	decision := withdrawnOnEdit(t, numberedPolicy(app, def), numberedPolicy(def))

	wantNulls(t, "the notification's PCC rules", decision.GetPccRules(), "1")
	wantNulls(t, "the notification's QoS data", decision.GetQosDecs(), "1")
	wantNulls(t, "the notification's traffic-control data", decision.GetTraffContDecs(), "65", "66")
	wantNulls(t, "the notification's charging data", decision.GetChgDecs(), "1")
}

// The session was not told of the edit that dropped the rule, and the next one gave a flow added to the
// default rule the number the dropped rule's flow had. The entry is that flow's now, and is sent as such.
func TestAnIdentifierInUseAgainIsNotWithdrawn(t *testing.T) {
	app := numberedRule{number: "1", flows: []string{"65"}}
	def := numberedRule{number: "2", flows: []string{"66"}, defaultFlow: true}
	defWithFlow := numberedRule{number: "2", flows: []string{"66", "65"}, defaultFlow: true}
	decision := withdrawnOnEdit(t, numberedPolicy(app, def), numberedPolicy(def), numberedPolicy(defWithFlow))

	wantNulls(t, "the notification's PCC rules", decision.GetPccRules(), "1")
	wantNulls(t, "the notification's traffic-control data", decision.GetTraffContDecs())
}

// The rule that carries the default flow is not withdrawn: a UE releases the PDU session when its default
// QoS rule is deleted (TS 24.501 clause 6.3.2.4). It is sent as it was, with what it refers to, here one
// flow's data that a rule dropped with it refers to as well.
func TestADroppedDefaultRuleIsNotWithdrawn(t *testing.T) {
	app := numberedRule{number: "1", flows: []string{"65", "66"}}
	def := numberedRule{number: "2", flows: []string{"66"}, defaultFlow: true}
	kept := numberedRule{number: "3", flows: []string{"67"}}
	before := numberedPolicy(app, def, kept)
	decision := withdrawnOnEdit(t, before, numberedPolicy(kept))

	wantNulls(t, "the notification's PCC rules", decision.GetPccRules(), "1")
	wantNulls(t, "the notification's QoS data", decision.GetQosDecs(), "1")
	wantNulls(t, "the notification's traffic-control data", decision.GetTraffContDecs(), "65")
	wantNulls(t, "the notification's charging data", decision.GetChgDecs(), "1")
	if !reflect.DeepEqual(decision.GetPccRules()["2"], before.PccRules["2"]) ||
		!reflect.DeepEqual(decision.GetQosDecs()["2"], before.QosDecs["2"]) ||
		!reflect.DeepEqual(decision.GetTraffContDecs()["66"], before.TraffContDecs["66"]) ||
		!reflect.DeepEqual(decision.GetChgDecs()["2"], before.ChgDecs["2"]) {
		t.Errorf("the default rule or its data is not sent as it was: %+v", decision)
	}
}

// Nor is it withdrawn by a later edit: not after a rule without the default flow had its number, as when
// the configuration was emptied in between or the rule itself lost that flow.
func TestADefaultRuleIsNotWithdrawnLater(t *testing.T) {
	def := numberedRule{number: "1", flows: []string{"65"}, defaultFlow: true}
	specific := numberedRule{number: "1", flows: []string{"65"}}
	other := numberedRule{number: "2", flows: []string{"66"}}
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	var policy *polling.PccPolicy
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy { return policy }
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())

	for i, edited := range []*polling.PccPolicy{
		numberedPolicy(def), numberedPolicy(other), numberedPolicy(specific, other), numberedPolicy(other),
	} {
		policy = edited
		for _, sent := range runFanOut(t, nil) {
			decision, _ := sent.GetSmPolicyDecisionOk()
			wantNulls(t, fmt.Sprintf("the PCC rules of notification %d", i), decision.GetPccRules())
			wantNulls(t, fmt.Sprintf("the QoS data of notification %d", i), decision.GetQosDecs())
		}
		if qos := smPolicy.PolicyDecision.GetQosDecs()["1"]; !qos.GetDefQosFlowIndication() {
			t.Errorf("after edit %d the stored QoS data of the default rule is %+v, want it to have the default flow", i, qos)
		}
	}
}

// Data the policy still has under an identifier the dropped default rule refers to is sent as the policy
// has it, not as the session had it.
func TestADroppedDefaultRuleDoesNotOverrideThePolicysData(t *testing.T) {
	stored := numberedDecision(numberedRule{number: "1", flows: []string{"65"}, defaultFlow: true})
	recomputed := numberedDecision(numberedRule{number: "2", flows: []string{"65"}})
	recomputed.GetTraffContDecs()["65"].SetFlowStatus(models.FLOWSTATUS_DISABLED)

	merged := mergeSliceDerived(stored, recomputed)
	if merged.GetPccRules()["1"] == nil {
		t.Error("the default rule is not kept")
	}
	if status := merged.GetTraffContDecs()["65"].GetFlowStatus(); status != models.FLOWSTATUS_DISABLED {
		t.Errorf("the flow status is %s, want the policy's %s", status, models.FLOWSTATUS_DISABLED)
	}
}

func numberedDecision(rules ...numberedRule) *models.SmPolicyDecision {
	return new(initSmPolicyDecisionFromPccPolicy(numberedPolicy(rules...)))
}

// What is withdrawn is read from the stored decision under the session's policy lock. The
// application-function handlers write into that decision's maps, and a map read concurrent with a map
// write takes the PCF down. TestAfDecisionWritesDoNotRaceTheFanOut has a session the recompute leaves
// unchanged, for which nothing is withdrawn.
func TestAfDecisionWritesDoNotRaceTheWithdrawal(t *testing.T) {
	original := getSlicePccPolicy
	t.Cleanup(func() { getSlicePccPolicy = original })
	app := numberedRule{number: "1", flows: []string{"65"}}
	def := numberedRule{number: "2", flows: []string{"66"}, defaultFlow: true}
	policy := numberedPolicy(app, def)
	getSlicePccPolicy = func(models.Snssai) *polling.PccPolicy { return policy }
	smPolicy := establishedSession(t, nil, models.NewSmPolicyDecision())
	if first := runFanOut(t, nil); len(first) != 1 {
		t.Fatalf("first fan-out sent %d, want the session brought onto the policy", len(first))
	}
	policy = numberedPolicy(def)

	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
			}
			smPolicy.PolicyMu.Lock()
			smPolicy.PolicyDecision.GetPccRules()["af-added"] = models.NewPccRule("af-added")
			smPolicy.PolicyDecision.GetQosDecs()["af-added"] = models.NewQosData("af-added")
			delete(smPolicy.PolicyDecision.GetPccRules(), "af-added")
			delete(smPolicy.PolicyDecision.GetQosDecs(), "af-added")
			smPolicy.PolicyMu.Unlock()
		}
	}()
	// Nothing is sent, so the session stays changed and each recompute withdraws the rule.
	for range 300 {
		if pending := recomputeChangedSessions(); len(pending) != 1 {
			t.Errorf("pending = %d, want the session with a rule to withdraw", len(pending))
			break
		}
	}
	close(stop)
	<-done
}

// wantNulls fails the test unless the NULL entries of decs are exactly ids.
func wantNulls[T any](t *testing.T, what string, decs map[string]*T, ids ...string) {
	t.Helper()
	var got []string
	for id, entry := range decs {
		if entry == nil {
			got = append(got, id)
		}
	}
	slices.Sort(got)
	slices.Sort(ids)
	if !slices.Equal(got, ids) {
		t.Errorf("%s: NULL entries %v, want %v", what, got, ids)
	}
}
