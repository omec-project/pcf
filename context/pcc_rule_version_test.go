// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// debitedRule is a policy whose rule testPccRuleID holds kbps of a budget of 1000 in each direction.
func debitedRule(t *testing.T, rate string) (policy *UeSmPolicyData, remainUl, remainDl *float64) {
	t.Helper()
	remainUl, remainDl = new(1000.0), new(1000.0)
	policy = newPolicyHoldingGbrRule(1, "", "", remainUl, remainDl)
	setRates(t, policy, rate)
	return policy, remainUl, remainDl
}

// setRates modifies the rule as a procedure does: with new QoS data, and its debit replaced.
func setRates(t *testing.T, policy *UeSmPolicyData, rate string) {
	t.Helper()
	record := policy.TrackPccRuleChanges()
	updated := *policy.PolicyDecision.GetQosDecs()[testQosID]
	requested := models.NewRequestedQos(1)
	requested.SetGbrUl(rate)
	requested.SetGbrDl(rate)
	gbrDl, gbrUl, err := policy.ReplaceGbrDebit(testQosID, requested)
	if err != nil {
		t.Fatal(err)
	}
	updated.SetGbrDl(gbrDl)
	updated.SetGbrUl(gbrUl)
	policy.PolicyDecision.GetQosDecs()[testQosID] = &updated
	record()
}

func gbrOf(policy *UeSmPolicyData) string {
	return policy.PolicyDecision.GetQosDecs()[testQosID].GetGbrUl()
}

func TestRestorePccRulePutsBackTheRatesAndTheBudget(t *testing.T) {
	policy, remainUl, remainDl := debitedRule(t, "100 Kbps")
	setRates(t, policy, "400 Kbps")

	if !policy.RestorePccRule(testPccRuleID) {
		t.Fatal("no version of the rule to go back to")
	}
	if got := gbrOf(policy); got != "100 Kbps" {
		t.Errorf("GBR = %q, want the 100 Kbps the SMF enforces", got)
	}
	if *remainUl != 900 || *remainDl != 900 {
		t.Errorf("budget ul=%v dl=%v, want 900 each", *remainUl, *remainDl)
	}
	if policy.RestorePccRule(testPccRuleID) {
		t.Error("the same failure, reported again, changed the rule again")
	}
	if err := policy.RemovePccRule(testPccRuleID, nil); err != nil {
		t.Fatal(err)
	}
	if *remainUl != 1000 || *remainDl != 1000 {
		t.Errorf("after the rule goes: budget ul=%v dl=%v, want 1000 each", *remainUl, *remainDl)
	}
}

// The SMF guarantees the old rate whatever was granted since, so it counts even if it no longer fits.
func TestRestorePccRuleTakesARateThatNoLongerFits(t *testing.T) {
	policy, remainUl, _ := debitedRule(t, "800 Kbps")
	setRates(t, policy, "100 Kbps")
	other := models.QosData{QosId: "other"}
	other.SetGbrUl("900 Kbps")
	other.SetGbrDl("900 Kbps")
	if err := policy.DebitForAuthorizedQos(&other, true, true); err != nil {
		t.Fatal(err)
	}

	policy.RestorePccRule(testPccRuleID)

	if *remainUl != -700 {
		t.Errorf("budget = %v, want -700: 800 and 900 of 1000 are guaranteed", *remainUl)
	}
	policy.IncreaseRemainGBR("other")
	if *remainUl != 200 {
		t.Errorf("budget = %v once the other is gone, want 200", *remainUl)
	}
}

func TestAConfirmedRuleHasNothingToGoBackTo(t *testing.T) {
	policy, _, _ := debitedRule(t, "100 Kbps")
	setRates(t, policy, "400 Kbps")
	policy.ConfirmPccRule(testPccRuleID)
	if policy.RestorePccRule(testPccRuleID) || gbrOf(policy) != "400 Kbps" {
		t.Errorf("GBR = %q, want the confirmed 400 Kbps", gbrOf(policy))
	}
}

// A request that leaves a rule as it was does not replace the version it has to go back to.
func TestTrackPccRuleChangesRecordsOnlyWhatChanged(t *testing.T) {
	policy, _, _ := debitedRule(t, "100 Kbps")
	setRates(t, policy, "400 Kbps")
	policy.TrackPccRuleChanges()()
	if !policy.RestorePccRule(testPccRuleID) || gbrOf(policy) != "100 Kbps" {
		t.Errorf("GBR = %q, want 100 Kbps", gbrOf(policy))
	}
}
