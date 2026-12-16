// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"maps"
	"reflect"
	"slices"

	"github.com/omec-project/openapi/v2/models"
)

// pccRuleVersion is a PCC rule as it was before its last modification: the decision that had it, with the
// data it refers to, and what the aggregate budget and the base ARPs had for its QoS data. Versions recorded
// together share them, and none is written to.
type pccRuleVersion struct {
	decision *models.SmPolicyDecision
	debits   map[string]gbrDebit
	baseArps map[string]models.Arp
}

// MarkDynamicPccRule records that the PCF makes the PCC rule itself, for an application function or at the
// UE's request, rather than taking it from the slice policy. The caller holds PolicyMu.
func (policy *UeSmPolicyData) MarkDynamicPccRule(pccRuleID string) {
	if policy.dynamicPccRules == nil {
		policy.dynamicPccRules = make(map[string]bool)
	}
	policy.dynamicPccRules[pccRuleID] = true
}

// IsDynamicPccRule tells whether the PCF made the PCC rule itself (see MarkDynamicPccRule). The caller holds
// PolicyMu.
func (policy *UeSmPolicyData) IsDynamicPccRule(pccRuleID string) bool {
	return policy.dynamicPccRules[pccRuleID]
}

// TrackPccRuleChanges returns a function that records, for each PCC rule that is in the decision both now and
// when it is called and changed in between, what it is now: what RestorePccRule puts back if the SMF refuses
// the modification. It is called once nothing can refuse the request any more. The caller holds PolicyMu
// across both.
//
// One version is kept for each rule. Of two modifications of a rule in a row, the failure of the first is
// taken for that of the second, as a report that gives no content version does not tell them apart.
func (policy *UeSmPolicyData) TrackPccRuleChanges() (record func()) {
	if policy.PolicyDecision == nil {
		return func() {}
	}
	before := CloneSmPolicyDecisionContainers(*policy.PolicyDecision)
	version := &pccRuleVersion{
		decision: &before,
		debits:   maps.Clone(policy.gbrDebits),
		baseArps: maps.Clone(policy.baseArps),
	}
	return func() {
		for id := range policy.PolicyDecision.GetPccRules() {
			if before.GetPccRules()[id] == nil || samePccRule(id, &before, policy.PolicyDecision) {
				continue
			}
			if policy.priorPccRules == nil {
				policy.priorPccRules = make(map[string]*pccRuleVersion)
			}
			policy.priorPccRules[id] = version
		}
	}
}

// samePccRule tells whether the PCC rule is the same in both decisions, with the QoS and the traffic control
// data it refers to.
func samePccRule(id string, a, b *models.SmPolicyDecision) bool {
	rule := a.GetPccRules()[id]
	if !reflect.DeepEqual(rule, b.GetPccRules()[id]) {
		return false
	}
	for _, qosID := range rule.GetRefQosData() {
		if !reflect.DeepEqual(a.GetQosDecs()[qosID], b.GetQosDecs()[qosID]) {
			return false
		}
	}
	for _, tcID := range rule.GetRefTcData() {
		if !reflect.DeepEqual(a.GetTraffContDecs()[tcID], b.GetTraffContDecs()[tcID]) {
			return false
		}
	}
	return true
}

// ConfirmPccRule records that the SMF enforces the PCC rule as the decision has it, so that there is nothing
// to go back to. The caller holds PolicyMu.
func (policy *UeSmPolicyData) ConfirmPccRule(pccRuleID string) {
	delete(policy.priorPccRules, pccRuleID)
}

// RestorePccRule puts a PCC rule whose modification the SMF refused back to what it was before it, which the
// SMF still enforces (TS 29.512, clause 4.2.4.15), with the data it refers to and what its QoS data holds of
// the aggregate budget. Left as modified, the next notification of the decision would ask for the refused
// modification again. It tells whether there was a version to go back to. The caller holds PolicyMu.
func (policy *UeSmPolicyData) RestorePccRule(pccRuleID string) bool {
	prior := policy.priorPccRules[pccRuleID]
	delete(policy.priorPccRules, pccRuleID)
	decision := policy.PolicyDecision
	current := decision.GetPccRules()[pccRuleID]
	if prior == nil || current == nil {
		return false
	}
	// A clone: the version may be the one of other rules too.
	before := CloneSmPolicyDecisionContainers(*prior.decision)
	restored := before.GetPccRules()[pccRuleID]

	for _, info := range current.GetFlowInfos() {
		delete(policy.PackFiltMapToPccRuleId, info.GetPackFiltId())
	}
	for _, info := range restored.GetFlowInfos() {
		if id := info.GetPackFiltId(); id != "" && policy.PackFiltMapToPccRuleId != nil {
			policy.PackFiltMapToPccRuleId[id] = pccRuleID
		}
	}
	decision.GetPccRules()[pccRuleID] = restored

	for _, id := range current.GetRefQosData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefQosData) {
			policy.IncreaseRemainGBR(id)
			delete(policy.baseArps, id)
			delete(decision.GetQosDecs(), id)
		}
	}
	for _, id := range restored.GetRefQosData() {
		if !putBack(decision.GetQosDecs, decision.SetQosDecs, before.GetQosDecs(), id) {
			continue
		}
		policy.restoreGbrDebit(id, prior.debits)
		if arp, ok := prior.baseArps[id]; ok {
			policy.SetBaseArp(id, arp)
		} else {
			delete(policy.baseArps, id)
		}
	}

	for _, id := range current.GetRefTcData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefTcData) {
			delete(decision.GetTraffContDecs(), id)
		}
	}
	for _, id := range restored.GetRefTcData() {
		putBack(decision.GetTraffContDecs, decision.SetTraffContDecs, before.GetTraffContDecs(), id)
	}

	// Rules share their charging and usage monitoring data: what is there is what the others now have.
	for _, id := range current.GetRefChgData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefChgData) {
			delete(decision.GetChgDecs(), id)
		}
	}
	for _, id := range restored.GetRefChgData() {
		if decision.GetChgDecs()[id] == nil {
			putBack(decision.GetChgDecs, decision.SetChgDecs, before.GetChgDecs(), id)
		}
	}
	for _, id := range current.GetRefUmData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefUmData) {
			delete(decision.GetUmDecs(), id)
		}
	}
	for _, id := range restored.GetRefUmData() {
		if decision.GetUmDecs()[id] == nil {
			putBack(decision.GetUmDecs, decision.SetUmDecs, before.GetUmDecs(), id)
		}
	}
	return true
}

// putBack stores in the map get gives (set gives one if it has none) the entry from has for id, and tells
// whether there is one.
func putBack[T any](get func() map[string]*T, set func(map[string]*T), from map[string]*T, id string) bool {
	data := from[id]
	if data == nil {
		return false
	}
	if get() == nil {
		set(make(map[string]*T))
	}
	get()[id] = data
	return true
}

// restoreGbrDebit makes qosID hold of the aggregate budget what debits records for it. The SMF guarantees
// that rate whatever has been granted from the budget since, so it is taken even if it no longer fits: the
// budget is then below zero, and grants nothing until enough is given back. The caller holds PolicyMu.
func (policy *UeSmPolicyData) restoreGbrDebit(qosID string, debits map[string]gbrDebit) {
	policy.IncreaseRemainGBR(qosID)
	debit, ok := debits[qosID]
	if !ok {
		return
	}
	take := func(remain *float64, rate string) {
		if remain == nil || rate == "" {
			return
		}
		if kbps, err := ConvertBitRateToKbps(rate); err == nil {
			*remain -= kbps
		}
	}
	take(policy.RemainGbrUL, debit.ul)
	take(policy.RemainGbrDL, debit.dl)
	policy.recordGbrDebit(qosID, debit.ul, debit.dl)
}

// StopUsageMonitoring takes the usage monitoring data off the PCC rules, and out of the decision what no rule
// refers to any more, which is recorded in deleted for the SMF to be told of (see RemovePccRule). It tells
// whether it changed a rule. The caller holds PolicyMu.
func (policy *UeSmPolicyData) StopUsageMonitoring(pccRuleIDs []string, deleted *models.SmPolicyDecision) (changed bool) {
	decision := policy.PolicyDecision
	for _, pccRuleID := range slices.Sorted(slices.Values(pccRuleIDs)) {
		rule := decision.GetPccRules()[pccRuleID]
		umIDs := rule.GetRefUmData()
		if len(umIDs) == 0 {
			continue
		}
		rule.SetRefUmData(nil)
		changed = true
		for _, id := range umIDs {
			if referencedByARule(decision, id, (*models.PccRule).GetRefUmData) {
				continue
			}
			delete(decision.GetUmDecs(), id)
			if !deleted.HasUmDecs() {
				deleted.SetUmDecs(make(map[string]*models.UsageMonitoringData))
			}
			deleted.GetUmDecs()[id] = nil
		}
	}
	return changed
}
