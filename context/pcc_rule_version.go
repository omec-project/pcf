// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/omec-project/openapi/v2/models"
)

// pccRuleVersion is a PCC rule as it was before a modification: the decision that had it, with the
// data it refers to, and what the aggregate budget and the base ARPs had for its QoS data. Versions recorded
// together share them, and none is written to. seq orders them: a later version has a higher one.
type pccRuleVersion struct {
	decision *models.SmPolicyDecision
	debits   map[string]gbrDebit
	baseArps map[string]models.Arp
	seq      uint64
}

// newer is the later of two versions, either of which can be nil.
func newer(a, b *pccRuleVersion) *pccRuleVersion {
	if a == nil || (b != nil && b.seq > a.seq) {
		return b
	}
	return a
}

// pccRuleOutcome is the outcome awaited of a PCC rule in one notification: the rule as the SMF has it if it
// refuses, and whether an application function asked to be told of the allocation.
type pccRuleOutcome struct {
	before     *pccRuleVersion
	askedForAf bool
	// undelivered is set when the SMF is not known to have the notification: no report is waited for, and the
	// next decision that has the rule takes the place of that one. Only the latest outcome of a rule can be.
	undelivered bool
}

// sharedData identifies data that several PCC rules can refer to: usage monitoring data, or else charging data.
type sharedData struct {
	usage bool
	id    string
}

// refusedData is shared data whose modification the SMF refused for some of the PCC rules that refer to it, rules,
// while the outcome for others is open: before is the version with the data as the SMF has it.
type refusedData struct {
	before *pccRuleVersion
	rules  []string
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

// TrackPccRuleChanges returns a function that records the outcomes the SMF is to report for the PCC rules of
// sent, the decision it is about to be given, and returns the rules to ask it about, sorted: those an application
// function asks about, askedForAf, those changed since TrackPccRuleChanges was called, and those of which sent
// repeats a change the SMF has yet to accept. The caller holds PolicyMu across both, and for a notification until
// QueueNotification has given it its place.
//
// The SMF can hold a modification behind one in progress (TS 29.512, clause 4.2.3.2), so several outcomes of a
// rule can be awaited at once. It carries them out in order, so each report of a rule is about the oldest: this
// needs no content version, but a report for each, and a success is reported only when asked for (clause
// 4.2.4.14). None is dropped to bound their number, which would take the later reports for the wrong changes.
func (policy *UeSmPolicyData) TrackPccRuleChanges() (record func(sent *models.SmPolicyDecision, askedForAf []string) []string) {
	if policy.PolicyDecision == nil {
		return func(_ *models.SmPolicyDecision, askedForAf []string) []string { return askedForAf }
	}
	before := CloneSmPolicyDecisionContainers(*policy.PolicyDecision)
	policy.versions++
	version := &pccRuleVersion{
		decision: &before,
		debits:   maps.Clone(policy.gbrDebits),
		baseArps: maps.Clone(policy.baseArps),
		seq:      policy.versions,
	}
	return func(sent *models.SmPolicyDecision, askedForAf []string) []string {
		var tracked []string
		for id, rule := range sent.GetPccRules() {
			asked := slices.Contains(askedForAf, id)
			changed := before.GetPccRules()[id] != nil && !samePccRule(id, &before, policy.PolicyDecision)
			outcomes := slices.Clone(policy.pccRuleOutcomes[id])
			if rule == nil || (!asked && !changed && len(outcomes) == 0 && !policy.hasRefusedData(rule)) {
				continue
			}
			outcome := &pccRuleOutcome{before: version, askedForAf: asked}
			if last := len(outcomes) - 1; last >= 0 && outcomes[last].undelivered {
				outcome.replace(outcomes[last])
				outcomes = outcomes[:last]
			}
			if policy.pccRuleOutcomes == nil {
				policy.pccRuleOutcomes = make(map[string][]*pccRuleOutcome)
			}
			policy.pccRuleOutcomes[id] = append(outcomes, outcome)
			tracked = append(tracked, id)
		}
		slices.Sort(tracked)
		return tracked
	}
}

// replace makes outcome stand for an earlier one too, which the SMF never got: the SMF still has the rule as it
// was before that one, and an application function that asked for that one is told of this.
func (outcome *pccRuleOutcome) replace(earlier *pccRuleOutcome) {
	outcome.before = earlier.before
	outcome.askedForAf = outcome.askedForAf || earlier.askedForAf
}

// QueueNotification gives a notification of the SM policy its place after those queued before it, and returns the
// function that delivers it: that waits for its turn, sends it with send, and settles what becomes of the outcomes
// recorded for ruleIDs, the PCC rules it asks about (see TrackPccRuleChanges). The SMF thus gets the notifications
// in the order their decisions were made, which is the order their outcomes are recorded in.
//
// The caller holds PolicyMu, and releases it before it calls deliver, which it must always do: those queued after
// it wait for it.
func (policy *UeSmPolicyData) QueueNotification(ruleIDs []string) (deliver func(send func() error)) {
	recorded := make(map[string]*pccRuleOutcome, len(ruleIDs))
	for _, id := range ruleIDs {
		if outcomes := policy.pccRuleOutcomes[id]; len(outcomes) > 0 {
			recorded[id] = outcomes[len(outcomes)-1]
		}
	}
	previous, done := policy.lastNotification, make(chan struct{})
	policy.lastNotification = done
	return func(send func() error) {
		defer close(done)
		if previous != nil {
			<-previous
		}
		if err := send(); err != nil {
			policy.PolicyMu.Lock()
			defer policy.PolicyMu.Unlock()
			policy.giveUpOutcomes(recorded)
		}
	}
}

// giveUpOutcomes stops waiting for the outcomes, by PCC rule, of a notification the SMF refused as a whole or did
// not answer. A decision queued after it has the rule as well, and takes its place; without one, the rule is sent
// again with the next decision. Until then a report of the rule is still taken for this outcome: an SMF that
// answered too late can have carried it out. The caller holds PolicyMu.
func (policy *UeSmPolicyData) giveUpOutcomes(recorded map[string]*pccRuleOutcome) {
	for id, outcome := range recorded {
		outcomes := policy.pccRuleOutcomes[id]
		n := slices.Index(outcomes, outcome)
		switch {
		case n < 0: // reported before the answer came, or the rule is gone
		case n == len(outcomes)-1:
			outcome.undelivered = true
		default:
			outcomes[n+1].replace(outcome)
			policy.pccRuleOutcomes[id] = slices.Delete(slices.Clone(outcomes), n, n+1)
		}
	}
}

// AwaitUndelivered records that the SMF is given, in answered, the PCC rules of which a notification did not reach
// it, and returns them, sorted, for their outcomes to be asked about. The caller holds PolicyMu.
func (policy *UeSmPolicyData) AwaitUndelivered(answered *models.SmPolicyDecision) (ruleIDs []string) {
	for id, outcomes := range policy.pccRuleOutcomes {
		if last := outcomes[len(outcomes)-1]; last.undelivered && answered.GetPccRules()[id] != nil {
			last.undelivered = false
			ruleIDs = append(ruleIDs, id)
		}
	}
	slices.Sort(ruleIDs)
	return ruleIDs
}

// AwaitsPccRuleOutcome tells whether the SMF has yet to report an outcome of the PCC rule. The caller holds
// PolicyMu.
func (policy *UeSmPolicyData) AwaitsPccRuleOutcome(pccRuleID string) bool {
	outcomes := policy.pccRuleOutcomes[pccRuleID]
	return len(outcomes) > 0 && !outcomes[0].undelivered
}

// samePccRule tells whether the PCC rule is the same in both decisions, with the QoS, traffic control, charging
// and usage monitoring data it refers to.
func samePccRule(id string, a, b *models.SmPolicyDecision) bool {
	rule := a.GetPccRules()[id]
	if !reflect.DeepEqual(rule, b.GetPccRules()[id]) {
		return false
	}
	return sameEntries(rule.GetRefQosData(), a.GetQosDecs(), b.GetQosDecs()) &&
		sameEntries(rule.GetRefTcData(), a.GetTraffContDecs(), b.GetTraffContDecs()) &&
		sameEntries(rule.GetRefChgData(), a.GetChgDecs(), b.GetChgDecs()) &&
		sameEntries(rule.GetRefUmData(), a.GetUmDecs(), b.GetUmDecs())
}

// sameEntries tells whether a and b have the same for each of ids.
func sameEntries[T any](ids []string, a, b map[string]*T) bool {
	return !slices.ContainsFunc(ids, func(id string) bool { return !reflect.DeepEqual(a[id], b[id]) })
}

// ConfirmPccRule records that the SMF enforces the PCC rule as the oldest notification with an outcome still
// awaited had it. It tells whether the application functions are to be told: not of a report only the PCF asked
// for. The caller holds PolicyMu.
func (policy *UeSmPolicyData) ConfirmPccRule(pccRuleID string) (tellAf bool) {
	outcomes := policy.pccRuleOutcomes[pccRuleID]
	if len(outcomes) == 0 {
		return true
	}
	if len(outcomes) == 1 {
		delete(policy.pccRuleOutcomes, pccRuleID)
	} else {
		policy.pccRuleOutcomes[pccRuleID] = outcomes[1:]
	}
	policy.acceptSharedData(pccRuleID)
	return outcomes[0].askedForAf
}

// RefusePccRules records that the SMF refused the modification of each of the PCC rules: the oldest with an
// outcome still awaited. One with a later modification stays as that one has it, which the SMF has yet to carry
// out, on the rule as it was before the refused one. The others are put back to what they were, which the SMF
// still enforces (TS 29.512, clause 4.2.4.15): left as modified, the next notification of the decision would
// ask for the refused modification again. It returns the rules of which no earlier version is known. The caller
// holds PolicyMu.
func (policy *UeSmPolicyData) RefusePccRules(pccRuleIDs []string) (unknown []string) {
	restoring := make(map[string]*pccRuleVersion)
	for _, id := range pccRuleIDs {
		outcomes := policy.pccRuleOutcomes[id]
		switch len(outcomes) {
		case 0:
			if restoring[id] == nil {
				unknown = append(unknown, id)
			}
		case 1:
			restoring[id] = outcomes[0].before
			delete(policy.pccRuleOutcomes, id)
		default:
			outcomes[1].before = outcomes[0].before
			policy.pccRuleOutcomes[id] = outcomes[1:]
		}
	}
	for _, id := range slices.Sorted(maps.Keys(restoring)) {
		if !policy.restorePccRule(id, restoring[id]) {
			unknown = append(unknown, id)
		}
	}
	policy.settleRefusedData()
	return unknown
}

// restorePccRule puts a PCC rule back to its version prior, with the data it refers to and what its QoS data holds
// of the aggregate budget. The charging and usage monitoring data, which rules share, is only recorded as refused:
// see settleRefusedData. It tells whether that version has the rule. The caller holds PolicyMu.
func (policy *UeSmPolicyData) restorePccRule(pccRuleID string, prior *pccRuleVersion) bool {
	decision := policy.PolicyDecision
	current := decision.GetPccRules()[pccRuleID]
	if current == nil || prior.decision.GetPccRules()[pccRuleID] == nil {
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

	for _, id := range current.GetRefChgData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefChgData) {
			delete(decision.GetChgDecs(), id)
		}
	}
	for _, id := range current.GetRefUmData() {
		if !referencedByARule(decision, id, (*models.PccRule).GetRefUmData) {
			delete(decision.GetUmDecs(), id)
		}
	}
	for _, data := range sharedDataOf(restored) {
		policy.refuseSharedData(pccRuleID, data, prior)
	}
	return true
}

// sharedDataOf is the charging and usage monitoring data the PCC rule refers to.
func sharedDataOf(rule *models.PccRule) []sharedData {
	var refs []sharedData
	for _, id := range rule.GetRefChgData() {
		refs = append(refs, sharedData{id: id})
	}
	for _, id := range rule.GetRefUmData() {
		refs = append(refs, sharedData{usage: true, id: id})
	}
	return refs
}

// compareSharedData orders shared data, for the data of several rules to be gone through in one order.
func compareSharedData(a, b sharedData) int {
	if a.usage != b.usage {
		if a.usage {
			return 1
		}
		return -1
	}
	return strings.Compare(a.id, b.id)
}

// sameIn tells whether a and b have the same for the data.
func (data sharedData) sameIn(a, b *models.SmPolicyDecision) bool {
	if data.usage {
		return reflect.DeepEqual(a.GetUmDecs()[data.id], b.GetUmDecs()[data.id])
	}
	return reflect.DeepEqual(a.GetChgDecs()[data.id], b.GetChgDecs()[data.id])
}

// refuseSharedData records that the SMF refused the modification of data for the PCC rule, whose version before it
// is prior. The SMF has the data once for all the rules that refer to it, so what it goes back to is the newest
// version the SMF enforces for one of them: prior, or one it accepted for another (see acceptSharedData).
//
// A rule that refused the data already, and has accepted none since, is still on the version that refusal
// recorded. Its prior was taken after that refusal, while the outcome for another rule kept the data as modified
// in the decision, so prior has the data as the SMF never had it for the rule, and is not taken. The caller holds
// PolicyMu.
func (policy *UeSmPolicyData) refuseSharedData(pccRuleID string, data sharedData, prior *pccRuleVersion) {
	refused, known := policy.refusedData[data]
	if !known {
		baseline := newer(prior, policy.acceptedData[data])
		delete(policy.acceptedData, data)
		if data.sameIn(baseline.decision, policy.PolicyDecision) {
			return
		}
		refused.before = baseline
	} else if !slices.Contains(refused.rules, pccRuleID) {
		refused.before = newer(refused.before, prior)
	}
	if policy.refusedData == nil {
		policy.refusedData = make(map[sharedData]refusedData)
	}
	if !slices.Contains(refused.rules, pccRuleID) {
		refused.rules = append(slices.Clone(refused.rules), pccRuleID)
	}
	policy.refusedData[data] = refused
}

// acceptSharedData records that the SMF accepted, for the PCC rule, the modification of the data it refers to: what
// a later one is refused for goes back to is that, unless the SMF accepted a newer one for another rule. It is
// recorded before any refusal too, for one can come later. The version accepted is the one the next outcome of the
// rule is awaited on, and the data accepted is what the rule refers to in it: a later modification can have put
// the rule on other data, and the data it leaves is still what another rule goes back to. With no outcome awaited,
// the rule has what the decision has, and keeps it (see settleRefusedData). The caller holds PolicyMu, and has
// settled the outcome.
func (policy *UeSmPolicyData) acceptSharedData(pccRuleID string) {
	current := sharedDataOf(policy.PolicyDecision.GetPccRules()[pccRuleID])
	var accepted *pccRuleVersion
	held := current
	if pending := policy.pccRuleOutcomes[pccRuleID]; len(pending) > 0 {
		accepted = pending[0].before
		held = sharedDataOf(accepted.decision.GetPccRules()[pccRuleID])
	}
	for _, data := range slices.Compact(slices.SortedFunc(slices.Values(append(slices.Clone(current), held...)), compareSharedData)) {
		refused, known := policy.refusedData[data]
		if !known {
			if accepted != nil && slices.Contains(held, data) {
				if policy.acceptedData == nil {
					policy.acceptedData = make(map[sharedData]*pccRuleVersion)
				}
				policy.acceptedData[data] = newer(policy.acceptedData[data], accepted)
			}
			continue
		}
		refused.rules = slices.DeleteFunc(slices.Clone(refused.rules), func(id string) bool { return id == pccRuleID })
		refused.before = newer(refused.before, accepted)
		policy.refusedData[data] = refused
	}
	policy.settleRefusedData()
}

// settleRefusedData puts back the shared data whose modification the SMF refused for every PCC rule that refers to
// it. What a rule has with no outcome open and no refusal is kept, for the SMF enforces it; while an outcome is
// open for a rule that refers to the data, or that a refusal would put back on it, the refusals of the others are:
// that outcome can still be an acceptance of a newer version. They can come in separate reports. A version
// accepted is forgotten once no outcome open can put a rule back on the data: no refusal can come. The caller
// holds PolicyMu.
func (policy *UeSmPolicyData) settleRefusedData() {
	decision := policy.PolicyDecision
	for data := range policy.acceptedData {
		if !policy.outcomeOpenFor(data) {
			delete(policy.acceptedData, data)
		}
	}
	for data, refused := range policy.refusedData {
		referred, kept := false, false
		for id, rule := range decision.GetPccRules() {
			if !slices.Contains(sharedDataOf(rule), data) {
				continue
			}
			referred = true
			if len(policy.pccRuleOutcomes[id]) == 0 && !slices.Contains(refused.rules, id) {
				kept = true
			}
		}
		if referred && !kept && policy.outcomeOpenFor(data) {
			continue
		}
		delete(policy.refusedData, data)
		if !referred || kept {
			continue
		}
		// A clone: the version may be the one of other data too.
		before := CloneSmPolicyDecisionContainers(*refused.before.decision)
		if data.usage {
			putBack(decision.GetUmDecs, decision.SetUmDecs, before.GetUmDecs(), data.id)
		} else {
			putBack(decision.GetChgDecs, decision.SetChgDecs, before.GetChgDecs(), data.id)
		}
	}
}

// outcomeOpenFor tells whether the SMF has yet to report an outcome of a PCC rule that refers to the shared data,
// as the decision has the rule or as a refusal of the outcome would put it back. The caller holds PolicyMu.
func (policy *UeSmPolicyData) outcomeOpenFor(data sharedData) bool {
	for id, outcomes := range policy.pccRuleOutcomes {
		if len(outcomes) == 0 {
			continue
		}
		if slices.Contains(sharedDataOf(policy.PolicyDecision.GetPccRules()[id]), data) ||
			slices.ContainsFunc(outcomes, func(outcome *pccRuleOutcome) bool {
				return slices.Contains(sharedDataOf(outcome.before.decision.GetPccRules()[id]), data)
			}) {
			return true
		}
	}
	return false
}

// hasRefusedData tells whether the PCC rule refers to shared data as the SMF refused it: with the outcome for
// another rule open, it is not back to what it was. The caller holds PolicyMu.
func (policy *UeSmPolicyData) hasRefusedData(rule *models.PccRule) bool {
	return slices.ContainsFunc(sharedDataOf(rule), func(data sharedData) bool {
		_, refused := policy.refusedData[data]
		return refused
	})
}

// LeaveOutRefusedData takes out of answered, a copy of the decision, the shared data the SMF refused a modification
// of while the outcome for another PCC rule is open (see settleRefusedData), unless answered has that rule, which
// needs it. The caller holds PolicyMu.
func (policy *UeSmPolicyData) LeaveOutRefusedData(answered *models.SmPolicyDecision) {
	for data, refused := range policy.refusedData {
		needed := false
		for id, rule := range answered.GetPccRules() {
			needed = needed || !slices.Contains(refused.rules, id) && slices.Contains(sharedDataOf(rule), data)
		}
		if needed {
			continue
		}
		if data.usage {
			delete(answered.GetUmDecs(), data.id)
		} else {
			delete(answered.GetChgDecs(), data.id)
		}
	}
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

// StopUsageMonitoring takes the usage monitoring data off the PCC rules, except what needed says something else
// needs on the rule, and out of the decision what no rule refers to any more, which is recorded in deleted for
// the SMF to be told of (see RemovePccRule). It tells whether it changed a rule. The caller holds PolicyMu.
func (policy *UeSmPolicyData) StopUsageMonitoring(pccRuleIDs []string, needed func(pccRuleID, umID string) bool,
	deleted *models.SmPolicyDecision,
) (changed bool) {
	decision := policy.PolicyDecision
	for _, pccRuleID := range slices.Sorted(slices.Values(pccRuleIDs)) {
		rule := decision.GetPccRules()[pccRuleID]
		var kept, stopped []string
		for _, id := range rule.GetRefUmData() {
			if needed(pccRuleID, id) {
				kept = append(kept, id)
			} else {
				stopped = append(stopped, id)
			}
		}
		if len(stopped) == 0 {
			continue
		}
		rule.SetRefUmData(kept)
		changed = true
		for _, id := range stopped {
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
	policy.settleRefusedData()
	return changed
}
