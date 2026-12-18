// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// enforcedRate is the rate of a rule the SMF enforces, before the modifications of it that fail, and modifiedRate
// and latestRate those it is modified to, in this order.
const (
	enforcedRate = "100 Kbps"
	modifiedRate = "400 Kbps"
	latestRate   = "700 Kbps"
)

// debitedRule is a policy whose rule testPccRuleID holds kbps of a budget of 1000 in each direction.
func debitedRule(t *testing.T, rate string) (policy *UeSmPolicyData, remainUl, remainDl *float64) {
	t.Helper()
	remainUl, remainDl = new(1000.0), new(1000.0)
	policy = newPolicyHoldingGbrRule(1, "", "", remainUl, remainDl)
	setRates(t, policy, rate)
	policy.ConfirmPccRule(testPccRuleID)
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
	if asked := record(policy.PolicyDecision, nil); !slices.Equal(asked, []string{testPccRuleID}) {
		t.Errorf("the SMF is asked about %v, want the modified rule", asked)
	}
}

// refuse has the SMF refuse the modification of the rule and tells whether an earlier version was known.
func refuse(policy *UeSmPolicyData) bool {
	return len(policy.RefusePccRules([]string{testPccRuleID})) == 0
}

func gbrOf(policy *UeSmPolicyData) string {
	return policy.PolicyDecision.GetQosDecs()[testQosID].GetGbrUl()
}

func TestRefusePccRulesPutsBackTheRatesAndTheBudget(t *testing.T) {
	policy, remainUl, remainDl := debitedRule(t, enforcedRate)
	setRates(t, policy, modifiedRate)

	if !refuse(policy) {
		t.Fatal("no version of the rule to go back to")
	}
	if got := gbrOf(policy); got != enforcedRate {
		t.Errorf("GBR = %q, want the 100 Kbps the SMF enforces", got)
	}
	if *remainUl != 900 || *remainDl != 900 {
		t.Errorf("budget ul=%v dl=%v, want 900 each", *remainUl, *remainDl)
	}
	if refuse(policy) {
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
func TestRefusePccRulesTakesARateThatNoLongerFits(t *testing.T) {
	policy, remainUl, _ := debitedRule(t, "800 Kbps")
	setRates(t, policy, enforcedRate)
	other := models.QosData{QosId: "other"}
	other.SetGbrUl("900 Kbps")
	other.SetGbrDl("900 Kbps")
	if err := policy.DebitForAuthorizedQos(&other, true, true); err != nil {
		t.Fatal(err)
	}

	refuse(policy)

	if *remainUl != -700 {
		t.Errorf("budget = %v, want -700: 800 and 900 of 1000 are guaranteed", *remainUl)
	}
	policy.IncreaseRemainGBR("other")
	if *remainUl != 200 {
		t.Errorf("budget = %v once the other is gone, want 200", *remainUl)
	}
}

func TestAConfirmedRuleHasNothingToGoBackTo(t *testing.T) {
	policy, _, _ := debitedRule(t, enforcedRate)
	setRates(t, policy, modifiedRate)
	policy.ConfirmPccRule(testPccRuleID)
	if refuse(policy) || gbrOf(policy) != modifiedRate {
		t.Errorf("GBR = %q, want the confirmed 400 Kbps", gbrOf(policy))
	}
}

// A request that leaves a rule as it was awaits an outcome of it only if what it sends repeats a modification the
// SMF has yet to answer, or an application function asks.
func TestTrackPccRuleChangesAwaitsWhatItSends(t *testing.T) {
	policy, _, _ := debitedRule(t, enforcedRate)
	if asked := policy.TrackPccRuleChanges()(policy.PolicyDecision, nil); len(asked) != 0 {
		t.Errorf("the SMF is asked about %v, want none", asked)
	}

	setRates(t, policy, modifiedRate)
	if asked := policy.TrackPccRuleChanges()(policy.PolicyDecision, nil); len(asked) != 1 {
		t.Errorf("the SMF is asked about %v, want the rule whose modification is repeated", asked)
	}
	if !refuse(policy) || gbrOf(policy) != modifiedRate {
		t.Errorf("GBR = %q, want the 400 Kbps the second notification asks for", gbrOf(policy))
	}
	if !refuse(policy) || gbrOf(policy) != enforcedRate {
		t.Errorf("GBR = %q, want %s once that is refused too", gbrOf(policy), enforcedRate)
	}

	policy.TrackPccRuleChanges()(policy.PolicyDecision, []string{testPccRuleID})
	if !policy.ConfirmPccRule(testPccRuleID) {
		t.Error("the application function that asked is not told")
	}
	setRates(t, policy, modifiedRate)
	if policy.ConfirmPccRule(testPccRuleID) {
		t.Error("the application functions are told of what only the PCF asked about")
	}
}

// The SMF can hold modifications behind another, and answers them in order: wherever the refusals fall, the rule
// ends as the last one it accepted has it.
func TestTheOutcomesOfUnresolvedModifications(t *testing.T) {
	rates := []string{enforcedRate, modifiedRate, latestRate, "200 Kbps"}
	for accepted := range 8 {
		t.Run(fmt.Sprintf("%03b", accepted), func(t *testing.T) {
			policy, remainUl, remainDl := debitedRule(t, rates[0])
			want := rates[0]
			for n, rate := range rates[1:] {
				setRates(t, policy, rate)
				if accepted&(1<<n) != 0 {
					want = rate
				}
			}

			for n := range rates[1:] {
				if accepted&(1<<n) != 0 {
					policy.ConfirmPccRule(testPccRuleID)
				} else if !refuse(policy) {
					t.Errorf("refusal %d: no version known", n+1)
				}
			}

			if got := gbrOf(policy); got != want {
				t.Errorf("GBR = %q, want the %s the SMF enforces", got, want)
			}
			kbps, err := ConvertBitRateToKbps(want)
			if err != nil {
				t.Fatal(err)
			}
			if *remainUl != 1000-kbps || *remainDl != 1000-kbps {
				t.Errorf("budget ul=%v dl=%v, want %v each", *remainUl, *remainDl, 1000-kbps)
			}
			if policy.AwaitsPccRuleOutcome(testPccRuleID) {
				t.Error("an outcome is still awaited")
			}
		})
	}
}

// However many modifications the SMF holds, the refusals of all of them leave the rule as it was before the first.
func TestNoAwaitedOutcomeIsDropped(t *testing.T) {
	policy, remainUl, _ := debitedRule(t, enforcedRate)
	const modifications = 20
	for n := range modifications {
		setRates(t, policy, fmt.Sprintf("%d Kbps", 200+n))
	}
	for range modifications {
		refuse(policy)
	}
	if got := gbrOf(policy); got != enforcedRate || *remainUl != 900 {
		t.Errorf("GBR = %q with %v left, want %s and 900", got, *remainUl, enforcedRate)
	}
}

var errNotDelivered = errors.New("the SMF did not get it")

// queued modifies the rule and queues its notification.
func queued(t *testing.T, policy *UeSmPolicyData, rate string) (deliver func(send func() error)) {
	t.Helper()
	setRates(t, policy, rate)
	return policy.QueueNotification([]string{testPccRuleID})
}

func delivered() error { return nil }

func notDelivered() error { return errNotDelivered }

// No report comes of a notification that did not reach the SMF, so none is waited for: the next report is of the
// next notification, and its refusal leaves the rule as it was before both.
func TestAnUndeliveredModificationIsNotAwaited(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first        func() error
		queuedBefore bool // the second is queued before the first is sent
		accepted     bool
		want         string
	}{
		{"refused", notDelivered, false, false, enforcedRate},
		{"accepted", notDelivered, false, true, latestRate},
		{"refused, queued behind it", notDelivered, true, false, enforcedRate},
		{"accepted, queued behind it", notDelivered, true, true, latestRate},
		{"delivered, then refused", delivered, true, false, latestRate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, _, _ := debitedRule(t, enforcedRate)
			first := queued(t, policy, modifiedRate)
			if !tc.queuedBefore {
				first(tc.first)
				if policy.AwaitsPccRuleOutcome(testPccRuleID) {
					t.Error("the outcome of the undelivered modification is awaited")
				}
			}
			second := queued(t, policy, latestRate)
			if tc.queuedBefore {
				first(tc.first)
			}
			second(delivered)

			if tc.accepted {
				policy.ConfirmPccRule(testPccRuleID)
			} else if !refuse(policy) {
				t.Error("no version of the rule to go back to")
			}

			if got := gbrOf(policy); got != tc.want {
				t.Errorf("GBR = %q, want %q", got, tc.want)
			}
			if got, want := policy.AwaitsPccRuleOutcome(testPccRuleID), tc.name == "delivered, then refused"; got != want {
				t.Errorf("an outcome is awaited = %v, want %v", got, want)
			}
		})
	}
}

// The next answer gives the SMF a modification it did not get, once, and its outcome is then awaited.
func TestAwaitUndeliveredAsksAboutWhatIsSentAgain(t *testing.T) {
	policy, _, _ := debitedRule(t, enforcedRate)
	policy.TrackPccRuleChanges()(policy.PolicyDecision, []string{testPccRuleID})
	policy.QueueNotification([]string{testPccRuleID})(notDelivered)

	if asked := policy.AwaitUndelivered(models.NewSmPolicyDecisionWithDefaults()); len(asked) != 0 {
		t.Errorf("the SMF is asked about %v, which it is not given", asked)
	}
	if asked := policy.AwaitUndelivered(policy.PolicyDecision); !slices.Equal(asked, []string{testPccRuleID}) {
		t.Errorf("the SMF is asked about %v, want the rule", asked)
	}
	if asked := policy.AwaitUndelivered(policy.PolicyDecision); len(asked) != 0 {
		t.Errorf("the SMF is asked about %v again", asked)
	}
	if !policy.ConfirmPccRule(testPccRuleID) {
		t.Error("the application function that asked is not told")
	}
}

// An SMF that answers too late can have carried the modification out, and reports it.
func TestALateReportOfAnUnansweredModificationCounts(t *testing.T) {
	policy, _, _ := debitedRule(t, enforcedRate)
	queued(t, policy, modifiedRate)(notDelivered)
	if !refuse(policy) || gbrOf(policy) != enforcedRate {
		t.Errorf("GBR = %q, want %s", gbrOf(policy), enforcedRate)
	}
}

// Notifications are delivered in the order they are queued in, whichever goroutine gets there first.
func TestNotificationsAreDeliveredInOrder(t *testing.T) {
	policy, _, _ := debitedRule(t, enforcedRate)
	const notifications = 5
	delivers := make([]func(func() error), notifications)
	for n := range delivers {
		delivers[n] = policy.QueueNotification(nil)
	}
	var order []int // no lock: delivery is what serializes the writes
	var wg sync.WaitGroup
	for n := notifications - 1; n >= 0; n-- {
		started := make(chan struct{})
		wg.Go(func() {
			close(started)
			delivers[n](func() error {
				order = append(order, n)
				if n == 1 {
					return errNotDelivered // which does not hold up the others
				}
				return nil
			})
		})
		<-started
	}
	wg.Wait()
	if !slices.Equal(order, []int{0, 1, 2, 3, 4}) {
		t.Errorf("delivered in the order %v", order)
	}
}

// Rules share charging and usage monitoring data, which goes back to what it was once no rule keeps the new,
// whether the SMF reports on them together or one by one.
func TestRefusePccRulesPutsBackSharedData(t *testing.T) {
	const other, um, chg = "rule-2", "um", "chg"
	refuseBoth := func(policy *UeSmPolicyData) { policy.RefusePccRules([]string{testPccRuleID, other}) }
	refuseOne := func(id string) func(*UeSmPolicyData) {
		return func(policy *UeSmPolicyData) { policy.RefusePccRules([]string{id}) }
	}
	accept := func(id string) func(*UeSmPolicyData) {
		return func(policy *UeSmPolicyData) { policy.ConfirmPccRule(id) }
	}
	remove := func(id string) func(*UeSmPolicyData) {
		return func(policy *UeSmPolicyData) {
			if err := policy.RemovePccRule(id, nil); err != nil {
				t.Error(err)
			}
		}
	}
	for _, tc := range []struct {
		name    string
		changes []int64
		// early come after the first change, before the others are made.
		early   []func(*UeSmPolicyData)
		reports []func(*UeSmPolicyData)
		want    int64
	}{
		{"every rule refused", []int64{200}, nil, []func(*UeSmPolicyData){refuseBoth}, 100},
		{"every rule refused, one by one", []int64{200}, nil, []func(*UeSmPolicyData){refuseOne(testPccRuleID), refuseOne(other)}, 100},
		{"the outcome for another open", []int64{200}, nil, []func(*UeSmPolicyData){refuseOne(testPccRuleID)}, 200},
		{"another rule keeps it", []int64{200}, nil, []func(*UeSmPolicyData){refuseOne(testPccRuleID), accept(other)}, 200},
		{"another rule has it already", []int64{200}, nil, []func(*UeSmPolicyData){accept(other), refuseOne(testPccRuleID)}, 200},
		{"the other rule goes", []int64{200}, nil, []func(*UeSmPolicyData){refuseOne(testPccRuleID), remove(other)}, 100},
		{"two changes, all refused", []int64{200, 300}, nil, []func(*UeSmPolicyData){
			refuseOne(testPccRuleID), refuseOne(testPccRuleID), refuseOne(other), refuseOne(other),
		}, 100},
		{"two changes, the first accepted for one", []int64{200, 300}, nil, []func(*UeSmPolicyData){
			refuseOne(testPccRuleID), refuseOne(testPccRuleID), accept(other), refuseOne(other),
		}, 200},
		// The newest version accepted for either rule is what the SMF has, in whichever order the reports come.
		{"three changes, two accepted for one first", []int64{200, 300, 400}, nil, []func(*UeSmPolicyData){
			accept(testPccRuleID), accept(testPccRuleID), refuseOne(testPccRuleID),
			accept(other), refuseOne(other), refuseOne(other),
		}, 300},
		{"three changes, two accepted for one last", []int64{200, 300, 400}, nil, []func(*UeSmPolicyData){
			accept(other), refuseOne(other), refuseOne(other),
			accept(testPccRuleID), accept(testPccRuleID), refuseOne(testPccRuleID),
		}, 300},
		{"three changes, accepted for one before any refusal", []int64{200, 300, 400}, nil, []func(*UeSmPolicyData){
			accept(other), accept(other),
			refuseOne(testPccRuleID), refuseOne(testPccRuleID), refuseOne(testPccRuleID), refuseOne(other),
		}, 300},
		// A rule that refused the first change is sent the second while the other's outcome is open. Its version
		// before the second has the data as the decision had it, which the SMF never took for that rule: what both
		// refusing the second puts back is the first's version.
		{
			"refused for one before the second change, then all refused",
			[]int64{200, 300},
			[]func(*UeSmPolicyData){refuseOne(testPccRuleID)},
			[]func(*UeSmPolicyData){refuseOne(other), refuseOne(testPccRuleID), refuseOne(other)},
			100,
		},
		{
			"refused for one before the second change, the first accepted for the other",
			[]int64{200, 300},
			[]func(*UeSmPolicyData){refuseOne(testPccRuleID)},
			[]func(*UeSmPolicyData){accept(other), refuseOne(testPccRuleID), refuseOne(other)},
			200,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, _, _ := debitedRule(t, enforcedRate)
			decision := policy.PolicyDecision
			decision.GetPccRules()[other] = models.NewPccRule(other)
			for _, rule := range decision.GetPccRules() {
				rule.SetRefUmData([]string{um})
				rule.SetRefChgData([]string{chg})
			}
			set := func(volume int64) {
				umData, chgData := models.NewUsageMonitoringData(um), models.NewChargingData(chg)
				umData.SetVolumeThreshold(volume)
				chgData.SetSponsorId(fmt.Sprint(volume))
				decision.SetUmDecs(map[string]*models.UsageMonitoringData{um: umData})
				decision.SetChgDecs(map[string]*models.ChargingData{chg: chgData})
			}
			set(100)
			for n, volume := range tc.changes {
				record := policy.TrackPccRuleChanges()
				set(volume)
				if asked := record(decision, nil); len(asked) != 2 {
					t.Fatalf("the SMF is asked about %v, want both rules", asked)
				}
				if n == 0 {
					for _, report := range tc.early {
						report(policy)
					}
				}
			}

			for _, report := range tc.reports {
				report(policy)
			}

			if got := decision.GetUmDecs()[um].GetVolumeThreshold(); got != tc.want {
				t.Errorf("threshold = %d, want %d", got, tc.want)
			}
			if got := decision.GetChgDecs()[chg].GetSponsorId(); got != fmt.Sprint(tc.want) {
				t.Errorf("sponsor = %q, want %d", got, tc.want)
			}
		})
	}
}

// A budget a restored rule left below zero grants nothing, and is still short of what it was.
func TestABudgetBelowZeroGrantsNothing(t *testing.T) {
	zero := ConvertBitRateToString(0)
	for _, tc := range []struct {
		name  string
		grant func(*UeSmPolicyData, *models.QosData) error
	}{
		{"new rule", func(policy *UeSmPolicyData, qos *models.QosData) error {
			return policy.DebitForAuthorizedQos(qos, true, true)
		}},
		{"shared rule", func(policy *UeSmPolicyData, qos *models.QosData) error {
			asked := SharedGuarantee{Asked: true, Implicit: 100}
			return policy.ReauthorizeSharedQos(qos, asked, asked)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, remainUl, remainDl := debitedRule(t, enforcedRate)
			*remainUl, *remainDl = -700, -700
			media := models.QosData{QosId: "media"}
			media.SetMaxbrUl(enforcedRate)
			media.SetMaxbrDl(enforcedRate)

			if err := tc.grant(policy, &media); err != nil {
				t.Fatal(err)
			}

			if media.GetGbrUl() != zero || media.GetGbrDl() != zero {
				t.Errorf("granted ul=%q dl=%q, want %q", media.GetGbrUl(), media.GetGbrDl(), zero)
			}
			if *remainUl != -700 || *remainDl != -700 {
				t.Errorf("budget ul=%v dl=%v, want -700 each", *remainUl, *remainDl)
			}
			policy.IncreaseRemainGBR("media")
			if *remainUl != -700 || *remainDl != -700 {
				t.Errorf("after the media goes: budget ul=%v dl=%v, want -700 each", *remainUl, *remainDl)
			}
			explicit := models.QosData{QosId: "explicit"}
			explicit.SetGbrUl("1 Kbps")
			if err := policy.DebitForAuthorizedQos(&explicit, true, false); err == nil {
				t.Error("a guaranteed rate was granted from a budget below zero")
			}
		})
	}
}

// Two rules share charging data, which is changed, and then both are put on other charging data. The SMF accepts
// both for one rule and refuses both for the other, which goes back to the first: the SMF has it as accepted for the
// first rule, changed. The acceptance used to be recorded for the data the rule had in the decision, the new data,
// and forgotten once no rule there referred to the old: the other rule went back to it unchanged. Whichever way the
// reports come, what the other rule goes back to is what the SMF has.
func TestARuleGoesBackToSharedDataAsAcceptedForAnotherThatLeftIt(t *testing.T) {
	const other, chg, newChg = "rule-2", "chg", "chg-2"
	accept := func(id string) func(*UeSmPolicyData) {
		return func(policy *UeSmPolicyData) { policy.ConfirmPccRule(id) }
	}
	refuse := func(id string) func(*UeSmPolicyData) {
		return func(policy *UeSmPolicyData) { policy.RefusePccRules([]string{id}) }
	}
	for _, tc := range []struct {
		name    string
		reports []func(*UeSmPolicyData)
		want    string // the sponsor of chg, as testPccRuleID refers to it
	}{
		{"one rule accepts both, the other refuses both", []func(*UeSmPolicyData){
			accept(other), refuse(testPccRuleID), accept(other), refuse(testPccRuleID),
		}, "200"},
		{"the refusals first", []func(*UeSmPolicyData){
			refuse(testPccRuleID), refuse(testPccRuleID), accept(other), accept(other),
		}, "200"},
		{"both refuse the second", []func(*UeSmPolicyData){
			accept(other), refuse(testPccRuleID), refuse(testPccRuleID), refuse(other),
		}, "200"},
		{"both refuse both", []func(*UeSmPolicyData){
			refuse(other), refuse(testPccRuleID), refuse(testPccRuleID), refuse(other),
		}, "100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy, _, _ := debitedRule(t, enforcedRate)
			decision := policy.PolicyDecision
			decision.GetPccRules()[other] = models.NewPccRule(other)
			sponsored := func(id, sponsor string) *models.ChargingData {
				data := models.NewChargingData(id)
				data.SetSponsorId(sponsor)
				return data
			}
			for _, rule := range decision.GetPccRules() {
				rule.SetRefChgData([]string{chg})
			}
			decision.SetChgDecs(map[string]*models.ChargingData{chg: sponsored(chg, "100")})

			record := policy.TrackPccRuleChanges()
			decision.SetChgDecs(map[string]*models.ChargingData{chg: sponsored(chg, "200")})
			if asked := record(decision, nil); len(asked) != 2 {
				t.Fatalf("the SMF is asked about %v, want both rules", asked)
			}
			record = policy.TrackPccRuleChanges()
			for _, rule := range decision.GetPccRules() {
				rule.SetRefChgData([]string{newChg})
			}
			decision.SetChgDecs(map[string]*models.ChargingData{newChg: sponsored(newChg, "300")})
			if asked := record(decision, nil); len(asked) != 2 {
				t.Fatalf("the SMF is asked about %v, want both rules", asked)
			}

			for _, report := range tc.reports {
				report(policy)
			}

			if refs := decision.GetPccRules()[testPccRuleID].GetRefChgData(); !slices.Equal(refs, []string{chg}) {
				t.Fatalf("the rule refers to %v, want it back on %s", refs, chg)
			}
			if got := decision.GetChgDecs()[chg].GetSponsorId(); got != tc.want {
				t.Errorf("sponsor = %q, want %q", got, tc.want)
			}
		})
	}
}
