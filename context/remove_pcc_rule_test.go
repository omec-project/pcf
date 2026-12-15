// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// Sponsored connectivity gives the rules of every media of an application session the same charging and usage
// monitoring data. Removing the rule of one media leaves them for the rules that stay, and does not tell the
// SMF to remove them; removing the last rule that refers to them removes them, and tells the SMF.
func TestRemovePccRuleKeepsDataAnotherRuleRefersTo(t *testing.T) {
	const voice, video, chg, um = "rule-voice", "rule-video", "chg-1", "um-1"
	decision := models.NewSmPolicyDecision()
	rules := map[string]*models.PccRule{}
	for _, id := range []string{voice, video} {
		rule := models.NewPccRule(id)
		rule.SetRefChgData([]string{chg})
		rule.SetRefUmData([]string{um})
		rules[id] = rule
	}
	decision.SetPccRules(rules)
	decision.SetChgDecs(map[string]*models.ChargingData{chg: models.NewChargingData(chg)})
	decision.SetUmDecs(map[string]*models.UsageMonitoringData{um: models.NewUsageMonitoringData(um)})
	policy := &UeSmPolicyData{PolicyDecision: decision, PackFiltMapToPccRuleId: map[string]string{}}

	removed := models.NewSmPolicyDecisionWithDefaults()
	if err := policy.RemovePccRule(video, removed); err != nil {
		t.Fatal(err)
	}
	if _, ok := decision.GetChgDecs()[chg]; !ok {
		t.Error("the charging data the voice rule refers to was removed with the video rule")
	}
	if _, ok := decision.GetUmDecs()[um]; !ok {
		t.Error("the usage monitoring data the voice rule refers to was removed with the video rule")
	}
	if len(removed.GetChgDecs()) != 0 || len(removed.GetUmDecs()) != 0 {
		t.Errorf("the SMF is told to remove data the voice rule still refers to: %v %v", removed.GetChgDecs(), removed.GetUmDecs())
	}
	if rule, listed := removed.GetPccRules()[video]; !listed || rule != nil {
		t.Errorf("video rule: listed=%v %+v, want a NULL entry", listed, rule)
	}

	removed = models.NewSmPolicyDecisionWithDefaults()
	if err := policy.RemovePccRule(voice, removed); err != nil {
		t.Fatal(err)
	}
	if decision.HasChgDecs() || decision.HasUmDecs() {
		t.Errorf("charging %v and usage monitoring %v left after the last rule", decision.GetChgDecs(), decision.GetUmDecs())
	}
	if c, listed := removed.GetChgDecs()[chg]; !listed || c != nil {
		t.Errorf("charging data: listed=%v %+v, want a NULL entry", listed, c)
	}
	if u, listed := removed.GetUmDecs()[um]; !listed || u != nil {
		t.Errorf("usage monitoring data: listed=%v %+v, want a NULL entry", listed, u)
	}
}

// An explicit guarantee is granted in full or refused; an implicit one, a maximum rate asked without a
// guaranteed rate, is cut down to what the budget has left, but never below the explicit one.
func TestGrantGuarantee(t *testing.T) {
	for _, tc := range []struct {
		name    string
		remain  float64
		g       SharedGuarantee
		granted float64
		left    float64
		refused bool
	}{
		{"not asked", 100, SharedGuarantee{}, 0, 100, false},
		{"fits", 1000, SharedGuarantee{Asked: true, Explicit: 64, Implicit: 256}, 256, 744, false},
		{"implicit cut down", 200, SharedGuarantee{Asked: true, Explicit: 64, Implicit: 256}, 200, 0, false},
		{"explicit does not fit", 50, SharedGuarantee{Asked: true, Explicit: 64, Implicit: 256}, 0, 50, true},
		{"explicit larger does not fit", 200, SharedGuarantee{Asked: true, Explicit: 256, Implicit: 64}, 0, 200, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remain := tc.remain
			granted, err := grantGuarantee(&remain, tc.g)
			if (err != nil) != tc.refused || granted != tc.granted || (err == nil && remain != tc.left) {
				t.Errorf("granted %v left %v err %v, want %v left %v refused %v", granted, remain, err, tc.granted, tc.left, tc.refused)
			}
		})
	}
}
