// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package util

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// The default 5QI at the mapping's call sites is only reached for a media type the map does not
// cover, so what keeps a valid media type off it is this map being total over the enum. A missing
// entry would otherwise surface as a 5QI of 0 — not an assigned value, and treated as GBR by the
// comparison the consumers of this table used before IsStandardisedGbr5QI.
func TestMediaTypeTo5qiMapCoversEveryMediaType(t *testing.T) {
	for _, medType := range models.AllowedMediaTypeEnumValues {
		fiveQI, ok := MediaTypeTo5qiMap[medType]
		if !ok {
			t.Errorf("media type %q has no 5QI, so it maps to 0", medType)

			continue
		}
		if fiveQI == 0 {
			t.Errorf("media type %q maps to a 5QI of 0, which TS 23.501 does not assign", medType)
		}
	}
}

// A rule installed for an application has no flows, and carries none of the flows a media component asks for:
// a search for those flows must not take it for theirs.
func TestGetPccRuleByFlowInfosSkipsARuleWithoutFlows(t *testing.T) {
	appRule := CreatePccRule(1, 1, nil, "app-1")
	flow := models.NewFlowInformationWithDefaults()
	flow.SetFlowDescription("permit out 17 from any to 10.45.0.2 49170")
	flows := []models.FlowInformation{*flow}
	if _, rule, found := GetPccRuleByFlowInfos(map[string]*models.PccRule{appRule.GetPccRuleId(): appRule}, flows); found {
		t.Errorf("found rule %+v, which has no flows", rule)
	}

	mediaRule := CreatePccRule(2, 2, flows, "")
	rules := map[string]*models.PccRule{appRule.GetPccRuleId(): appRule, mediaRule.GetPccRuleId(): mediaRule}
	if id, _, found := GetPccRuleByFlowInfos(rules, flows); !found || id != mediaRule.GetPccRuleId() {
		t.Errorf("found %q (%v), want the rule with the flows, %q", id, found, mediaRule.GetPccRuleId())
	}
}

// On N7 a flow is written "permit out" whichever way it goes, its direction given apart: the AF's "permit in" and
// "permit out" for the same addresses have one flow description. Media asking for both directions must not take
// up a rule that carries only the downlink, or the uplink filter is never installed.
func TestGetPccRuleByFlowInfosTellsTheDirectionsApart(t *testing.T) {
	flowOf := func(dir models.FlowDirectionRm) models.FlowInformation {
		flow := models.NewFlowInformationWithDefaults()
		flow.SetFlowDescription("permit out ip from any to any")
		flow.SetFlowDirection(dir)
		return *flow
	}
	downlink := flowOf(models.FLOWDIRECTIONRM_DOWNLINK)
	uplink := flowOf(models.FLOWDIRECTIONRM_UPLINK)
	downlinkRule := CreatePccRule(1, 1, []models.FlowInformation{downlink}, "")
	rules := map[string]*models.PccRule{downlinkRule.GetPccRuleId(): downlinkRule}

	if _, rule, found := GetPccRuleByFlowInfos(rules, []models.FlowInformation{downlink, uplink}); found {
		t.Errorf("both directions found rule %+v, which carries only the downlink", rule)
	}
	if _, rule, found := GetPccRuleByFlowInfos(rules, []models.FlowInformation{uplink}); found {
		t.Errorf("the uplink found rule %+v, which carries only the downlink", rule)
	}
	if id, _, found := GetPccRuleByFlowInfos(rules, []models.FlowInformation{downlink}); !found || id != downlinkRule.GetPccRuleId() {
		t.Errorf("the downlink found %q (%v), want %q", id, found, downlinkRule.GetPccRuleId())
	}

	// the same flow with another traffic class is another packet filter
	marked := downlink
	marked.SetTosTrafficClass("b8fc")
	if _, rule, found := GetPccRuleByFlowInfos(rules, []models.FlowInformation{marked}); found {
		t.Errorf("a flow with traffic class b8fc found rule %+v, whose flow has none", rule)
	}
}
