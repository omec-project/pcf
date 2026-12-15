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

func newTestArp(priority int32, preemptCap models.PreemptionCapability, preemptVuln models.PreemptionVulnerability) *models.Arp {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(priority)
	arp.SetPreemptCap(preemptCap)
	arp.SetPreemptVuln(preemptVuln)
	return arp
}

func TestArpWithPriorityPreservesPreemption(t *testing.T) {
	src := newTestArp(9, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)

	arp := ArpWithPriority(src, 3)
	if arp == nil {
		t.Fatal("expected an ARP, got nil")
	}
	if got := arp.GetPriorityLevel(); got != 3 {
		t.Errorf("priority level: got %d, want 3", got)
	}
	if got := arp.GetPreemptCap(); got != models.PREEMPTIONCAPABILITY_MAY_PREEMPT {
		t.Errorf("pre-emption capability: got %q, want MAY_PREEMPT", got)
	}
	if got := arp.GetPreemptVuln(); got != models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE {
		t.Errorf("pre-emption vulnerability: got %q, want NOT_PREEMPTABLE", got)
	}
	if got := src.GetPriorityLevel(); got != 9 {
		t.Errorf("source ARP changed: priority level %d, want 9", got)
	}
	if ArpWithPriority(nil, 3) != nil {
		t.Error("expected nil for a nil ARP")
	}
}

// An ARP without pre-emption values cannot be sent (both are mandatory, TS 29.571 clause 5.5.4.1),
// so the copy fills them in from DefaultArp.
func TestCopyArpFillsInMissingPreemption(t *testing.T) {
	src := models.NewArpWithDefaults()
	src.SetPriorityLevel(4)

	arp := CopyArp(src)
	def := DefaultArp()
	if got := arp.GetPriorityLevel(); got != 4 {
		t.Errorf("priority level: got %d, want 4", got)
	}
	if arp.GetPreemptCap() != def.GetPreemptCap() || arp.GetPreemptVuln() != def.GetPreemptVuln() {
		t.Errorf("pre-emption: got %q/%q, want %q/%q", arp.GetPreemptCap(), arp.GetPreemptVuln(),
			def.GetPreemptCap(), def.GetPreemptVuln())
	}
}

func TestCreateQosDataUsesTheGivenArpOrTheDefault(t *testing.T) {
	arp := newTestArp(6, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	qosData := CreateQosData(1, 9, arp)
	if got := qosData.GetArp(); !sameArp(&got, arp) {
		t.Errorf("ARP: got %+v, want %+v", qosData.GetArp(), *arp)
	}
	storedArp, _ := qosData.GetArpOk()
	storedArp.SetPriorityLevel(1)
	if got := arp.GetPriorityLevel(); got != 6 {
		t.Errorf("QoS data shares the ARP it was given: priority level %d, want 6", got)
	}

	qosData = CreateQosData(2, 9, nil)
	def := DefaultArp()
	if got := qosData.GetArp(); !sameArp(&got, def) {
		t.Errorf("ARP without one given: got %+v, want %+v", qosData.GetArp(), *def)
	}
}

// sameArp compares two ARPs attribute by attribute. util.CompareViaJSON cannot be used for them: it
// reads exported fields only, and the priority level is an openapi.NullableInt32, whose fields are
// all unexported, so every priority level would compare equal.
func sameArp(a, b *models.Arp) bool {
	if a == nil || b == nil {
		return a == b
	}
	aPrio, aSet := a.GetPriorityLevelOk()
	bPrio, bSet := b.GetPriorityLevelOk()
	if aSet != bSet || (aSet && (aPrio == nil) != (bPrio == nil)) || (aPrio != nil && bPrio != nil && *aPrio != *bPrio) {
		return false
	}
	return a.GetPreemptCap() == b.GetPreemptCap() && a.GetPreemptVuln() == b.GetPreemptVuln()
}

// A priority level outside 1 to 15 (TS 29.571 clause 5.5.2) is not copied: CopyArp uses the one of
// DefaultArp, and ArpWithPriority keeps the one of the ARP it was given.
func TestArpPriorityLevelOutOfRange(t *testing.T) {
	for _, priority := range []int32{0, -1, 16, 99} {
		src := newTestArp(priority, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
		want := newTestArp(DefaultArp().GetPriorityLevel(), models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
		if got := CopyArp(src); !sameArp(got, want) {
			t.Errorf("CopyArp with priority level %d: got %+v, want %+v", priority, got, want)
		}

		base := newTestArp(6, models.PREEMPTIONCAPABILITY_NOT_PREEMPT, models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
		if got := ArpWithPriority(base, priority); !sameArp(got, base) {
			t.Errorf("ArpWithPriority with priority level %d: got %+v, want %+v", priority, got, base)
		}
	}
	for _, priority := range []int32{1, 15} {
		src := newTestArp(priority, models.PREEMPTIONCAPABILITY_MAY_PREEMPT, models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
		if got := CopyArp(src); !sameArp(got, src) {
			t.Errorf("CopyArp with priority level %d: got %+v, want %+v", priority, got, src)
		}
	}
}
