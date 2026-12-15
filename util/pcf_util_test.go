// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package util

import (
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

type comparisonKey struct {
	Sst int32
	Sd  string
}

func TestCompareViaJSONWithTypedMapKeys(t *testing.T) {
	expected := map[comparisonKey]map[string]int{
		{Sst: 1, Sd: "010203"}: {"a": 1},
	}
	actual := map[comparisonKey]map[string]int{
		{Sst: 1, Sd: "010203"}: {"a": 1},
	}

	if !CompareViaJSON(expected, actual) {
		t.Fatal("expected CompareViaJSON to treat identical typed-key maps as equal")
	}
}

func TestCompareViaJSONDetectsTypedMapKeyDifferences(t *testing.T) {
	expected := map[comparisonKey]map[string]int{
		{Sst: 1, Sd: "010203"}: {"a": 1},
	}
	actual := map[comparisonKey]map[string]int{
		{Sst: 2, Sd: "010203"}: {"a": 1},
	}

	if CompareViaJSON(expected, actual) {
		t.Fatal("expected CompareViaJSON to detect different typed-key maps")
	}
}

// TestDeepCopyViaJSONPreservesNullableField checks that DeepCopyViaJSON preserves openapi
// Nullable* fields. Those types keep their state in unexported fields with only JSON
// marshalers, so reflection- or gob-based copying would silently drop them; the JSON
// round-trip honours their MarshalJSON/UnmarshalJSON.
func TestDeepCopyViaJSONPreservesNullableField(t *testing.T) {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(5)
	arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	src := models.QosData{}
	src.SetQosId("qos1")
	src.SetMaxbrUl("100 Mbps")
	src.SetArp(*arp)

	var cp models.QosData
	if err := DeepCopyViaJSON(src, &cp); err != nil {
		t.Fatalf("DeepCopyViaJSON failed: %v", err)
	}

	if v, _ := cp.GetMaxbrUlOk(); v == nil || *v != "100 Mbps" {
		t.Errorf("MaxbrUl (NullableString) lost in copy: got %v, want \"100 Mbps\"", v)
	}
	arp, ok := cp.GetArpOk()
	if !ok {
		t.Fatal("Arp lost in copy")
	}
	if v, _ := arp.GetPriorityLevelOk(); v == nil || *v != 5 {
		t.Errorf("Arp.PriorityLevel (NullableInt32) lost in copy: got %v, want 5", v)
	}
}

func resetNudrClientCache() {
	nudrClientMu.Lock()
	defer nudrClientMu.Unlock()
	cachedNudrClient = nil
	cachedNudrUri = ""
}

func TestGetNudrClientReturnsSamePointerForSameURI(t *testing.T) {
	resetNudrClientCache()
	const uri = "https://udr.example:29504"
	c1 := GetNudrClient(uri)
	c2 := GetNudrClient(uri)
	if c1 != c2 {
		t.Error("expected the same *APIClient pointer for repeated calls with the same URI")
	}
}

func TestGetNudrClientReturnsDifferentPointerForDifferentURI(t *testing.T) {
	resetNudrClientCache()
	c1 := GetNudrClient("https://udr1.example:29504")
	c2 := GetNudrClient("https://udr2.example:29504")
	if c1 == c2 {
		t.Error("expected a different *APIClient pointer when the URI changes")
	}
}

// MCPTT-Preemption counts only with MCPTT and PrioritySharing, which TS 29.514 table 5.8-1 says it
// requires: features 9, 11 and 12 are bits 0, 2 and 3 of the second to last octet.
func TestCheckMCPTTPreemption(t *testing.T) {
	testCases := []struct {
		suppFeat string
		want     bool
	}{
		{suppFeat: "0d00", want: true},  // 9, 11 and 12
		{suppFeat: "0fff", want: true},  // 1 to 12
		{suppFeat: "0800", want: false}, // 12 alone
		{suppFeat: "0900", want: false}, // 9 and 12, no PrioritySharing
		{suppFeat: "0c00", want: false}, // 11 and 12, no MCPTT
		{suppFeat: "0500", want: false}, // 9 and 11, no MCPTT-Preemption
		{suppFeat: "d00", want: true},   // odd length: 9, 11 and 12
		{suppFeat: "800", want: false},  // odd length: 12 alone
		{suppFeat: "", want: false},
		{suppFeat: "zz", want: false},
	}
	for _, tc := range testCases {
		if got := CheckMCPTTPreemption(tc.suppFeat); got != tc.want {
			t.Errorf("CheckMCPTTPreemption(%q) = %v, want %v", tc.suppFeat, got, tc.want)
		}
	}
}

// A SupportedFeatures string may have an odd number of characters, each standing for 4 features
// (TS 29.571 clause 5.2.2): "800" supports feature 12 as "0800" does.
func TestCheckSuppFeatOddLength(t *testing.T) {
	testCases := []struct {
		suppFeat string
		number   int
		want     bool
	}{
		{suppFeat: "800", number: 12, want: true},
		{suppFeat: "0800", number: 12, want: true},
		{suppFeat: "800", number: 4, want: false},
		{suppFeat: "1", number: 1, want: true},
		{suppFeat: "1", number: 2, want: false},
		{suppFeat: "f", number: 5, want: false},
		{suppFeat: "x0", number: 1, want: false},
	}
	for _, tc := range testCases {
		if got := CheckSuppFeat(tc.suppFeat, tc.number); got != tc.want {
			t.Errorf("CheckSuppFeat(%q, %d) = %v, want %v", tc.suppFeat, tc.number, got, tc.want)
		}
	}
}
