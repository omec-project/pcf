// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
)

const (
	testUeIp = "10.45.0.2"

	// 128 Kbps for the RTP flow and for the RTCP flow of a voice stream, as the AF asks, added up
	voiceRate = "256.000000 Kbps"

	// rates the cases below expect, as the PCF states them
	videoWithRtcpRate = "2150.400000 Kbps" // 2048 Kbps of video and 5% of it for RTCP
	rate1024Kbps      = "1024.000000 Kbps"
	rate64Kbps        = "64.000000 Kbps"
)

// rtpFlow and rtcpFlow are the sub components an IMS call has for a media stream: the flows of the stream
// and of its RTCP, each as a downlink "out" and an uplink "in" description.
func rtpFlow(fNum int32, port, bandwidth string) models.MediaSubComponent {
	sub := models.MediaSubComponent{
		FNum:      fNum,
		FStatus:   models.FLOWSTATUS_ENABLED.Ptr(),
		FlowUsage: models.FLOWUSAGE_NO_INFO.Ptr(),
		FDescs: []string{
			"permit out 17 from any to " + testUeIp + " " + port,
			"permit in 17 from " + testUeIp + " " + port + " to any",
		},
	}
	if bandwidth != "" {
		sub.SetMarBwDl(bandwidth)
		sub.SetMarBwUl(bandwidth)
	}
	return sub
}

func rtcpFlow(port, bandwidth string) models.MediaSubComponent {
	sub := rtpFlow(2, port, bandwidth)
	sub.SetFlowUsage(models.FLOWUSAGE_RTCP)
	return sub
}

func mediaComp(medType models.MediaType, marBw, mirBw string) *models.MediaComponent {
	comp := models.NewMediaComponentWithDefaults()
	comp.SetFStatus(models.FLOWSTATUS_ENABLED)
	comp.SetMedType(medType)
	if marBw != "" {
		comp.SetMarBwDl(marBw)
		comp.SetMarBwUl(marBw)
	}
	if mirBw != "" {
		comp.SetMirBwDl(mirBw)
		comp.SetMirBwUl(mirBw)
	}
	return comp
}

// permutations calls f with every ordering of subs.
func permutations(subs []models.MediaSubComponent, f func([]models.MediaSubComponent)) {
	var permute func(k int)
	work := slices.Clone(subs)
	permute = func(k int) {
		if k == len(work) {
			f(slices.Clone(work))
			return
		}
		for i := k; i < len(work); i++ {
			work[k], work[i] = work[i], work[k]
			permute(k + 1)
			work[k], work[i] = work[i], work[k]
		}
	}
	permute(0)
}

func TestUpdateQosInMedSubCompsSumsTheBandwidthOfEveryFlow(t *testing.T) {
	cases := []struct {
		name         string
		comp         *models.MediaComponent
		subs         []models.MediaSubComponent
		maxDl, maxUl string // "" when no rate is set
		gbrDl, gbrUl string
	}{
		{
			name:  "the bandwidth is on the sub components, as the AF and the n5 proxy send it (voice)",
			comp:  mediaComp(models.MEDIATYPE_AUDIO, "", ""),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49170", "128 Kbps"), rtcpFlow("49171", "128 Kbps")},
			maxDl: voiceRate, maxUl: voiceRate,
		},
		{
			name:  "the bandwidth is on the sub components (video)",
			comp:  mediaComp(models.MEDIATYPE_VIDEO, "", ""),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps")},
			maxDl: "2176.000000 Kbps", maxUl: "2176.000000 Kbps",
		},
		{
			name:  "the bandwidth is on the media component only: the media takes it, RTCP takes 5%",
			comp:  mediaComp(models.MEDIATYPE_VIDEO, "2048 Kbps", ""),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49180", ""), rtcpFlow("49181", "")},
			maxDl: videoWithRtcpRate, maxUl: videoWithRtcpRate,
		},
		{
			name:  "a sub component's own bandwidth is used instead of the media component's, not added to it",
			comp:  mediaComp(models.MEDIATYPE_VIDEO, "1000 Kbps", ""),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "")},
			maxDl: "2098.000000 Kbps", maxUl: "2098.000000 Kbps", // 2048 + 5% of 1000
		},
		{
			name: "one sub component, bandwidth on the media component, different in each direction",
			comp: func() *models.MediaComponent {
				c := mediaComp(models.MEDIATYPE_AUDIO, "", "")
				c.SetMarBwUl("1 Mbps")
				c.SetMarBwDl("2 Mbps")
				return c
			}(),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49170", "")},
			maxDl: "2048.000000 Kbps", maxUl: rate1024Kbps,
		},
		{
			name:  "a minimum bandwidth of the media component is the guaranteed rate",
			comp:  mediaComp(models.MEDIATYPE_AUDIO, "", "64 Kbps"),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49170", "128 Kbps"), rtcpFlow("49171", "128 Kbps")},
			maxDl: voiceRate, maxUl: voiceRate,
			gbrDl: rate64Kbps, gbrUl: rate64Kbps,
		},
		{
			// TS 29.513 clause 7.3.3: the media component's bandwidths are those of the media component as a
			// whole, not of each of its flows
			name:  "two RTP sub components count the minimum bandwidth of the media component once",
			comp:  mediaComp(models.MEDIATYPE_VIDEO, "", "64 Kbps"),
			subs:  []models.MediaSubComponent{rtpFlow(1, "49180", "1024 Kbps"), rtcpFlow("49181", "64 Kbps"), rtpFlow(3, "49182", "512 Kbps")},
			maxDl: "1600.000000 Kbps", maxUl: "1600.000000 Kbps",
			gbrDl: rate64Kbps, gbrUl: rate64Kbps,
		},
		{
			name: "two RTP and two RTCP sub components on the bandwidths of the media component count them once",
			comp: mediaComp(models.MEDIATYPE_VIDEO, "2048 Kbps", "1024 Kbps"),
			subs: []models.MediaSubComponent{
				rtpFlow(1, "49180", ""), rtcpFlow("49181", ""),
				rtpFlow(3, "49182", ""), func() models.MediaSubComponent { s := rtcpFlow("49183", ""); s.SetFNum(4); return s }(),
			},
			maxDl: videoWithRtcpRate, maxUl: videoWithRtcpRate, // 2048 + 5% of 2048
			gbrDl: rate1024Kbps, gbrUl: rate1024Kbps,
		},
		{
			name: "a sub component's own bandwidth counts once for each direction, however many flows it has in it",
			comp: mediaComp(models.MEDIATYPE_AUDIO, "", ""),
			subs: func() []models.MediaSubComponent {
				s := rtpFlow(1, "49170", "128 Kbps")
				s.SetFDescs(append(s.GetFDescs(), "permit out 17 from any to "+testUeIp+" 49172", "permit in 17 from "+testUeIp+" 49172 to any"))
				return []models.MediaSubComponent{s}
			}(),
			maxDl: "128.000000 Kbps", maxUl: "128.000000 Kbps",
		},
		{
			name: "no bandwidth anywhere leaves the rates unset",
			comp: mediaComp(models.MEDIATYPE_AUDIO, "", ""),
			subs: []models.MediaSubComponent{rtpFlow(1, "49170", ""), rtcpFlow("49171", "")},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			permutations(tc.subs, func(subs []models.MediaSubComponent) {
				base := util5qiQos()
				got, ul, dl := updateQosInMedSubComps(&base, tc.comp, subs)
				if !ul || !dl {
					t.Errorf("order %v: ul=%v dl=%v, want both", fNums(subs), ul, dl)
				}
				if got.GetMaxbrDl() != tc.maxDl || got.GetMaxbrUl() != tc.maxUl {
					t.Errorf("order %v: MBR dl=%q ul=%q, want dl=%q ul=%q", fNums(subs), got.GetMaxbrDl(), got.GetMaxbrUl(), tc.maxDl, tc.maxUl)
				}
				if got.GetGbrDl() != tc.gbrDl || got.GetGbrUl() != tc.gbrUl {
					t.Errorf("order %v: GBR dl=%q ul=%q, want dl=%q ul=%q", fNums(subs), got.GetGbrDl(), got.GetGbrUl(), tc.gbrDl, tc.gbrUl)
				}
			})
		})
	}
}

func util5qiQos() models.QosData {
	q := models.QosData{}
	q.SetQosId("1")
	q.SetVar5qi(1)
	return q
}

func fNums(subs []models.MediaSubComponent) []int32 {
	out := make([]int32, 0, len(subs))
	for _, s := range subs {
		out = append(out, s.GetFNum())
	}
	return out
}

func TestUpdateQosInMedSubCompsOfARemovedMediaComponentClearsTheRates(t *testing.T) {
	comp := mediaComp(models.MEDIATYPE_AUDIO, "128 Kbps", "")
	comp.SetFStatus(models.FLOWSTATUS_REMOVED)
	base := util5qiQos()
	base.SetMaxbrDl("128.000000 Kbps")
	base.SetMaxbrUl("128.000000 Kbps")

	got, ul, dl := updateQosInMedSubComps(&base, comp, []models.MediaSubComponent{rtpFlow(1, "49170", "")})
	if got.GetMaxbrDl() != "" || got.GetMaxbrUl() != "" || ul || dl {
		t.Errorf("MBR dl=%q ul=%q (ul=%v dl=%v), want them cleared", got.GetMaxbrDl(), got.GetMaxbrUl(), ul, dl)
	}
}

func TestUpdateQosInMedSubCompsDoesNotChangeItsInput(t *testing.T) {
	subs := []models.MediaSubComponent{rtcpFlow("49171", "128 Kbps"), rtpFlow(1, "49170", "128 Kbps")}
	base := util5qiQos()
	updateQosInMedSubComps(&base, mediaComp(models.MEDIATYPE_AUDIO, "", ""), subs)
	if fNums(subs)[0] != 2 || base.GetMaxbrDl() != "" {
		t.Errorf("the caller's sub components were reordered or its QoS data changed: %v %q", fNums(subs), base.GetMaxbrDl())
	}
}

func TestSortedMedSubCompsFollowsTheFlowNumbers(t *testing.T) {
	comp := models.NewMediaComponentWithDefaults()
	comp.SetMedSubComps(map[string]models.MediaSubComponent{
		"a":  {FNum: 10},
		"b":  {FNum: 2},
		"c":  {FNum: 1},
		"b2": {FNum: 2},
	})
	for range 50 { // a map has no order, so go over it more than once
		got := sortedMedSubComps(comp)
		if want := []int32{1, 2, 2, 10}; !slices.Equal(fNums(got), want) {
			t.Fatalf("order %v, want %v", fNums(got), want)
		}
	}
}

// flowInfosOf are the flows of the sub components, in the order given, as the callers of
// handleCombinedMediaSubComponents work them out.
func flowInfosOf(t *testing.T, subs []models.MediaSubComponent) []models.FlowInformation {
	t.Helper()
	var out []models.FlowInformation
	for i := range subs {
		flows, err := getFlowInfos(&subs[i])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, flows...)
	}
	return out
}

// What the AF asks for is what the rule guarantees and what comes off the budget, whatever the order the
// sub components were visited in.
func TestHandleCombinedMediaSubComponentsGuaranteesTheSumOfTheFlows(t *testing.T) {
	cases := []struct {
		name   string
		media  models.MediaType
		var5qi int32
		subs   []models.MediaSubComponent
		kbps   float64
	}{
		{"voice", models.MEDIATYPE_AUDIO, 1, []models.MediaSubComponent{rtpFlow(1, "49170", "128 Kbps"), rtcpFlow("49171", "128 Kbps")}, 256},
		{"video", models.MEDIATYPE_VIDEO, 2, []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps")}, 2176},
		{"video with two media flows", models.MEDIATYPE_VIDEO, 2, []models.MediaSubComponent{
			rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps"), rtpFlow(3, "49182", "512 Kbps"),
		}, 2688},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			permutations(tc.subs, func(subs []models.MediaSubComponent) {
				smPolicy := newCombinedMediaTestPolicy()
				ul, dl := 10000.0, 10000.0
				smPolicy.SeedRemainGbr(&ul, &dl)

				rule, problem := handleCombinedMediaSubComponents(smPolicy, mediaComp(tc.media, "", ""), subs, tc.var5qi, flowInfosOf(t, subs), firstPrecedence(smPolicy), pendingMedia{})
				if problem != nil {
					t.Fatalf("order %v: %+v", fNums(subs), problem)
				}
				qos := smPolicy.PolicyDecision.GetQosDecs()[rule.GetRefQosData()[0]]
				want := pcfContext.ConvertBitRateToString(tc.kbps)
				if qos.GetGbrDl() != want || qos.GetGbrUl() != want || qos.GetMaxbrDl() != want || qos.GetMaxbrUl() != want {
					t.Errorf("order %v: GBR dl=%q ul=%q MBR dl=%q ul=%q, want all %q", fNums(subs),
						qos.GetGbrDl(), qos.GetGbrUl(), qos.GetMaxbrDl(), qos.GetMaxbrUl(), want)
				}
				if *smPolicy.RemainGbrDL != 10000-tc.kbps || *smPolicy.RemainGbrUL != 10000-tc.kbps {
					t.Errorf("order %v: budget dl=%v ul=%v, want %v taken off", fNums(subs), *smPolicy.RemainGbrDL, *smPolicy.RemainGbrUL, tc.kbps)
				}
			})
		})
	}
}

// When the media component asks for no guaranteed rate, the flows that add up to more than the DNN's aggregate
// guaranteed rate still get a call: the rule is guaranteed what is left of the budget.
func TestHandleCombinedMediaSubComponentsGuaranteesWhatIsLeftOfTheBudget(t *testing.T) {
	subs := []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps")}
	smPolicy := newCombinedMediaTestPolicy()
	ul, dl := 2000.0, 2000.0 // less than the 2176 the flows add up to
	smPolicy.SeedRemainGbr(&ul, &dl)

	rule, problem := handleCombinedMediaSubComponents(smPolicy, mediaComp(models.MEDIATYPE_VIDEO, "", ""), subs, 2, flowInfosOf(t, subs), firstPrecedence(smPolicy), pendingMedia{})
	if problem != nil {
		t.Fatalf("the call was refused: %+v", problem)
	}
	qos := smPolicy.PolicyDecision.GetQosDecs()[rule.GetRefQosData()[0]]
	if want := pcfContext.ConvertBitRateToString(2000); qos.GetGbrDl() != want || qos.GetGbrUl() != want {
		t.Errorf("GBR dl=%q ul=%q, want what is left of the budget, %q", qos.GetGbrDl(), qos.GetGbrUl(), want)
	}
	if *smPolicy.RemainGbrDL != 0 || *smPolicy.RemainGbrUL != 0 {
		t.Errorf("budget dl=%v ul=%v, want it used up", *smPolicy.RemainGbrDL, *smPolicy.RemainGbrUL)
	}
}

// A guaranteed rate that the media component asks for (mirBw) and the budget cannot give is refused, and the
// budget is left as it was.
func TestHandleCombinedMediaSubComponentsRefusesAGuaranteedRateAboveTheBudget(t *testing.T) {
	subs := []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps")}
	smPolicy := newCombinedMediaTestPolicy()
	ul, dl := 2000.0, 2000.0
	smPolicy.SeedRemainGbr(&ul, &dl)

	_, problem := handleCombinedMediaSubComponents(smPolicy, mediaComp(models.MEDIATYPE_VIDEO, "", "3000 Kbps"), subs, 2, flowInfosOf(t, subs), firstPrecedence(smPolicy), pendingMedia{})
	if problem == nil {
		t.Fatal("a guaranteed rate above the budget was accepted")
	}
	if *smPolicy.RemainGbrDL != 2000 || *smPolicy.RemainGbrUL != 2000 {
		t.Errorf("the refused request took from the budget: dl=%v ul=%v", *smPolicy.RemainGbrDL, *smPolicy.RemainGbrUL)
	}
}

// Sub components that are removed take no part.
func TestHandleCombinedMediaSubComponentsIgnoresRemovedSubComponents(t *testing.T) {
	removed := rtpFlow(3, "49190", "4096 Kbps")
	removed.SetFStatus(models.FLOWSTATUS_REMOVED)
	subs := []models.MediaSubComponent{rtpFlow(1, "49180", "2048 Kbps"), rtcpFlow("49181", "128 Kbps"), removed}
	smPolicy := newCombinedMediaTestPolicy()
	ul, dl := 10000.0, 10000.0
	smPolicy.SeedRemainGbr(&ul, &dl)

	rule, problem := handleCombinedMediaSubComponents(smPolicy, mediaComp(models.MEDIATYPE_VIDEO, "", ""), subs, 2, flowInfosOf(t, subs), firstPrecedence(smPolicy), pendingMedia{})
	if problem != nil {
		t.Fatal(problem)
	}
	qos := smPolicy.PolicyDecision.GetQosDecs()[rule.GetRefQosData()[0]]
	if want := fmt.Sprintf("%f Kbps", 2176.0); qos.GetGbrDl() != want {
		t.Errorf("GBR %q, want %q: the removed flow must not count", qos.GetGbrDl(), want)
	}
}

// The holders of a rule are found by the "medCompN" and "fNum" attributes its keys are made of, not by the keys
// of the maps of components and sub components: a consumer that keys them otherwise must not have the demand of
// one component taken for another's.
func TestMediaDemandsFindsHoldersByTheirNumbers(t *testing.T) {
	voice := mediaComp(models.MEDIATYPE_AUDIO, "", "")
	voice.SetMedCompN(1)
	voice.SetMedSubComps(map[string]models.MediaSubComponent{"a": rtpFlow(1, "49170", "128 Kbps")})
	video := mediaComp(models.MEDIATYPE_VIDEO, "", "")
	video.SetMedCompN(2)
	video.SetMedSubComps(map[string]models.MediaSubComponent{
		"b": rtpFlow(1, "49180", "2048 Kbps"),
		"c": rtcpFlow("49181", "128 Kbps"),
	})
	// keyed the wrong way round: by the number of the other component
	comps := map[string]models.MediaComponent{"2": *voice, "1": *video}
	base := util5qiQos()

	cases := []struct {
		name    string
		ruleIDs map[string]string
		want    []qosDemand
	}{
		{
			name:    "sub components",
			ruleIDs: map[string]string{"2-1": "r1", "2-2": "r1", "1-1": "r2"},
			want:    []qosDemand{mediaDemand(base, video, sortedMedSubComps(video), "")},
		},
		{
			name:    "one sub component",
			ruleIDs: map[string]string{"2-2": "r1", "2-1": "r2"},
			want:    []qosDemand{mediaDemand(base, video, []models.MediaSubComponent{video.GetMedSubComps()["c"]}, "")},
		},
		{
			name:    "whole component",
			ruleIDs: map[string]string{"2": "r1", "1": "r2"},
			want:    []qosDemand{mediaDemand(base, video, nil, "")},
		},
		{
			name:    "no such sub component",
			ruleIDs: map[string]string{"2-3": "r1"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := mediaDemands(comps, tc.ruleIDs, "r1", base, "")
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("demands %+v, want %+v", got, tc.want)
			}
		})
	}
}
