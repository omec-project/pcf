// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"slices"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

func TestMedCompKeysInOrderFollowsTheMediaComponentNumbers(t *testing.T) {
	comps := map[string]models.MediaComponent{
		"b":  {MedCompN: 2},
		"a":  {MedCompN: 1},
		"c":  {MedCompN: 2}, // the same number as b: the key decides
		"10": {MedCompN: 10},
	}
	for range 50 { // a map has no order, so go over it more than once
		got := medCompKeysInOrder(comps, func(c models.MediaComponent) int32 { return c.GetMedCompN() })
		if want := []string{"a", "b", "c", "10"}; !slices.Equal(got, want) {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

// A media component that is null in a modification only removes the component. It has no number, so it comes
// first, and it must not be dereferenced.
func TestMedCompKeysInOrderToleratesNullComponents(t *testing.T) {
	comps := map[string]*models.MediaComponentRm{
		"2": models.NewMediaComponentRm(2),
		"1": nil,
		"3": models.NewMediaComponentRm(1),
	}
	for range 50 {
		got := medCompKeysInOrder(comps, func(c *models.MediaComponentRm) int32 {
			if c == nil {
				return 0
			}
			return c.GetMedCompN()
		})
		if want := []string{"1", "3", "2"}; !slices.Equal(got, want) {
			t.Fatalf("order %v, want %v", got, want)
		}
	}
}

// The AF's modification names media sub components that have no events subscription of their own. Converting
// it used to dereference the missing subscription.
func TestTransferMedCompRmConvertsSubComponentsWithoutAnEventsSubscription(t *testing.T) {
	rtp := models.NewMediaSubComponentRm(1)
	rtp.SetFDescs([]string{"permit out 17 from any to 10.45.0.2 49180", "permit in 17 from 10.45.0.2 49180 to any"})
	rtp.SetMarBwDl("2048 Kbps")
	rtp.SetMarBwUl("2048 Kbps")
	rtp.SetFlowUsage(models.FLOWUSAGE_NO_INFO)
	rtcp := models.NewMediaSubComponentRm(2)
	rtcp.SetFlowUsage(models.FLOWUSAGE_RTCP)

	compRm := models.NewMediaComponentRm(2)
	compRm.SetMedType(models.MEDIATYPE_VIDEO)
	compRm.SetMedSubComps(map[string]*models.MediaSubComponentRm{"1": rtp, "2": rtcp})

	comp := transferMedCompRmToMedComp(compRm)

	if comp.GetMedCompN() != 2 || comp.GetMedType() != models.MEDIATYPE_VIDEO {
		t.Errorf("component %d %v", comp.GetMedCompN(), comp.GetMedType())
	}
	subs := comp.GetMedSubComps()
	if len(subs) != 2 {
		t.Fatalf("%d sub components, want 2", len(subs))
	}
	for key, sub := range subs {
		if sub.HasEvSubsc() {
			t.Errorf("sub component %s got an events subscription it was not given", key)
		}
	}
	if got := subs["1"]; got.GetMarBwDl() != testVideoBw || got.GetMarBwUl() != testVideoBw || len(got.GetFDescs()) != 2 || got.GetFNum() != 1 {
		t.Errorf("the flow of sub component 1 was not carried over: %+v", got)
	}
	if got := subs["2"]; got.GetFlowUsage() != models.FLOWUSAGE_RTCP {
		t.Errorf("the flow usage of sub component 2 was not carried over: %v", got.GetFlowUsage())
	}
}

// A sub component that does have an events subscription keeps it, with what it has set.
func TestTransferEvSubscRmKeepsWhatTheSubscriptionHas(t *testing.T) {
	if got := transferEvSubscRmToEvSubsc(nil); got != nil {
		t.Errorf("no subscription must stay no subscription, got %+v", got)
	}

	events := []models.AfEventSubscription{{Event: models.AFEVENTPCF_QOS_NOTIF}}
	rm := models.NewEventsSubscReqDataRm(events)
	rm.SetNotifUri("http://af:8000/naf-callback/v1/app-sessions/1")

	// the averaging window is optional, and a subscription without one has to convert
	got := transferEvSubscRmToEvSubsc(rm)
	if got == nil || got.GetNotifUri() != "http://af:8000/naf-callback/v1/app-sessions/1" || len(got.GetEvents()) != 1 {
		t.Fatalf("converted subscription %+v", got)
	}
	if want := models.NewEventsSubscReqData(nil).GetAvrgWndw(); got.GetAvrgWndw() != want {
		t.Errorf("without a window of its own the subscription has %d, want the model's default %d", got.GetAvrgWndw(), want)
	}

	rm.SetAvrgWndw(30)
	if got := transferEvSubscRmToEvSubsc(rm); got == nil || got.GetAvrgWndw() != 30 {
		t.Errorf("the averaging window was not carried over: %+v", got)
	}
}

// The AF writes a flow "permit in" for the uplink and "permit out" for the downlink; a PCC rule writes it "permit
// out", from the remote end to the UE, and gives its direction apart. Only the keyword at the start is the direction.
func TestFlowDescFromN5toN7(t *testing.T) {
	const downlink = "permit out 17 from any to 10.45.0.2 49170"
	cases := []struct {
		n5, n7 string
		dir    models.FlowDirectionRm
	}{
		{downlink, downlink, models.FLOWDIRECTIONRM_DOWNLINK},
		{"permit in 17 from 10.45.0.2 49170 to any", downlink, models.FLOWDIRECTIONRM_UPLINK},
		{"permit in 17 from 10.45.0.2 49170 to 192.0.2.1 5004", "permit out 17 from 192.0.2.1 5004 to 10.45.0.2 49170", models.FLOWDIRECTIONRM_UPLINK},
		{"permit inout 17 from any to 10.45.0.2 49170", downlink, models.FLOWDIRECTIONRM_BIDIRECTIONAL},
		{"permit out ip from any to any permit in", "permit out ip from any to any permit in", models.FLOWDIRECTIONRM_DOWNLINK},
	}
	for _, tc := range cases {
		n7, dir, err := flowDescFromN5toN7(tc.n5)
		if err != nil || n7 != tc.n7 || dir != tc.dir {
			t.Errorf("%q: %q %v %v, want %q %v", tc.n5, n7, dir, err, tc.n7, tc.dir)
		}
	}
	for _, bad := range []string{
		"permit inbound 17 from any to any", "deny out ip from any to any", "",
		"permit in ip from any", "permit in ip from any to", "permit in ip to any from any", "permit in ip from to any", "permit in to from any to any", "permit in ip from any to any permit in",
	} {
		if n7, dir, err := flowDescFromN5toN7(bad); err == nil {
			t.Errorf("%q: %q %v, want an error", bad, n7, dir)
		}
	}
}
