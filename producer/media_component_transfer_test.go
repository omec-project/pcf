// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/omec-project/openapi/v2/models"
)

// testVideoBw is the bandwidth of the video flows of the tests.
const testVideoBw = "2048 Kbps"

// everyMediaComponentAttribute is a media component of a modification with every attribute set.
const everyMediaComponentAttribute = `{
  "afAppId": "app-1",
  "afRoutReq": {
    "appReloc": true,
    "routeToLocs": [{"dnai": "dnai-1"}],
    "spVal": {"presenceInfoList": {"area-1": {"praId": "area-1"}}},
    "tempVals": [{"startTime": "2026-01-01T00:00:00Z"}],
    "upPathChgSub": {"notificationUri": "http://af/up-path", "notifCorreId": "corr-1", "dnaiChgType": "EARLY"},
    "addrPreserInd": true,
    "simConnInd": true,
    "simConnTerm": 30,
    "easIpReplaceInfos": [{"source": {"ip": {"ipv4Addr": "10.0.0.1"}, "port": 80}, "target": {"ip": {"ipv4Addr": "10.0.0.2"}, "port": 8080}}],
    "easRedisInd": true,
    "maxAllowedUpLat": 50,
    "tfcCorreInfo": {"tfcCorrId": "corr-2"}
  },
  "afSfcReq": {"sfcIdDl": "sfc-dl"},
  "qosReference": "qosVoNR",
  "altSerReqs": ["alt-1"],
  "altSerReqsData": [{"altQosParamSetRef": "alt-set-1"}],
  "disUeNotif": true,
  "contVer": 3,
  "codecs": ["downlink\noffer\n", "uplink\nanswer\n"],
  "desMaxLatency": 0.5,
  "desMaxLoss": 0.25,
  "flusId": "flus-1",
  "fStatus": "ENABLED",
  "marBwDl": "128 Kbps",
  "marBwUl": "64 Kbps",
  "maxPacketLossRateDl": 10,
  "maxPacketLossRateUl": 20,
  "maxSuppBwDl": "256 Kbps",
  "maxSuppBwUl": "128 Kbps",
  "medCompN": 1,
  "medSubComps": {"1": {"fNum": 1, "fDescs": ["permit out 17 from any to 10.45.0.2 49170"], "flowUsage": "NO_INFO"}},
  "medType": "AUDIO",
  "minDesBwDl": "32 Kbps",
  "minDesBwUl": "16 Kbps",
  "mirBwDl": "64 Kbps",
  "mirBwUl": "32 Kbps",
  "preemptCap": "MAY_PREEMPT",
  "preemptVuln": "NOT_PREEMPTABLE",
  "prioSharingInd": "ENABLED",
  "resPrio": "PRIO_1",
  "rrBw": "2 Kbps",
  "rsBw": "3 Kbps",
  "sharingKeyDl": 1,
  "sharingKeyUl": 2,
  "tsnQos": {"maxTscBurstSize": 100, "tscPackDelay": 10, "maxPer": "1E-3", "tscPrioLevel": 2},
  "tscaiInputDl": {"periodicity": 1000},
  "tscaiInputUl": {"periodicity": 2000},
  "tscaiTimeDom": 1,
  "capBatAdaptation": true,
  "rTLatencyInd": true,
  "pduSetQosDl": {"pduSetDelayBudget": 10, "pduSetErrRate": "1E-2"},
  "pduSetQosUl": {"pduSetDelayBudget": 20, "pduSetErrRate": "1E-3"},
  "protoDescDl": {"rtpPayloadInfoList": [{"rtpPayloadFormat": "H264"}]},
  "protoDescUl": {"rtpPayloadInfoList": [{"rtpPayloadFormat": "H265"}]},
  "periodUl": 20,
  "periodDl": 40,
  "l4sInd": "UL"
}`

// jsonNames are the JSON names of the attributes of a model.
func jsonNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
			names = append(names, name)
		}
	}
	return names
}

// The media component a modification installs is kept with every attribute the modification gives it: a
// later GET or modification answers with what the session has.
func TestTransferMedCompRmToMedCompKeepsEveryAttribute(t *testing.T) {
	var asSent map[string]any
	if err := json.Unmarshal([]byte(everyMediaComponentAttribute), &asSent); err != nil {
		t.Fatal(err)
	}
	for _, name := range jsonNames(reflect.TypeFor[models.MediaComponentRm]()) {
		if _, ok := asSent[name]; !ok {
			t.Fatalf("the test sets no %q, which MediaComponentRm has: add it", name)
		}
	}
	routReq := asSent["afRoutReq"].(map[string]any)
	for _, name := range jsonNames(reflect.TypeFor[models.AfRoutingRequirementRm]()) {
		if _, ok := routReq[name]; !ok {
			t.Fatalf("the test sets no afRoutReq %q, which AfRoutingRequirementRm has: add it", name)
		}
	}

	var medCompRm models.MediaComponentRm
	if err := json.Unmarshal([]byte(everyMediaComponentAttribute), &medCompRm); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(transferMedCompRmToMedComp(&medCompRm))
	if err != nil {
		t.Fatal(err)
	}
	var kept map[string]any
	if err := json.Unmarshal(b, &kept); err != nil {
		t.Fatal(err)
	}
	for name, want := range asSent {
		if got, ok := kept[name]; !ok {
			t.Errorf("%q is not kept", name)
		} else if !reflect.DeepEqual(got, want) {
			t.Errorf("%q kept as %v, want %v", name, got, want)
		}
	}
}

// An attribute the modification sets to null is not kept as a zero value.
func TestTransferMedCompRmToMedCompLeavesNullAttributesOut(t *testing.T) {
	var medCompRm models.MediaComponentRm
	if err := json.Unmarshal([]byte(`{"medCompN": 1, "qosReference": null, "marBwDl": null, "afRoutReq": null, "tsnQos": null}`), &medCompRm); err != nil {
		t.Fatal(err)
	}
	medComp := transferMedCompRmToMedComp(&medCompRm)
	if medComp.HasQosReference() || medComp.HasMarBwDl() || medComp.HasAfRoutReq() || medComp.HasTsnQos() {
		t.Errorf("null attributes were kept: %+v", medComp)
	}
}

// A component of a modification that has no sub components is kept without any, not with none: an
// application identifier describes its traffic, and the modification tells the two apart by whether the
// component has sub components.
func TestTransferMedCompRmToMedCompKeepsAnApplicationComponentWithoutSubComponents(t *testing.T) {
	var medCompRm models.MediaComponentRm
	if err := json.Unmarshal([]byte(`{"medCompN": 3, "afAppId": "app-1"}`), &medCompRm); err != nil {
		t.Fatal(err)
	}
	if medComp := transferMedCompRmToMedComp(&medCompRm); medComp.HasMedSubComps() {
		t.Errorf("sub components %v were made up for a component that has none", medComp.GetMedSubComps())
	}
}

// A sub component the merge patch sets to null is removed, rather than converted.
func TestTransferMedCompRmToMedCompLeavesOutANullSubComponent(t *testing.T) {
	var medCompRm models.MediaComponentRm
	if err := json.Unmarshal([]byte(`{"medCompN": 1, "medSubComps": {"1": {"fNum": 1}, "2": null}}`), &medCompRm); err != nil {
		t.Fatal(err)
	}
	subs := transferMedCompRmToMedComp(&medCompRm).GetMedSubComps()
	if _, ok := subs["2"]; ok || len(subs) != 1 {
		t.Errorf("sub components %v, want only 1", subs)
	}
}

// The events subscription of a sub component is kept with the attributes the modification gives it, and
// without those it does not: absent or null ones are not made up as empty objects or strings.
func TestTransferEvSubscRmToEvSubscKeepsWhatItIsGiven(t *testing.T) {
	// An averaging window the modification gives is kept; one it removes or does not give is the default
	// (TS 29.571, AverWindow), which the model sets.
	for body, want := range map[string]int32{
		`{"events": [], "avrgWndw": 30}`:   30,
		`{"events": [], "avrgWndw": null}`: 2000,
	} {
		var withWindow models.EventsSubscReqDataRm
		if err := json.Unmarshal([]byte(body), &withWindow); err != nil {
			t.Fatal(err)
		}
		if got := transferEvSubscRmToEvSubsc(&withWindow).GetAvrgWndw(); got != want {
			t.Errorf("%s: avrgWndw %d, want %d", body, got, want)
		}
	}

	var evSubscRm models.EventsSubscReqDataRm
	if err := json.Unmarshal([]byte(`{"events": [{"event": "QOS_NOTIF"}], "qosMon": {"repThreshDl": 5, "conThreshUl": null},
		"usgThres": {"duration": 60}, "pdvMon": null, "directNotifInd": true}`), &evSubscRm); err != nil {
		t.Fatal(err)
	}
	evSubsc := transferEvSubscRmToEvSubsc(&evSubscRm)
	if evSubsc.HasNotifUri() || evSubsc.HasNotifCorreId() || evSubsc.HasQosMonDatRate() || evSubsc.HasPdvMon() ||
		evSubsc.HasCongestMon() {
		t.Errorf("absent or null attributes were made up: %+v", evSubsc)
	}
	if evSubsc.GetAvrgWndw() != 2000 {
		t.Errorf("avrgWndw %d, want the default 2000", evSubsc.GetAvrgWndw())
	}
	if qosMon := evSubsc.GetQosMon(); qosMon.GetRepThreshDl() != 5 || qosMon.HasConThreshUl() {
		t.Errorf("qosMon %+v, want repThreshDl 5 and no conThreshUl", qosMon)
	}
	if usgThres := evSubsc.GetUsgThres(); usgThres.GetDuration() != 60 || usgThres.HasTotalVolume() {
		t.Errorf("usgThres %+v, want a duration of 60 and nothing else", usgThres)
	}
	if !evSubsc.GetDirectNotifInd() {
		t.Error("directNotifInd is not kept")
	}
}

// A modification is a JSON merge patch of the media component the session has (TS 29.514, clause 4.2.3.2):
// what it leaves out stays, what it sets to null goes, and what it gives replaces what was there.
func TestMergeMedCompPatchKeepsWhatThePatchLeavesOut(t *testing.T) {
	var stored models.MediaComponent
	if err := json.Unmarshal([]byte(`{"medCompN": 2, "medType": "VIDEO", "qosReference": "qosViNR", "codecs": ["c1"],
		"medSubComps": {
			"1": {"fNum": 1, "fDescs": ["permit out 17 from any to 10.45.0.2 49180"], "marBwDl": "2048 Kbps", "flowUsage": "NO_INFO"},
			"2": {"fNum": 2, "fDescs": ["permit out 17 from any to 10.45.0.2 49181"], "flowUsage": "RTCP"}}}`), &stored); err != nil {
		t.Fatal(err)
	}
	var patch models.MediaComponentRm
	if err := json.Unmarshal([]byte(`{"medCompN": 2, "qosReference": null,
		"medSubComps": {"1": {"fNum": 1, "fDescs": ["permit out 17 from any to 10.45.0.2 49190"]}}}`), &patch); err != nil {
		t.Fatal(err)
	}

	merged, err := mergeMedCompPatch(&stored, &patch)
	if err != nil {
		t.Fatal(err)
	}
	if merged.GetMedType() != models.MEDIATYPE_VIDEO || len(merged.GetCodecs()) != 1 {
		t.Errorf("medType %q codecs %v, want what the session had", merged.GetMedType(), merged.GetCodecs())
	}
	if merged.HasQosReference() {
		t.Errorf("qosReference %q, which the patch removed", merged.GetQosReference())
	}
	subs := merged.GetMedSubComps()
	rtp, rtcp := subs["1"], subs["2"]
	if len(subs) != 2 || rtcp.GetFlowUsage() != models.FLOWUSAGE_RTCP {
		t.Fatalf("sub components %+v, want both, the RTCP one as it was", subs)
	}
	if rtp.GetFDescs()[0] != "permit out 17 from any to 10.45.0.2 49190" || rtp.GetMarBwDl() != testVideoBw {
		t.Errorf("sub component 1 %+v, want the new flow and the bandwidth it had", rtp)
	}
}
