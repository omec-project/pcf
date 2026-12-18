// SPDX-FileCopyrightText: 2025 Intel Corporation
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/internal/notifyevent"
	"github.com/omec-project/pcf/logger"
	stats "github.com/omec-project/pcf/metrics"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/httpwrapper"
)

const appSessionCallbackTimeout = 10 * time.Second

var appSessionCallbackHTTPClient = &http.Client{Timeout: appSessionCallbackTimeout}

func postAppSessionCallbackJSON(uri string, request any, callbackName string) {
	payload, err := json.Marshal(request)
	if err != nil {
		logger.PolicyAuthorizationLog.Warnf("send %s Failed to marshal request[%s]", callbackName, err.Error())
		return
	}

	requestCtx, cancel := context.WithTimeout(context.Background(), appSessionCallbackTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, uri, bytes.NewReader(payload))
	if err != nil {
		logger.PolicyAuthorizationLog.Warnf("send %s Failed to build request[%s]", callbackName, err.Error())
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	httpResponse, err := appSessionCallbackHTTPClient.Do(req)
	if err != nil {
		if httpResponse != nil {
			logger.PolicyAuthorizationLog.Warnf("send %s Error[%s]", callbackName, httpResponse.Status)
		} else {
			logger.PolicyAuthorizationLog.Warnf("send %s Failed[%s]", callbackName, err.Error())
		}
		return
	} else if httpResponse == nil {
		logger.PolicyAuthorizationLog.Warnf("send %s Failed[HTTP Response is nil]", callbackName)
		return
	}
	defer func() {
		if rspCloseErr := httpResponse.Body.Close(); rspCloseErr != nil {
			logger.PolicyAuthorizationLog.Errorf("%s response body cannot close: %+v", callbackName, rspCloseErr)
		}
	}()
	if httpResponse.StatusCode != http.StatusOK && httpResponse.StatusCode != http.StatusNoContent {
		logger.PolicyAuthorizationLog.Warnf("send %s Failed", callbackName)
	} else {
		logger.PolicyAuthorizationLog.Debugf("send %s Success", callbackName)
	}
}

func transferAfRoutReqRmToAfRoutReq(afRoutReqRm models.AfRoutingRequirementRm) models.AfRoutingRequirement {
	afRoutReq := models.AfRoutingRequirement{
		RouteToLocs:       afRoutReqRm.GetRouteToLocs(),
		TempVals:          afRoutReqRm.GetTempVals(),
		EasIpReplaceInfos: afRoutReqRm.GetEasIpReplaceInfos(),
	}
	if spValRm, ok := present(afRoutReqRm.GetSpValOk()); ok {
		afRoutReq.SetSpVal(*models.NewSpatialValidity(spValRm.GetPresenceInfoList()))
	}
	// The attributes of the same type in both, set when present and not null.
	copyPresent(afRoutReqRm.GetAppRelocOk, afRoutReq.SetAppReloc)
	copyPresent(afRoutReqRm.GetUpPathChgSubOk, afRoutReq.SetUpPathChgSub)
	copyPresent(afRoutReqRm.GetAddrPreserIndOk, afRoutReq.SetAddrPreserInd)
	copyPresent(afRoutReqRm.GetSimConnIndOk, afRoutReq.SetSimConnInd)
	copyPresent(afRoutReqRm.GetSimConnTermOk, afRoutReq.SetSimConnTerm)
	copyPresent(afRoutReqRm.GetEasRedisIndOk, afRoutReq.SetEasRedisInd)
	copyPresent(afRoutReqRm.GetMaxAllowedUpLatOk, afRoutReq.SetMaxAllowedUpLat)
	copyPresent(afRoutReqRm.GetTfcCorreInfoOk, afRoutReq.SetTfcCorreInfo)
	return afRoutReq
}

// transferQosMonitoringInformationRmToQosMonitoringInformation converts QoS monitoring information of a
// modification, with the attributes it has: an absent or null one stays absent. Nil when there is none.
func transferQosMonitoringInformationRmToQosMonitoringInformation(qosMonRm *models.QosMonitoringInformationRm,
) *models.QosMonitoringInformation {
	if qosMonRm == nil {
		return nil
	}
	qosMon := models.NewQosMonitoringInformation()
	copyPresent(qosMonRm.GetRepThreshDlOk, qosMon.SetRepThreshDl)
	copyPresent(qosMonRm.GetRepThreshUlOk, qosMon.SetRepThreshUl)
	copyPresent(qosMonRm.GetRepThreshRpOk, qosMon.SetRepThreshRp)
	copyPresent(qosMonRm.GetRepThreshDatRateUlOk, qosMon.SetRepThreshDatRateUl)
	copyPresent(qosMonRm.GetRepThreshDatRateDlOk, qosMon.SetRepThreshDatRateDl)
	copyPresent(qosMonRm.GetConThreshDlOk, qosMon.SetConThreshDl)
	copyPresent(qosMonRm.GetConThreshUlOk, qosMon.SetConThreshUl)
	return qosMon
}

// transferUsageThresholdRmToUsageThreshold converts a usage threshold of a modification, with the attributes it
// has: an absent or null one stays absent. Nil when there is none.
func transferUsageThresholdRmToUsageThreshold(usgThresRm *models.UsageThresholdRm) *models.UsageThreshold {
	if usgThresRm == nil {
		return nil
	}
	usgThres := models.NewUsageThreshold()
	copyPresent(usgThresRm.GetDurationOk, usgThres.SetDuration)
	copyPresent(usgThresRm.GetTotalVolumeOk, usgThres.SetTotalVolume)
	copyPresent(usgThresRm.GetDownlinkVolumeOk, usgThres.SetDownlinkVolume)
	copyPresent(usgThresRm.GetUplinkVolumeOk, usgThres.SetUplinkVolume)
	return usgThres
}

// transferEvSubscRmToEvSubsc converts the events subscription of a media sub component of a modification,
// with the attributes it has: an absent or null one stays absent. A sub component need not have one, in which
// case there is nothing to convert.
func transferEvSubscRmToEvSubsc(evSubscRm *models.EventsSubscReqDataRm) *models.EventsSubscReqData {
	if evSubscRm == nil {
		return nil
	}
	evSubsc := models.NewEventsSubscReqData(evSubscRm.GetEvents())
	setQosMon := func(getOk func() (*models.QosMonitoringInformationRm, bool), set func(models.QosMonitoringInformation)) {
		qosMonRm, _ := getOk()
		if qosMon := transferQosMonitoringInformationRmToQosMonitoringInformation(qosMonRm); qosMon != nil {
			set(*qosMon)
		}
	}
	setQosMon(evSubscRm.GetQosMonOk, evSubsc.SetQosMon)
	setQosMon(evSubscRm.GetQosMonDatRateOk, evSubsc.SetQosMonDatRate)
	setQosMon(evSubscRm.GetPdvMonOk, evSubsc.SetPdvMon)
	setQosMon(evSubscRm.GetCongestMonOk, evSubsc.SetCongestMon)
	usgThresRm, _ := evSubscRm.GetUsgThresOk()
	if usgThres := transferUsageThresholdRmToUsageThreshold(usgThresRm); usgThres != nil {
		evSubsc.SetUsgThres(*usgThres)
	}
	if v, ok := evSubscRm.GetReqQosMonParamsOk(); ok {
		evSubsc.SetReqQosMonParams(v)
	}
	if v, ok := evSubscRm.GetPdvReqMonParamsOk(); ok {
		evSubsc.SetPdvReqMonParams(v)
	}
	if v, ok := evSubscRm.GetReqAnisOk(); ok {
		evSubsc.SetReqAnis(v)
	}
	copyPresent(evSubscRm.GetNotifUriOk, evSubsc.SetNotifUri)
	copyPresent(evSubscRm.GetNotifCorreIdOk, evSubsc.SetNotifCorreId)
	copyPresent(evSubscRm.GetDirectNotifIndOk, evSubsc.SetDirectNotifInd)
	copyPresent(evSubscRm.GetAvrgWndwOk, evSubsc.SetAvrgWndw)
	return evSubsc
}

// transferMedCompRmToMedComp converts a media component of a modification into the media component the
// application session keeps, with every attribute the modification gives it: the session keeps it as the
// service information of that media component (TS 29.514, clause 4.2.3.2), and a later GET or modification
// answers with it. An attribute that is absent or null in the modification is absent in the result.
func transferMedCompRmToMedComp(medCompRm *models.MediaComponentRm) *models.MediaComponent {
	medComp := models.NewMediaComponent(medCompRm.GetMedCompN())
	// Left absent when the modification has none: a component without sub components is one an application
	// identifier describes, and the caller tells the two apart by whether there are any.
	if medCompRm.HasMedSubComps() {
		medComp.SetMedSubComps(transferMedSubCompsRm(medCompRm.GetMedSubComps()))
	}
	medComp.SetCodecs(medCompRm.GetCodecs())
	if v, ok := present(medCompRm.GetAfRoutReqOk()); ok {
		medComp.SetAfRoutReq(transferAfRoutReqRmToAfRoutReq(v))
	}
	if v, ok := present(medCompRm.GetPreemptCapOk()); ok {
		medComp.SetPreemptCap(models.PreemptionCapability(v))
	}
	if v, ok := present(medCompRm.GetPreemptVulnOk()); ok {
		medComp.SetPreemptVuln(models.PreemptionVulnerability(v))
	}
	if v, ok := present(medCompRm.GetTsnQosOk()); ok {
		tsnQos := models.NewTsnQosContainer()
		if burst, ok := present(v.GetMaxTscBurstSizeOk()); ok {
			tsnQos.SetMaxTscBurstSize(burst)
		}
		if delay, ok := present(v.GetTscPackDelayOk()); ok {
			tsnQos.SetTscPackDelay(delay)
		}
		if per, ok := present(v.GetMaxPerOk()); ok {
			tsnQos.SetMaxPer(per)
		}
		if prio, ok := present(v.GetTscPrioLevelOk()); ok {
			tsnQos.SetTscPrioLevel(prio)
		}
		medComp.SetTsnQos(*tsnQos)
	}
	if v, ok := present(medCompRm.GetPduSetQosDlOk()); ok {
		medComp.SetPduSetQosDl(models.PduSetQosPara(v))
	}
	if v, ok := present(medCompRm.GetPduSetQosUlOk()); ok {
		medComp.SetPduSetQosUl(models.PduSetQosPara(v))
	}
	// The attributes of the same type in both, set when present and not null.
	copyPresent(medCompRm.GetAfAppIdOk, medComp.SetAfAppId)
	copyPresent(medCompRm.GetAfSfcReqOk, medComp.SetAfSfcReq)
	copyPresent(medCompRm.GetQosReferenceOk, medComp.SetQosReference)
	copyPresent(medCompRm.GetDisUeNotifOk, medComp.SetDisUeNotif)
	copyPresent(medCompRm.GetContVerOk, medComp.SetContVer)
	copyPresent(medCompRm.GetDesMaxLatencyOk, medComp.SetDesMaxLatency)
	copyPresent(medCompRm.GetDesMaxLossOk, medComp.SetDesMaxLoss)
	copyPresent(medCompRm.GetFlusIdOk, medComp.SetFlusId)
	copyPresent(medCompRm.GetFStatusOk, medComp.SetFStatus)
	copyPresent(medCompRm.GetMarBwDlOk, medComp.SetMarBwDl)
	copyPresent(medCompRm.GetMarBwUlOk, medComp.SetMarBwUl)
	copyPresent(medCompRm.GetMaxPacketLossRateDlOk, medComp.SetMaxPacketLossRateDl)
	copyPresent(medCompRm.GetMaxPacketLossRateUlOk, medComp.SetMaxPacketLossRateUl)
	copyPresent(medCompRm.GetMaxSuppBwDlOk, medComp.SetMaxSuppBwDl)
	copyPresent(medCompRm.GetMaxSuppBwUlOk, medComp.SetMaxSuppBwUl)
	copyPresent(medCompRm.GetMedTypeOk, medComp.SetMedType)
	copyPresent(medCompRm.GetMinDesBwDlOk, medComp.SetMinDesBwDl)
	copyPresent(medCompRm.GetMinDesBwUlOk, medComp.SetMinDesBwUl)
	copyPresent(medCompRm.GetMirBwDlOk, medComp.SetMirBwDl)
	copyPresent(medCompRm.GetMirBwUlOk, medComp.SetMirBwUl)
	copyPresent(medCompRm.GetPrioSharingIndOk, medComp.SetPrioSharingInd)
	copyPresent(medCompRm.GetResPrioOk, medComp.SetResPrio)
	copyPresent(medCompRm.GetRrBwOk, medComp.SetRrBw)
	copyPresent(medCompRm.GetRsBwOk, medComp.SetRsBw)
	copyPresent(medCompRm.GetSharingKeyDlOk, medComp.SetSharingKeyDl)
	copyPresent(medCompRm.GetSharingKeyUlOk, medComp.SetSharingKeyUl)
	copyPresent(medCompRm.GetTscaiInputDlOk, medComp.SetTscaiInputDl)
	copyPresent(medCompRm.GetTscaiInputUlOk, medComp.SetTscaiInputUl)
	copyPresent(medCompRm.GetTscaiTimeDomOk, medComp.SetTscaiTimeDom)
	copyPresent(medCompRm.GetCapBatAdaptationOk, medComp.SetCapBatAdaptation)
	copyPresent(medCompRm.GetRTLatencyIndOk, medComp.SetRTLatencyInd)
	copyPresent(medCompRm.GetProtoDescDlOk, medComp.SetProtoDescDl)
	copyPresent(medCompRm.GetProtoDescUlOk, medComp.SetProtoDescUl)
	copyPresent(medCompRm.GetPeriodUlOk, medComp.SetPeriodUl)
	copyPresent(medCompRm.GetPeriodDlOk, medComp.SetPeriodDl)
	copyPresent(medCompRm.GetL4sIndOk, medComp.SetL4sInd)
	if v, ok := medCompRm.GetAltSerReqsOk(); ok {
		medComp.SetAltSerReqs(v)
	}
	if v, ok := medCompRm.GetAltSerReqsDataOk(); ok {
		medComp.SetAltSerReqsData(v)
	}
	return medComp
}

// resolvePolicyArp returns a copy of the ARP that new PCC rules of smPolicy start from. TS 29.513
// clause 7.3.3 table 7.3.3-2 has the ARP of a PCC rule "as defined by operator specific algorithm"
// when an operator policy exists, so the ARP of the default QoS the PCF authorized for the session,
// which carries the operator's per-IMSI configuration, comes first (TS 29.512 clause 4.2.2.6). The
// subscribed default QoS ARP the SMF provided follows, then util.DefaultArp.
func resolvePolicyArp(smPolicy *pcfContext.UeSmPolicyData) *models.Arp {
	if smPolicy == nil {
		return util.DefaultArp()
	}
	if smPolicy.PolicyDecision != nil {
		sessRules := smPolicy.PolicyDecision.GetSessRules()
		for _, id := range slices.Sorted(maps.Keys(sessRules)) {
			if authDefQos, ok := sessRules[id].GetAuthDefQosOk(); ok && authDefQos.HasArp() {
				arp := authDefQos.GetArp()
				return util.CopyArp(&arp)
			}
		}
	}
	if smPolicy.PolicyContext != nil && smPolicy.PolicyContext.HasSubsDefQos() {
		subsDefQos := smPolicy.PolicyContext.GetSubsDefQos()
		arp := subsDefQos.GetArp()
		return util.CopyArp(&arp)
	}
	return util.DefaultArp()
}

// applyMediaComponentPreemption sets on arp the pre-emption capability and vulnerability that
// medComp suggests, if any, and returns arp. The suggestion belongs to the "MCPTT-Preemption"
// feature (TS 29.514 clause 4.2.2.21), so it is applied only when suppFeat, the features
// negotiated for the application session, support it (see suggestedPreemption); otherwise arp is
// left as it is.
func applyMediaComponentPreemption(arp *models.Arp, medComp *models.MediaComponent, suppFeat string) *models.Arp {
	if arp == nil {
		return nil
	}
	preemptCap, preemptVuln := suggestedPreemption(medComp, suppFeat)
	if preemptCap != nil {
		arp.SetPreemptCap(*preemptCap)
	}
	if preemptVuln != nil {
		arp.SetPreemptVuln(*preemptVuln)
	}
	return arp
}

// suggestedPreemption returns the pre-emption capability and vulnerability medComp suggests, each nil
// when it suggests none or when suppFeat, the features negotiated for its application session, do not
// support "MCPTT-Preemption" (TS 29.514 clause 4.2.2.21) together with the MCPTT and PrioritySharing
// features it requires (see util.CheckMCPTTPreemption).
func suggestedPreemption(medComp *models.MediaComponent, suppFeat string) (*models.PreemptionCapability, *models.PreemptionVulnerability) {
	if medComp == nil || !util.CheckMCPTTPreemption(suppFeat) {
		return nil, nil
	}
	preemptCap, _ := medComp.GetPreemptCapOk()
	preemptVuln, _ := medComp.GetPreemptVulnOk()
	return preemptCap, preemptVuln
}

// newRuleQosData creates the QoS data of a new PCC rule for medComp: base, the ARP the rule has
// whatever its holders suggest, is recorded for the session (see reauthorizeSharedRule), and the QoS
// data takes it with the pre-emption medComp suggests applied.
func newRuleQosData(smPolicy *pcfContext.UeSmPolicyData, id, var5qi int32, base *models.Arp,
	medComp *models.MediaComponent, suppFeat string,
) models.QosData {
	qosData := util.CreateQosData(id, var5qi, base)
	smPolicy.SetBaseArp(qosData.GetQosId(), qosData.GetArp())
	qosData.SetArp(*applyMediaComponentPreemption(util.CopyArp(base), medComp, suppFeat))
	return qosData
}

// combineHolderArps is the ARP of QoS data shared by holders whose suggested pre-emption is in demands:
// the priority level of base, and the pre-emption that protects every holder's media most. Each holder's
// own ARP is base with what it suggests applied, as when it installed the rule alone; the rule may
// pre-empt if any holder's may, and is not pre-emptable if any holder's is not. TS 29.513 clause 7.3.3
// table 7.3.3-2 leaves the ARP of a PCC rule to operator policy.
func combineHolderArps(base models.Arp, demands []qosDemand) models.Arp {
	combined := *util.CopyArp(&base)
	if len(demands) == 0 {
		return combined
	}
	mayPreempt, notPreemptable := false, false
	for _, d := range demands {
		preemptCap, preemptVuln := base.GetPreemptCap(), base.GetPreemptVuln()
		if d.preemptCap != nil {
			preemptCap = *d.preemptCap
		}
		if d.preemptVuln != nil {
			preemptVuln = *d.preemptVuln
		}
		mayPreempt = mayPreempt || preemptCap == models.PREEMPTIONCAPABILITY_MAY_PREEMPT
		notPreemptable = notPreemptable || preemptVuln == models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE
	}
	combined.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	if mayPreempt {
		combined.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
	}
	combined.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	if notPreemptable {
		combined.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	}
	return combined
}

// transferMedSubCompsRm converts the sub components of a media component of a modification. A sub component
// the merge patch sets to null is removed, and so is not among them.
func transferMedSubCompsRm(medSubCompsRm map[string]*models.MediaSubComponentRm) map[string]models.MediaSubComponent {
	medSubComps := make(map[string]models.MediaSubComponent, len(medSubCompsRm))
	for id, medSubCompRm := range medSubCompsRm {
		if medSubCompRm == nil {
			continue
		}
		fStatus, _ := medSubCompRm.GetFStatusOk()
		marBwDl, _ := medSubCompRm.GetMarBwDlOk()
		marBwUl, _ := medSubCompRm.GetMarBwUlOk()
		tosTrCl, _ := medSubCompRm.GetTosTrClOk()
		flowUsage, _ := medSubCompRm.GetFlowUsageOk()
		evSubscRm, _ := medSubCompRm.GetEvSubscOk()
		medSubComps[id] = models.MediaSubComponent{
			AfSigProtocol:    medSubCompRm.AfSigProtocol,
			EthfDescs:        medSubCompRm.GetEthfDescs(),
			FNum:             medSubCompRm.GetFNum(),
			FDescs:           medSubCompRm.GetFDescs(),
			AddInfoFlowDescs: medSubCompRm.GetAddInfoFlowDescs(),
			FStatus:          fStatus,
			MarBwDl:          marBwDl,
			MarBwUl:          marBwUl,
			TosTrCl:          tosTrCl,
			FlowUsage:        flowUsage,
			EvSubsc:          transferEvSubscRmToEvSubsc(evSubscRm),
		}
	}
	return medSubComps
}

// mergeMedCompPatch is the media component a modification makes of stored, the one the application session
// has (nil if none): the modification is a JSON merge patch (TS 29.514, clause 4.2.3.2; IETF RFC 7396), so
// what it leaves out stays as it was, what it sets to null is removed, and the rest replaces what was there --
// a sub component it changes the flows of keeps its other attributes, and the media component keeps its media
// type, QoS reference and sub components it does not name.
func mergeMedCompPatch(stored *models.MediaComponent, patch *models.MediaComponentRm) (*models.MediaComponent, error) {
	if stored == nil {
		return transferMedCompRmToMedComp(patch), nil
	}
	base, err := jsonDocument(stored)
	if err != nil {
		return nil, fmt.Errorf("media component %d: %w", stored.GetMedCompN(), err)
	}
	changes, err := jsonDocument(patch)
	if err != nil {
		return nil, fmt.Errorf("media component %d: %w", patch.GetMedCompN(), err)
	}
	merged, err := json.Marshal(applyMergePatch(base, changes))
	if err != nil {
		return nil, fmt.Errorf("media component %d: %w", stored.GetMedCompN(), err)
	}
	// Read back as a modification, which now has no nulls, so that it converts as one does.
	var mergedRm models.MediaComponentRm
	if err := json.Unmarshal(merged, &mergedRm); err != nil {
		return nil, fmt.Errorf("media component %d: %w", stored.GetMedCompN(), err)
	}
	return transferMedCompRmToMedComp(&mergedRm), nil
}

// jsonDocument is v as a JSON document of maps, slices and values, its numbers kept exact.
func jsonDocument(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(b))
	decoder.UseNumber()
	var doc any
	if err := decoder.Decode(&doc); err != nil {
		return nil, err
	}
	return doc, nil
}

// applyMergePatch applies a JSON merge patch to a document (IETF RFC 7396, clause 2). target is changed.
func applyMergePatch(target, patch any) any {
	changes, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	doc, ok := target.(map[string]any)
	if !ok {
		doc = map[string]any{}
	}
	for name, value := range changes {
		if value == nil {
			delete(doc, name)
		} else {
			doc[name] = applyMergePatch(doc[name], value)
		}
	}
	return doc
}

// present turns what a GetXOk accessor returns into a value and whether there is one: a removable attribute
// that is set to null has a nil value, and is not present.
func present[T any](v *T, _ bool) (T, bool) {
	if v == nil {
		var zero T
		return zero, false
	}
	return *v, true
}

// copyPresent sets an attribute through set when getOk has a value for it.
func copyPresent[T any](getOk func() (*T, bool), set func(T)) {
	if v, ok := present(getOk()); ok {
		set(v)
	}
}

// HandlePostAppSessionsContext - Creates a new Individual Application Session Context resource
// Initial provisioning of service information (DONE)
// Gate control (DONE)
// Initial provisioning of sponsored connectivity information (DONE)
// Subscriptions to Service Data Flow QoS notification control (DONE)
// Subscription to Service Data Flow Deactivation (DONE)
// Initial provisioning of traffic routing information (DONE)
// Subscription to resources allocation outcome (DONE)
// Invocation of Multimedia Priority Services (TODO)
// Support of content versioning (TODO)
func HandlePostAppSessionsContext(request *httpwrapper.Request) *httpwrapper.Response {
	logger.PolicyAuthorizationLog.Debugln("handle Create AppSessions")

	appSessCtx := request.Body.(models.AppSessionContext)

	response, locationHeader, problemDetails := postAppSessCtxProcedure(&appSessCtx)

	if response != nil {
		headers := http.Header{
			locationHeaderKey: {locationHeader},
		}
		stats.IncrementPcfPolicyAuthorizationStats("create", "application_sessions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusCreated, headers, response)
	} else if problemDetails != nil {
		stats.IncrementPcfPolicyAuthorizationStats("create", "application_sessions", "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementPcfPolicyAuthorizationStats("create", "events_subscription", "FAILURE")
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func postAppSessCtxProcedure(appSessCtx *models.AppSessionContext) (*models.AppSessionContext,
	string, *models.ProblemDetails,
) {
	ascReqData, _ := appSessCtx.GetAscReqDataOk()
	pcfSelf := pcfContext.PCF_Self()

	// Initial BDT policy indication(the only one which is not related to session)
	if ascReqData.GetBdtRefId() != "" {
		logger.PolicyAuthorizationLog.Infof("handling BDT Policy Indication for BdtRefId: %s", ascReqData.GetBdtRefId())
		respData, err := bdtPolicyIndication(pcfSelf, ascReqData.GetSuppFeat(), ascReqData.GetBdtRefId())
		if err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_REQUEST_PARAMETERS)
			logger.PolicyAuthorizationLog.Errorf("BDT Policy Indication failed: %v", err)
			return nil, "", problemDetail
		}
		appSessCtx.SetAscRespData(*respData) // the session is not published yet
		appSessID := fmt.Sprintf("BdtRefId-%s", ascReqData.GetBdtRefId())
		data := pcfContext.AppSessionData{
			AppSessionId:      appSessID,
			AppSessionContext: appSessCtx,
		}
		pcfSelf.AppSessionPool.Store(appSessID, &data)
		locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSessID)
		logger.PolicyAuthorizationLog.Infof("app Session Id[%s] Create", appSessID)
		return appSessCtx, locationHeader, nil
	}
	if ascReqData.GetUeIpv4() == "" && ascReqData.GetUeIpv6() == "" && ascReqData.GetUeMac() == "" {
		logger.PolicyAuthorizationLog.Errorln("UE address identifiers are all empty (IPv4/IPv6/MAC)")
		problemDetail := util.GetProblemDetail("UE address identifiers are all empty (IPv4/IPv6/MAC)", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", problemDetail
	}
	if ascReqData.HasAfRoutReq() && ascReqData.GetDnn() == "" {
		logger.PolicyAuthorizationLog.Errorln("DNN missing when AF Routing Requirement is provided")
		problemDetail := util.GetProblemDetail("DNN shall be present", util.ERROR_REQUEST_PARAMETERS)
		return nil, "", problemDetail
	}
	var smPolicy *pcfContext.UeSmPolicyData
	if tempSmPolicy, err := pcfSelf.SessionBinding(ascReqData); err != nil {
		problemDetail := util.GetProblemDetail(fmt.Sprintf("Session Binding failed[%s]",
			err.Error()), util.PDU_SESSION_NOT_AVAILABLE)
		return nil, "", problemDetail
	} else {
		smPolicy = tempSmPolicy
	}
	logger.PolicyAuthorizationLog.Infof("session Binding Success - UeIpv4[%s], UeIpv6[%s], UeMac[%s]",
		ascReqData.GetUeIpv4(), ascReqData.GetUeIpv6(), ascReqData.GetUeMac())

	// See the PolicyMu contract. Taken once the session is bound, held across the whole mutation
	// sequence — which installs PCC rules, QoS data and charging data into this session's stored
	// decision — and released before the notification, which is a blocking POST to the SMF. The
	// deferred OnceFunc covers the early returns below and does not undo the explicit release.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()
	// A refused creation installs nothing (TS 29.514, clause 4.2.2.2: rejected service information is
	// answered with a 403). Its media components are installed one by one, and a later one can
	// still be refused after an earlier one took its rule and its guaranteed rate, which no application
	// session would then be left to remove. Registered after the unlock, the restore runs before it.
	rollback := smPolicy.SnapshotForRollback()
	recordChangedRules := smPolicy.TrackPccRuleChanges()
	committed := false
	defer func() {
		if !committed {
			rollback()
		}
	}()
	ue := smPolicy.PcfUe
	updateSMpolicy := false

	var requestSuppFeat *pcfContext.SupportedFeature
	if tempRequestSuppFeat, err := pcfContext.NewSupportedFeature(ascReqData.GetSuppFeat()); err != nil {
		logger.PolicyAuthorizationLog.Errorln(err.Error())
	} else {
		requestSuppFeat = tempRequestSuppFeat
	}

	pcfSuppFeats := pcfSelf.PcfSuppFeats[models.SERVICENAME_NPCF_POLICYAUTHORIZATION]
	request, err := (&pcfSuppFeats).NegotiateWith(requestSuppFeat)
	if err != nil {
		logger.PolicyAuthorizationLog.Errorln(err.Error())
	}
	nSuppFeat := request.String()
	// InfluenceOnTrafficRouting = 1 in 29514 &  Traffic Steering Control support = 1 in 29512
	traffRoutSupp := util.CheckSuppFeat(nSuppFeat, 1) && util.CheckSuppFeat(smPolicy.PolicyDecision.GetSuppFeat(), 1)
	relatedPccRuleIds := make(map[string]string)
	logger.PolicyAuthorizationLog.Infof("negotiated Supported Feature: %s", nSuppFeat)
	logger.PolicyAuthorizationLog.Infof("traffic Routing Supported: %t", traffRoutSupp)

	if ascReqData.HasMedComponents() {
		// Handle Pcc rules
		// Each rule ranks after those of the media components before it: the voice before the video.
		var lastPrecedence int32
		nextPrecedence := func() (int32, error) {
			// A component before can share a rule that was there already, with a precedence of its own.
			lastPrecedence = max(lastPrecedence, highestPrecedence(smPolicy, relatedPccRuleIds))
			precedence, err := allocatePrecedence(smPolicy, lastPrecedence)
			if err == nil {
				lastPrecedence = precedence
			}
			return precedence, err
		}
		logger.PolicyAuthorizationLog.Infof("processing %d MediaComponents", len(ascReqData.GetMedComponents()))
		medComps := ascReqData.GetMedComponents()
		for _, medCompKey := range medCompKeysInOrder(medComps, func(c models.MediaComponent) int32 { return c.GetMedCompN() }) {
			medComp := medComps[medCompKey]
			var pccRule *models.PccRule
			var appID string
			var routeReq *models.AfRoutingRequirement
			// TODO: use specific algorithm instead of default, details in subsclause 7.3.3 of TS 29513
			var var5qi int32 = 9
			// Checked lookup: an unmapped media type must keep the default above rather than
			// becoming a 5QI of 0, which is not an assigned value.
			if mapped, ok := util.MediaTypeTo5qiMap[medComp.GetMedType()]; ok {
				var5qi = mapped
			}
			logger.PolicyAuthorizationLog.Infof("processing Media Component[%d]", medComp.GetMedCompN())
			if mediaRemoved(&medComp) {
				logger.PolicyAuthorizationLog.Infof("media Component[%d] is removed; it gets no PCC rule", medComp.GetMedCompN())
				continue
			}
			// with sub components left to carry flows; a component whose every sub component was removed
			// has none, and is installed for its application identifier, if it has one, or refused
			if len(medComp.GetMedSubComps()) > 0 {
				logger.PolicyAuthorizationLog.Infof("handling Media Component [%d] with %d sub-components", medComp.GetMedCompN(), len(medComp.GetMedSubComps()))
				var allFlowInfos []models.FlowInformation
				var medSubCompsList []models.MediaSubComponent
				for _, medSubComp := range activeMedSubComps(&medComp) {
					logger.PolicyAuthorizationLog.Debugf("extracting FlowInfos for FNum [%d]", medSubComp.GetFNum())

					if flowInfos, err := getFlowInfos(&medSubComp); err != nil {
						logger.PolicyAuthorizationLog.Errorf("failed to get FlowInfos for FNum [%d]: %v", medSubComp.GetFNum(), err)
						problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
						return nil, "", problemDetail
					} else {
						allFlowInfos = append(allFlowInfos, flowInfos...)
						medSubCompsList = append(medSubCompsList, medSubComp)
					}
				}
				if tempPccRule, problemDetail := handleCombinedMediaSubComponents(smPolicy, &medComp, medSubCompsList, var5qi, allFlowInfos, nextPrecedence,
					pendingMedia{comps: medComps, ruleIDs: relatedPccRuleIds, suppFeat: nSuppFeat}); problemDetail != nil {
					return nil, "", problemDetail
				} else {
					pccRule = tempPccRule
				}
				for _, medSubComp := range medSubCompsList {
					key := fmt.Sprintf("%d-%d", medComp.GetMedCompN(), medSubComp.GetFNum())
					relatedPccRuleIds[key] = pccRule.GetPccRuleId()
					logger.PolicyAuthorizationLog.Debugf("mapped PCC Rule ID [%s] to MediaSubComp Key [%s]", pccRule.GetPccRuleId(), key)
				}
				updateSMpolicy = true
				continue
			} else if medComp.GetAfAppId() != "" {
				appID = medComp.GetAfAppId()
				routeReq, _ = medComp.GetAfRoutReqOk()
				logger.PolicyAuthorizationLog.Debugf("using AF App ID [%s] and RouteReq [%v] from Media Component [%d]", appID, routeReq, medComp.GetMedCompN())
			} else if ascReqData.GetAfAppId() != "" {
				appID = ascReqData.GetAfAppId()
				routeReq, _ = ascReqData.GetAfRoutReqOk()
				logger.PolicyAuthorizationLog.Debugf("using AF App ID [%s] and RouteReq [%v] from AppSessionContext", appID, routeReq)
			} else {
				logger.PolicyAuthorizationLog.Warnf("media Component [%d] lacks both sub-components and AfAppId", medComp.GetMedCompN())
				problemDetail := util.GetProblemDetail("Media Component needs flows of subComp or afAppId",
					util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				return nil, "", problemDetail
			}
			// Find pccRule by AfAppId, otherwise create a new pcc rule
			logger.PolicyAuthorizationLog.Debugf("AfAppId: %s", appID)
			_, existingPccRule, found := util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.GetPccRules(), appID)
			if !found {
				logger.PolicyAuthorizationLog.Infof("no existing PCC Rule found for AppID: %s, creating a new one", appID)
				ruleID, err := allocatePccRuleId(smPolicy)
				if err != nil {
					return nil, "", util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				}
				precedence, err := nextPrecedence()
				if err != nil {
					return nil, "", util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				}
				pccRule = util.CreatePccRule(ruleID, precedence, nil, appID)

				// Set QoS Data: the policy's ARP with the pre-emption the media component suggests
				qosData := newRuleQosData(smPolicy, ruleID, var5qi, resolvePolicyArp(smPolicy), &medComp, nSuppFeat)
				arp, _ := qosData.GetArpOk()
				logger.PolicyAuthorizationLog.Debugf("created QoS Data with QosID: %s, 5QI: %d, ARP: %d", qosData.GetQosId(), qosData.GetVar5qi(), arp.GetPriorityLevel())

				if pcfContext.IsStandardisedGbr5QI(var5qi) {
					// update QoS Data according to request BitRate
					var ul, dl bool
					qosData, ul, dl = updateQosInMedComp(qosData, &medComp)
					logger.PolicyAuthorizationLog.Debugf("updated QoS Bitrate: QosID: %s, UL changed: %v, DL changed: %v", qosData.GetQosId(), ul, dl)

					if problemDetails := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetails != nil {
						logger.PolicyAuthorizationLog.Errorf("failed to modify remaining bitrate: %v", problemDetails)
						return nil, "", problemDetails
					}
				}
				util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, nil, &qosData, nil, nil)
				logger.PolicyAuthorizationLog.Debugf("set PCC Rule Related Data for RuleID: %s", pccRule.GetPccRuleId())

				logger.PolicyAuthorizationLog.Debugf("new PCC Rule created: RuleID: %s, AppID: %s, QosID: %s", pccRule.GetPccRuleId(), appID, qosData.GetQosId())
			} else {
				pccRule = existingPccRule
				logger.PolicyAuthorizationLog.Debugf("found existing PCC Rule for AppID: %s, RuleID: %s", appID, pccRule.GetPccRuleId())
				// The rule now carries this media too: see reauthorizeSharedRule.
				if problemDetails := reauthorizeSharedRule(smPolicy, pccRule, pendingMedia{comps: medComps, ruleIDs: relatedPccRuleIds, suppFeat: nSuppFeat},
					func(base models.QosData) qosDemand { return mediaDemand(base, &medComp, nil, nSuppFeat) }); problemDetails != nil {
					return nil, "", problemDetails
				}
			}
			// Initial provisioning of traffic routing information
			if traffRoutSupp {
				routedRule, problemDetails := provisioningOfTrafficRoutingInfo(smPolicy, appID, routeReq, medComp.GetFStatus())
				if problemDetails != nil {
					return nil, "", problemDetails
				}
				pccRule = routedRule
			}
			key := fmt.Sprintf("%d", medComp.GetMedCompN())
			relatedPccRuleIds[key] = pccRule.GetPccRuleId()
			updateSMpolicy = true
		}
	} else if ascReqData.GetAfAppId() != "" {
		// Initial provisioning of traffic routing information
		req := ascReqData
		if !req.HasAfRoutReq() || !traffRoutSupp {
			problemDetail := util.GetProblemDetail("Traffic routing not supported", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", problemDetail
		}
		afAppID := req.GetAfAppId()
		logger.PolicyAuthorizationLog.Infof("af influence on Traffic Routing - AppId[%s]", afAppID)
		routeReq, _ := req.GetAfRoutReqOk()
		pccRule, problemDetails := provisioningOfTrafficRoutingInfo(smPolicy, afAppID, routeReq, "")
		if problemDetails != nil {
			return nil, "", problemDetails
		}
		key := fmt.Sprintf("appID-%s", afAppID)
		relatedPccRuleIds[key] = pccRule.GetPccRuleId()
		updateSMpolicy = true
	} else {
		problemDetail := util.GetProblemDetail("AF Request need AfAppId or Media Component to match Service Data Flow",
			util.ERROR_REQUEST_PARAMETERS)
		return nil, "", problemDetail
	}

	// Event Subscription
	var eventSubs map[models.AfEventPcf]models.AfNotifMethod
	if evSubsc, ok := ascReqData.GetEvSubscOk(); ok {
		if problemDetails := checkEventsSubscription(evSubsc); problemDetails != nil {
			return nil, "", problemDetails
		}
		// Stored as it applies: a later modification that does not name the subscription takes the threshold
		// from it.
		dropUnsubscribedUsgThres(evSubsc)
		var changed bool
		eventSubs, changed = subscribeAfEvents(smPolicy, evSubsc.GetEvents(), slices.Collect(maps.Values(relatedPccRuleIds)))
		updateSMpolicy = updateSMpolicy || changed
	} else {
		logger.PolicyAuthorizationLog.Infof("no AF Event Subscriptions present in request")
	}

	// Initial provisioning of sponsored connectivity information
	usageMonitoringID := ""
	if ascReqData.GetAspId() != "" && ascReqData.GetSponId() != "" {
		// SponsoredConnectivity = 2 in 29514 &  SponsoredConnectivity support = 12 in 29512
		logger.PolicyAuthorizationLog.Infof("sponsored Connectivity Requested: AspId=%s, SponId=%s", ascReqData.GetAspId(), ascReqData.GetSponId())
		supp := util.CheckSuppFeat(nSuppFeat, 2) && util.CheckSuppFeat(smPolicy.PolicyDecision.GetSuppFeat(), 12)
		if !supp {
			problemDetail := util.GetProblemDetail("Sponsored Connectivity not supported", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			logger.PolicyAuthorizationLog.Errorln("sponsored Connectivity not supported by UE or Policy Decision")
			return nil, "", problemDetail
		}
		umID := util.GetUmId(ascReqData.GetAspId(), ascReqData.GetSponId())
		var umData *models.UsageMonitoringData
		var threshold *models.UsageThreshold
		if evSubsc, ok := ascReqData.GetEvSubscOk(); ok {
			threshold, _ = evSubsc.GetUsgThresOk()
		}
		if tempUmData, err := extractUmData(umID, eventSubs, threshold); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			logger.PolicyAuthorizationLog.Errorf("error extracting UsageMonitoringData: %v", err)
			return nil, "", problemDetail
		} else {
			umData = tempUmData
		}
		if err := handleSponsoredConnectivityInformation(smPolicy, relatedPccRuleIds, ascReqData.GetAspId(),
			ascReqData.GetSponId(), ascReqData.GetSponStatus(), umData, &updateSMpolicy); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			logger.PolicyAuthorizationLog.Errorf("failed to handle Sponsored Connectivity: %v", err)
			return nil, "", problemDetail
		}
		if umData != nil && ascReqData.GetSponStatus() != models.SPONSORINGSTATUS_SPONSOR_DISABLED {
			usageMonitoringID = umID
		}
	}
	if problemDetail := refuseSponsorConflict(smPolicy, nil, slices.Collect(maps.Values(relatedPccRuleIds)),
		sponsorOf(ascReqData)); problemDetail != nil {
		return nil, "", problemDetail
	}

	// Nothing below refuses the creation: it is applied.
	committed = true

	// Allocate App Session Id
	appSessID := ue.AllocUeAppSessionId(pcfSelf)
	ascRespData := models.AppSessionContextRespData{}
	ascRespData.SetSuppFeat(nSuppFeat)
	appSessCtx.SetAscRespData(ascRespData)
	// Associate App Session to SMPolicy
	smPolicy.AddAppSession(appSessID)
	data := pcfContext.AppSessionData{
		AppSessionId:      appSessID,
		AppSessionContext: appSessCtx,
		SmPolicyData:      smPolicy,
		UsageMonitoringId: usageMonitoringID,
	}
	logger.PolicyAuthorizationLog.Infof("created/updated AppSession with ID [%s]", appSessID)
	logger.PolicyAuthorizationLog.Debugf("appSession [%s]: %d media components, %d related PCC rules, %d PCC rules in the SM policy",
		appSessID, len(ascReqData.GetMedComponents()), len(relatedPccRuleIds), len(smPolicy.PolicyDecision.GetPccRules()))
	if len(relatedPccRuleIds) > 0 {
		data.RelatedPccRuleIds = relatedPccRuleIds
		data.PccRuleIdMapToCompId = reverseStringMap(relatedPccRuleIds)
		logger.PolicyAuthorizationLog.Debugw("relatedPccRuleIds", "value", relatedPccRuleIds)
		logger.PolicyAuthorizationLog.Debugw("PccRuleIdMapToCompId", "value", data.PccRuleIdMapToCompId)
	}

	evsNotif := models.EventsNotification{}
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		data.Events = eventSubs
		evSubsc, _ := ascReqData.GetEvSubscOk()
		data.EventUri = evSubsc.GetNotifUri()
		logger.PolicyAuthorizationLog.Debugf("registered Evt Sub for App Session ID: %s-NotifUri:[%s]", appSessID, data.EventUri)
		if _, exist := eventSubs[models.AFEVENTPCF_PLMN_CHG]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_PLMN_CHG,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if plmnID, ok := smPolicy.PolicyContext.GetServingNetworkOk(); ok {
				evsNotif.SetPlmnId(*models.NewPlmnIdNid(plmnID.GetMcc(), plmnID.GetMnc()))
				logger.PolicyAuthorizationLog.Debugf("PLMN ID set in Event Notification: %s-%s", plmnID.GetMcc(), plmnID.GetMnc())
			}
		}
		if _, exist := eventSubs[models.AFEVENTPCF_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if v, ok := smPolicy.PolicyContext.GetAccessTypeOk(); ok {
				evsNotif.SetAccessType(*v)
			}
			if v, ok := smPolicy.PolicyContext.GetRatTypeOk(); ok {
				evsNotif.SetRatType(*v)
			}
		}
		logger.PolicyAuthorizationLog.Debugf("AccessType and RatType set for ACCESS_TYPE_CHANGE")
	}
	if evsNotif.GetEvNotifs() == nil {
		appSessCtx.EvsNotif = nil
		logger.PolicyAuthorizationLog.Debugln("no event notifications to include in App Session Context")
	} else {
		appSessCtx.SetEvsNotif(evsNotif)
	}
	pcfSelf.AppSessionPool.Store(appSessID, &data)
	locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSessID)
	logger.PolicyAuthorizationLog.Infof("app session Id[%s] Create", appSessID)
	// The session is published: what the AF is answered with is marshalled after the lock is released, so it
	// is a copy, as for a modification.
	response := snapshotAppSessionContext(appSessCtx)

	// Send Notification to SMF
	if updateSMpolicy {
		// A snapshot, not the stored decision: what goes out is marshalled after the lock is
		// released. buildRelatedSmPolicyDecision hands back the stored decision itself when there
		// is nothing to filter, and otherwise carries the containers it does not rebuild over by
		// reference, so cloning its result is what makes either outcome safe to publish.
		filteredDecision := buildRelatedSmPolicyDecision(smPolicy.PolicyDecision, relatedPccRuleIds)
		notified := snapshotForNotification(filteredDecision)
		installed := slices.Collect(maps.Values(relatedPccRuleIds))
		reportedRuleIds := allocationWatchedElsewhere(&data, installed)
		if _, subscribed := eventSubs[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]; subscribed {
			reportedRuleIds = installed
		}
		notifySmf := queueSmfNotification(smPolicy, notified, recordChangedRules(notified, reportedRuleIds))
		logger.PolicyAuthorizationLog.Debugf("notifying the SM policy of PDU session[%d]: %d PCC rules, %d QoS decisions",
			smPolicy.PolicyContext.GetPduSessionId(), len(notified.GetPccRules()), len(notified.GetQosDecs()))
		unlockPolicy()

		notifySmf()
	}
	return response, locationHeader, nil
}

// Called only from postAppSessCtxProcedure and ModAppSessionContextProcedure, both of which
// hold PolicyMu across the call. This writes the session's stored decision and must not take
// the lock itself: sync.RWMutex is not reentrant, so acquiring it here would wedge the
// session for good.
func handleCombinedMediaSubComponents(
	smPolicy *pcfContext.UeSmPolicyData,
	medComp *models.MediaComponent,
	medSubComps []models.MediaSubComponent,
	var5qi int32,
	flowInfos []models.FlowInformation,
	precedenceFor func() (int32, error),
	pending pendingMedia,
) (*models.PccRule, *models.ProblemDetails) {
	// A removed sub component counts for nothing below: neither its rates nor its flow status.
	medSubComps = slices.DeleteFunc(slices.Clone(medSubComps), func(sub models.MediaSubComponent) bool {
		return sub.GetFStatus() == models.FLOWSTATUS_REMOVED
	})
	// Step 1: Try to find an existing PCC Rule with exactly the given FlowInfos (see GetPccRuleByFlowInfos)
	_, existingPccRule, found := util.GetPccRuleByFlowInfos(smPolicy.PolicyDecision.GetPccRules(), flowInfos)
	var pccRule *models.PccRule
	// ----------------------------------------------------------------
	// Step 2: If no existing PCC Rule found, create a new one
	// ----------------------------------------------------------------
	if !found {
		logger.PolicyAuthorizationLog.Infof("no existing PCC Rule found for combined FlowInfos. Creating new PCC Rule.")
		ruleID, err := allocatePccRuleId(smPolicy)
		if err != nil {
			return nil, util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		}
		precedence, err := precedenceFor()
		if err != nil {
			return nil, util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		}
		// Create new PCC Rule (TS 29.214: QoS and PCC Rule handling)
		pccRule = util.CreatePccRule(ruleID, precedence, nil, "")
		logger.PolicyAuthorizationLog.Infof("created new PCC Rule ID [%s]", pccRule.GetPccRuleId())
		// The ARP of a media flow described by sub components: priority level 8, may pre-empt and is
		// not pre-emptable, unless the media component suggests its own pre-emption values and the
		// features negotiated for the application session include "MCPTT-Preemption"
		// (TS 29.514 clause 4.2.2.21).
		arp := models.NewArpWithDefaults()
		arp.SetPriorityLevel(8)
		arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
		arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
		qosData := newRuleQosData(smPolicy, ruleID, var5qi, arp, medComp, pending.suppFeat)
		logger.PolicyAuthorizationLog.Infof("created QosData ID [%s] (5QI=%d)", qosData.GetQosId(), var5qi)

		// For a GBR flow, update QoS according to MediaSubComponents
		if pcfContext.IsStandardisedGbr5QI(var5qi) {
			var anyUL, anyDL bool
			if len(medSubComps) > 0 {
				qosData, anyUL, anyDL = updateQosInMedSubComps(&qosData, medComp, medSubComps)
			}
			if problemDetails := modifyRemainBitRate(smPolicy, &qosData, anyUL, anyDL); problemDetails != nil {
				return nil, problemDetails
			}
		}

		// Assign Packet Filter IDs to FlowInfos and map them to PCC Rule
		for i := range flowInfos {
			flowInfos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
			smPolicy.PackFiltMapToPccRuleId[flowInfos[i].GetPackFiltId()] = pccRule.GetPccRuleId()
			logger.PolicyAuthorizationLog.Debugf("assigned PackFiltId [%s] to PCC Rule ID [%s]", flowInfos[i].GetPackFiltId(), pccRule.GetPccRuleId())
			smPolicy.PackFiltIdGenarator++
		}
		pccRule.SetFlowInfos(flowInfos)
		flowStatus := medComp.GetFStatus()
		for _, sc := range medSubComps {
			st := sc.GetFStatus()
			if st == "" {
				continue
			}
			flowStatus = st
			break
		}
		tcData := util.CreateTcData(ruleID, "", flowStatus)
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, &qosData, nil, nil)
		logger.PolicyAuthorizationLog.Debugf("pcc Rule ID [%s]", pccRule.GetPccRuleId())
	} else {
		// ----------------------------------------------------------------
		// Step 3 : Existing PCC Rule found, merge new flows and update if needed
		// ----------------------------------------------------------------
		pccRule = existingPccRule
		logger.PolicyAuthorizationLog.Infof("found existing PCC Rule ID [%s]", pccRule.GetPccRuleId())

		if pccRule.HasRefQosData() && len(pccRule.GetRefQosData()) > 0 {
			if !smPolicy.PolicyDecision.HasQosDecs() {
				logger.PolicyAuthorizationLog.Warnf("existing PCC Rule [%s] has RefQosData but QosDecs is nil", pccRule.GetPccRuleId())
			} else {
				for _, qosRef := range pccRule.GetRefQosData() {
					if qosData, ok := smPolicy.PolicyDecision.GetQosDecs()[qosRef]; ok {
						logger.PolicyAuthorizationLog.Debugf("existing PCC Rule [%s] has QosData ID [%s]",
							pccRule.GetPccRuleId(), qosData.GetQosId())
					} else {
						logger.PolicyAuthorizationLog.Warnf("existing PCC Rule [%s] has RefQosData [%s] but not found in QosDecs",
							pccRule.GetPccRuleId(), qosRef)
					}
				}
			}
		} else {
			logger.PolicyAuthorizationLog.Infof("existing PCC Rule [%s] has no QosData references", pccRule.GetPccRuleId())
		}

		// The rule another media holds now carries this one too: its rates are what both need, authorized
		// against the budget, and a request that does not fit is refused rather than stored with the rates
		// left as they were.
		if problemDetails := reauthorizeSharedRule(smPolicy, pccRule, pending, func(base models.QosData) qosDemand {
			return mediaDemand(base, medComp, medSubComps, pending.suppFeat)
		}); problemDetails != nil {
			return nil, problemDetails
		}
	}

	smPolicy.PolicyDecision.GetPccRules()[pccRule.GetPccRuleId()] = pccRule
	logger.PolicyAuthorizationLog.Debugf("pcc Rule ID [%s] stored successfully in PolicyDecision", pccRule.GetPccRuleId())
	logger.PolicyAuthorizationLog.Debugf("final PCC Rule Snapshot for ID [%s]:", pccRule.GetPccRuleId())
	logger.PolicyAuthorizationLog.Debugf("Precedence: %d", pccRule.GetPrecedence())
	for _, fi := range pccRule.GetFlowInfos() {
		logger.PolicyAuthorizationLog.Debugf("FlowDescription: %s, PackFiltId: %s", fi.GetFlowDescription(), fi.GetPackFiltId())
	}
	logger.PolicyAuthorizationLog.Debugf("RefQosData:")
	for _, qosRef := range pccRule.GetRefQosData() {
		qosData, ok := smPolicy.PolicyDecision.GetQosDecs()[qosRef]
		if ok {
			logger.PolicyAuthorizationLog.Debugf("QosId: %s, 5QI: %d", qosData.GetQosId(), qosData.GetVar5qi())
		} else {
			logger.PolicyAuthorizationLog.Warnf("    QosData reference [%s] not found", qosRef)
		}
	}
	return pccRule, nil
}

// snapshotForNotification clones a stored decision for publication, or returns nil when there is
// none.
//
// A notification carries the decision by pointer and the field is optional, so the code this
// replaces passed a nil straight through. Cloning has to keep that: a session with no stored
// decision must still be answerable rather than take the process down. Callers hold PolicyMu, so
// this clones directly rather than asking for a snapshot.
func snapshotForNotification(decision *models.SmPolicyDecision) *models.SmPolicyDecision {
	if decision == nil {
		return nil
	}
	snapshot := pcfContext.CloneSmPolicyDecisionContainers(*decision)

	return &snapshot
}

// withRemovals adds to a decision about to be notified the NULL entries removed records, for whatever the
// procedure took out of the decision and the decision does not have again: a notification is incremental, and
// the SMF removes a PCC rule, or a decision a rule referred to, only when the entry for it is NULL (TS 29.512,
// clause 4.2.6.2.1). Without them the SMF keeps enforcing rules whose guaranteed rate the PCF has already
// given back.
func withRemovals(notified, removed *models.SmPolicyDecision) {
	if notified == nil || removed == nil {
		return
	}
	nullsFor(notified.GetPccRules, notified.SetPccRules, removed.GetPccRules())
	nullsFor(notified.GetQosDecs, notified.SetQosDecs, removed.GetQosDecs())
	nullsFor(notified.GetChgDecs, notified.SetChgDecs, removed.GetChgDecs())
	nullsFor(notified.GetTraffContDecs, notified.SetTraffContDecs, removed.GetTraffContDecs())
	nullsFor(notified.GetUmDecs, notified.SetUmDecs, removed.GetUmDecs())
	nullsFor(notified.GetConds, notified.SetConds, removed.GetConds())
}

// nullsFor sets to NULL, in the map get gives (set gives one if it has none), each key of removed it lacks.
func nullsFor[T any](get func() map[string]*T, set func(map[string]*T), removed map[string]*T) {
	if len(removed) == 0 {
		return
	}
	decs := get()
	if decs == nil {
		decs = make(map[string]*T, len(removed))
		set(decs)
	}
	for id := range removed {
		if _, kept := decs[id]; !kept {
			decs[id] = nil
		}
	}
}

func buildRelatedSmPolicyDecision(
	policyDecision *models.SmPolicyDecision,
	relatedPccRuleIds map[string]string,
) *models.SmPolicyDecision {
	if policyDecision == nil || len(relatedPccRuleIds) == 0 {
		return policyDecision
	}

	filteredDecision := *policyDecision
	pccRules := make(map[string]*models.PccRule)
	qosDecs := make(map[string]*models.QosData)
	traffContDecs := make(map[string]*models.TrafficControlData)
	chgDecs := make(map[string]*models.ChargingData)
	umDecs := make(map[string]*models.UsageMonitoringData)

	for _, pccRuleID := range relatedPccRuleIds {
		pccRule, ok := policyDecision.GetPccRules()[pccRuleID]
		if !ok {
			continue
		}
		pccRuleCopy := *pccRule
		pccRules[pccRuleID] = &pccRuleCopy

		for _, qosID := range pccRule.GetRefQosData() {
			if qos, ok := policyDecision.GetQosDecs()[qosID]; ok {
				qosCopy := *qos
				qosDecs[qosID] = &qosCopy
			}
		}
		for _, tcID := range pccRule.GetRefTcData() {
			if tc, ok := policyDecision.GetTraffContDecs()[tcID]; ok {
				tcCopy := *tc
				traffContDecs[tcID] = &tcCopy
			}
		}
		for _, chgID := range pccRule.GetRefChgData() {
			if chg, ok := policyDecision.GetChgDecs()[chgID]; ok {
				chgCopy := *chg
				chgDecs[chgID] = &chgCopy
			}
		}
		for _, umID := range pccRule.GetRefUmData() {
			if um, ok := policyDecision.GetUmDecs()[umID]; ok {
				umCopy := *um
				umDecs[umID] = &umCopy
			}
		}
	}

	filteredDecision.SetPccRules(pccRules)
	if len(qosDecs) > 0 {
		filteredDecision.SetQosDecs(qosDecs)
	} else {
		filteredDecision.QosDecs = nil
	}
	if len(traffContDecs) > 0 {
		filteredDecision.SetTraffContDecs(traffContDecs)
	} else {
		filteredDecision.TraffContDecs = nil
	}
	if len(chgDecs) > 0 {
		filteredDecision.SetChgDecs(chgDecs)
	} else {
		filteredDecision.SetChgDecs(nil)
	}
	if len(umDecs) > 0 {
		filteredDecision.SetUmDecs(umDecs)
	} else {
		filteredDecision.SetUmDecs(nil)
	}

	return &filteredDecision
}

// HandleDeleteAppSession - Deletes an existing Individual Application Session Context
func HandleDeleteAppSessionContext(request *httpwrapper.Request) *httpwrapper.Response {
	eventsSubscReqData := request.Body.(*models.EventsSubscReqData)
	appSessID := request.Params["appSessionId"]
	logger.PolicyAuthorizationLog.Infof("handle Del AppSessions, AppSessionId[%s]", appSessID)

	problemDetails := DeleteAppSessionContextProcedure(appSessID, eventsSubscReqData)
	if problemDetails == nil {
		stats.IncrementPcfPolicyAuthorizationStats("delete", "application_sessions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
	stats.IncrementPcfPolicyAuthorizationStats("delete", "application_sessions", "FAILURE")
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func DeleteAppSessionContextProcedure(appSessID string,
	eventsSubscReqData *models.EventsSubscReqData,
) *models.ProblemDetails {
	pcfSelf := pcfContext.PCF_Self()
	var appSession *pcfContext.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessID); ok {
		appSession = val.(*pcfContext.AppSessionData)
	}
	if appSession == nil {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		return problemDetail
	}
	if eventsSubscReqData != nil {
		logger.PolicyAuthorizationLog.Warnln("delete AppSessions does not support with Event Subscription")
	}
	// Remove related pcc rule resource
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		// A background data transfer session: it has no SM policy, so no rules to remove and no SMF to tell.
		pcfSelf.AppSessionPool.Delete(appSessID)
		logger.PolicyAuthorizationLog.Infof("app session Id[%s] Del", appSessID)
		return nil
	}

	// Held from the first change to the session's policy until just before the notification goes
	// out, and no further: the dispatcher calls its handler synchronously, so that send is a
	// blocking POST to the SMF. sync.OnceFunc is what makes both true at once — the deferred call
	// covers every early return below, and the explicit one before the send is not undone by it.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()

	// What is removed, for the SMF to be told of: sub components that share a rule remove it once, and a rule
	// another application session of the PDU session holds as well stays for it.
	removed := models.NewSmPolicyDecisionWithDefaults()
	recordChangedRules := smPolicy.TrackPccRuleChanges()
	held := appSession.RelatedPccRuleIds
	monitored := monitorsUsage(appSession, slices.Collect(maps.Values(held)))
	appSession.RelatedPccRuleIds = nil
	appSession.PccRuleIdMapToCompId = nil
	if monitored {
		// The rules that stay for other sessions are not monitored for this one any more.
		stopUsageMonitoring(appSession, slices.Collect(maps.Values(held)), removed)
	}
	for _, pccRuleID := range held {
		if _, done := removed.GetPccRules()[pccRuleID]; done {
			continue
		}
		if ruleHeldElsewhere(appSession, pccRuleID) {
			// It stays for the others, with the rates they need rather than the ones this session did.
			if rule, ok := smPolicy.PolicyDecision.GetPccRules()[pccRuleID]; ok {
				if problem := reauthorizeSharedRule(smPolicy, rule, pendingMedia{}, nil); problem != nil {
					logger.PolicyAuthorizationLog.Warnf("QoS of rule %s left as it was: %s", pccRuleID, problem.GetDetail())
				}
			}
			continue
		}
		if err := smPolicy.RemovePccRule(pccRuleID, removed); err != nil {
			logger.PolicyAuthorizationLog.Warnln(err.Error())
		}
	}

	smPolicy.RemoveAppSession(appSessID)

	logger.PolicyAuthorizationLog.Infof("app session Id[%s] Del", appSessID)

	pcfSelf.AppSessionPool.Delete(appSessID)

	smPolicy.ArrangeExistEventSubscription()

	// Notify SMF About Pcc Rule moval
	// A snapshot, not the stored decision. What goes out is marshalled after the lock is released,
	// and sending the stored pointer would be marshalling containers another goroutine may be
	// writing. Cloned here rather than through SnapshotPolicyDecision because the lock is held.
	notified := snapshotForNotification(smPolicy.PolicyDecision)
	withRemovals(notified, removed)
	notifySmf := queueSmfNotification(smPolicy, notified, recordChangedRules(notified, nil))
	unlockPolicy()

	notifySmf()
	return nil
}

// HandleGetAppSession - Reads an existing Individual Application Session Context
func HandleGetAppSessionContext(request *httpwrapper.Request) *httpwrapper.Response {
	appSessID := request.Params["appSessionId"]
	logger.PolicyAuthorizationLog.Infof("handle Get AppSessions, AppSessionId[%s]", appSessID)

	problemDetails, response := GetAppSessionContextProcedure(appSessID)
	if problemDetails == nil {
		stats.IncrementPcfPolicyAuthorizationStats("get", "application_sessions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	stats.IncrementPcfPolicyAuthorizationStats("get", "application_sessions", "FAILURE")
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func GetAppSessionContextProcedure(appSessID string) (*models.ProblemDetails, *models.AppSessionContext) {
	pcfSelf := pcfContext.PCF_Self()

	var appSession *pcfContext.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessID); ok {
		appSession = val.(*pcfContext.AppSessionData)
	}
	if appSession == nil {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		return problemDetail, nil
	}
	logger.PolicyAuthorizationLog.Debugf("app Session Id[%s] Get", appSessID)
	// A copy taken under the session's lock: the context is marshalled after this returns, while a
	// modification may be writing it.
	lock := appSession.StateLock()
	lock.Lock()
	defer lock.Unlock()
	return nil, snapshotAppSessionContext(appSession.AppSessionContext)
}

// HandleModAppSession - Modifies an existing Individual Application Session Context
func HandleModAppSessionContext(request *httpwrapper.Request) *httpwrapper.Response {
	appSessID := request.Params["appSessionId"]
	ascUpdateData := request.Body.(models.AppSessionContextUpdateData)
	logger.PolicyAuthorizationLog.Infof("handle Modify AppSessions, AppSessionId[%s]", appSessID)

	problemDetails, response := ModAppSessionContextProcedure(appSessID, ascUpdateData)
	if problemDetails == nil {
		stats.IncrementPcfPolicyAuthorizationStats("update", "application_sessions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	}
	stats.IncrementPcfPolicyAuthorizationStats("update", "application_sessions", "FAILURE")
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func ModAppSessionContextProcedure(appSessID string,
	ascUpdateData models.AppSessionContextUpdateData,
) (*models.ProblemDetails, *models.AppSessionContext) {
	pcfSelf := pcfContext.PCF_Self()
	var appSession *pcfContext.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessID); ok {
		appSession = val.(*pcfContext.AppSessionData)
	}
	if appSession == nil {
		problemDetail := util.GetProblemDetail("cannot find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		return problemDetail, nil
	}
	appSessCtx := appSession.AppSessionContext
	if bdtRefID := ascUpdateData.GetBdtRefId(); bdtRefID != "" {
		// The UDR is asked with what the request carries, and nothing of the session is written until it
		// has answered: a refused modification leaves the session as it was, and one that waits for the UDR
		// cannot overwrite what a concurrent one was accepted with. The reference and the response data
		// are then published together, under the session's lock.
		lock := appSession.StateLock()
		lock.Lock()
		ascReqData, _ := appSessCtx.GetAscReqDataOk()
		reqSuppFeat := ascReqData.GetSuppFeat()
		lock.Unlock()
		respData, err := bdtPolicyIndication(pcfSelf, reqSuppFeat, bdtRefID)
		if err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_REQUEST_PARAMETERS)
			return problemDetail, nil
		}
		lock.Lock()
		ascReqData, _ = appSessCtx.GetAscReqDataOk()
		ascReqData.SetBdtRefId(bdtRefID)
		appSessCtx.SetAscRespData(*respData)
		response := snapshotAppSessionContext(appSessCtx)
		lock.Unlock()
		logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Updated", appSessID)
		return nil, response
	}
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("cannot find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		return problemDetail, nil
	}

	// See the PolicyMu contract. Taken after the nil check, held across the whole mutation
	// sequence, and released before the notification, which is a blocking POST to the SMF. The
	// deferred OnceFunc covers every early return below, and does not undo the explicit release.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()
	// A refused modification leaves the application session and the SM policy as they were: updated service
	// information that is not acceptable is answered with a 403 (TS 29.514, clause 4.2.3.2), and the session
	// keeps the service information it had. The media components of the patch are all removed before any is
	// reinstalled, and a later one can still be refused, so everything the request writes before its last
	// refusal is put back. Registered after the unlock, the restore runs before it, under the lock.
	rollback := snapshotAppSessionForRollback(appSession)
	recordChangedRules := smPolicy.TrackPccRuleChanges()
	committed := false
	defer func() {
		if !committed {
			rollback()
		}
	}()
	// InfluenceOnTrafficRouting = 1 in 29514 &  Traffic Steering Control support = 1 in 29512
	ascReqData, _ := appSessCtx.GetAscReqDataOk()
	ascRespData, _ := appSessCtx.GetAscRespDataOk()
	traffRoutSupp := util.CheckSuppFeat(ascRespData.GetSuppFeat(),
		1) && util.CheckSuppFeat(smPolicy.PolicyDecision.GetSuppFeat(), 1)
	relatedPccRuleIds := make(map[string]string)
	updateSMpolicy := false
	// What the modification takes out of the decision, for the SMF to be told of.
	removed := models.NewSmPolicyDecisionWithDefaults()

	if ascUpdateData.HasMedComponents() {
		// After every rule the session has before any is removed: where a component the patch adds goes, so that
		// it cannot take the precedence of a rule the patch replaces and reinstalls after it.
		lastPrecedence := highestPrecedence(smPolicy, appSession.RelatedPccRuleIds)
		updatedMedComps := ascUpdateData.GetMedComponents()
		updatedCompNs := medCompKeysInOrder(updatedMedComps, func(c *models.MediaComponentRm) int32 {
			if c == nil { // null in the patch: the component is only removed
				return 0
			}
			return c.GetMedCompN()
		})
		if ascUpdateData.GetSipForkInd() == models.SIPFORKINGINDICATION_SEVERAL_DIALOGUES {
			// One of several forked answers leaves this media out, and another can still have it: it "shall remain
			// as authorized and the PCF shall not take any action on that media component(s)" (TS 29.514, Annex
			// B.3.1). The answer that is accepted comes without the indication, and removes what it has to. Media
			// is left out either as REMOVED or as null in the merge patch, and neither is acted on.
			updatedCompNs = slices.DeleteFunc(updatedCompNs, func(compN string) bool {
				_, stored := ascReqData.GetMedComponents()[compN]
				medCompRm := updatedMedComps[compN]
				return stored && (medCompRm == nil || medCompRm.GetFStatus() == models.FLOWSTATUS_REMOVED)
			})
		}
		// What each component becomes: the patch merged into the component the session has (TS 29.514, clause
		// 4.2.3.2, a JSON merge patch), worked out before the session's components are removed below.
		replacements := make(map[string]*models.MediaComponent, len(updatedCompNs))
		storedMedComps := ascReqData.GetMedComponents()
		for _, compN := range updatedCompNs {
			medCompRm := updatedMedComps[compN]
			if reflect.ValueOf(medCompRm).IsZero() {
				continue // null in the patch: the component is only removed
			}
			var stored *models.MediaComponent
			if comp, ok := storedMedComps[compN]; ok {
				stored = &comp
			}
			merged, err := mergeMedCompPatch(stored, medCompRm)
			if err != nil {
				return util.GetProblemDetail(err.Error(), util.ERROR_REQUEST_PARAMETERS), nil
			}
			enableSubCompsOfRemoved(merged, medCompRm)
			replacements[compN] = merged
		}
		// Every component the patch names is removed before any is reinstalled, so that the guaranteed rate the
		// old ones held is back in the budget for all the new ones, whatever their order: a patch that moves
		// bandwidth from the video to the audio must not find the budget still taken by the old video.
		//
		// A component that is reinstalled takes the precedence its rule had, so that a patch of some components
		// keeps their order against the ones it leaves alone: a re-INVITE of the audio alone must not put it
		// after the video. What each component's rules are, and their precedences, is taken before any is
		// removed: components that share a rule all had its precedence, though only the removal of the last of
		// them removes it. A rule that stays, because a component or session the patch leaves alone holds it,
		// keeps its precedence for itself; a component the patch adds, or whose rule stays, goes after the session's.
		oldRules := make(map[string][]*models.PccRule, len(updatedCompNs))
		for _, compN := range updatedCompNs {
			oldRules[compN] = mediaRules(appSession, compN)
		}
		for _, compN := range updatedCompNs {
			// A component the patch only removes reinstalls nothing, and the SMF still has to be told its
			// rules are gone.
			if removeMediaComp(appSession, compN, removed) {
				updateSMpolicy = true
			}
		}
		// What each component the patch reinstalls may inherit: the precedences of the rules it held that are
		// gone. One the patch only removes installs no rule, and inherits nothing.
		inheritable := make(map[string][]int32, len(replacements))
		for _, compN := range updatedCompNs {
			if _, reinstall := replacements[compN]; !reinstall {
				continue // removal only
			}
			for _, rule := range oldRules[compN] {
				if _, stays := smPolicy.PolicyDecision.GetPccRules()[rule.GetPccRuleId()]; stays {
					continue
				}
				if p := rule.GetPrecedence(); p != 0 && !slices.Contains(inheritable[compN], p) {
					inheritable[compN] = append(inheritable[compN], p)
				}
			}
			slices.Sort(inheritable[compN])
		}
		// precedenceFor is the precedence of a rule installed for component compN: the lowest it inherits that
		// no rule has yet, or the next after the session's rules. It is asked for when a rule is about to be installed,
		// so that a precedence goes to a rule that is installed, not to a component that installs none or
		// takes up a rule already installed: components that shared a rule and now ask for different flows get
		// distinct rules, which must not have the same precedence (TS 29.512, clause 4.2.6.2.1), the first of
		// them the one the rule had, and one that asks for the same flows again shares the rule of the first.
		precedenceFor := func(compN string) (int32, error) {
			for _, p := range inheritable[compN] {
				if !precedenceInUse(smPolicy.PolicyDecision.GetPccRules(), p) {
					return p, nil
				}
			}
			// After the rules the components before share with another session, too.
			lastPrecedence = max(lastPrecedence, highestPrecedence(smPolicy, relatedPccRuleIds))
			precedence, err := allocatePrecedence(smPolicy, lastPrecedence)
			if err == nil {
				lastPrecedence = precedence
			}
			return precedence, err
		}
		for _, compN := range updatedCompNs {
			medComp, reinstall := replacements[compN]
			if !reinstall {
				continue // removal only
			}
			// The session keeps the component it now has, which is what the next modification removes.
			// removeMediaComp took the old one out of it, and without the new one a later re-INVITE
			// would find nothing to remove and leave the rules of this one, and their guaranteed rate,
			// installed.
			storeMediaComp(appSessCtx, compN, *medComp)
			if mediaRemoved(medComp) {
				logger.PolicyAuthorizationLog.Infof("media Component[%d] is removed; it gets no PCC rule", medComp.GetMedCompN())
				continue
			}
			// What this modification has reinstalled so far, which the session records only once it is done.
			pending := pendingMedia{
				comps: ascReqData.GetMedComponents(), ruleIDs: relatedPccRuleIds,
				suppFeat: ascRespData.GetSuppFeat(),
			}
			// modify MediaComp(remove and reinstall again)
			var pccRule *models.PccRule
			var appID string
			var routeReq *models.AfRoutingRequirement
			// TODO: use specific algorithm instead of default, details in subsclause 7.3.3 of TS 29513
			var var5qi int32 = 9
			// Checked lookup: an unmapped media type must keep the default above rather than
			// becoming a 5QI of 0, which is not an assigned value.
			if mapped, ok := util.MediaTypeTo5qiMap[medComp.GetMedType()]; ok {
				var5qi = mapped
			}
			// with sub components left to carry flows; a component whose every sub component was removed
			// has none, and is installed for its application identifier, if it has one, or refused
			if len(medComp.GetMedSubComps()) > 0 {
				var allFlowInfos []models.FlowInformation
				var medSubCompsList []models.MediaSubComponent
				for _, medSubComp := range activeMedSubComps(medComp) {
					flowInfos, err := getFlowInfos(&medSubComp)
					if err != nil {
						problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
						return problemDetail, nil
					}
					allFlowInfos = append(allFlowInfos, flowInfos...)
					medSubCompsList = append(medSubCompsList, medSubComp)
				}
				tempPccRule, problemDetail := handleCombinedMediaSubComponents(smPolicy, medComp,
					medSubCompsList, var5qi, allFlowInfos, func() (int32, error) { return precedenceFor(compN) }, pending)
				if problemDetail != nil {
					return problemDetail, nil
				}
				pccRule = tempPccRule
				for _, medSubComp := range medSubCompsList {
					key := fmt.Sprintf("%d-%d", medComp.GetMedCompN(), medSubComp.GetFNum())
					relatedPccRuleIds[key] = pccRule.GetPccRuleId()
				}
				updateSMpolicy = true
				continue
			} else if medComp.GetAfAppId() != "" {
				// if medComp.AfAppId has value -> find pccRule by reqData.AfAppId, otherwise create a new pcc rule
				appID = medComp.GetAfAppId()
				routeReq, _ = medComp.GetAfRoutReqOk()
			} else if ascUpdateData.GetAfAppId() != "" {
				appID = ascUpdateData.GetAfAppId()
				routeReq, _ = medComp.GetAfRoutReqOk()
			} else {
				problemDetail := util.GetProblemDetail("Media Component needs flows of subComp or afAppId",
					util.REQUESTED_SERVICE_NOT_AUTHORIZED)
				return problemDetail, nil
			}

			_, existingPccRule, found := util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.GetPccRules(), appID)
			if !found { // create new pcc rule
				ruleID, err := allocatePccRuleId(smPolicy)
				if err != nil {
					return util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED), nil
				}
				precedence, err := precedenceFor(compN)
				if err != nil {
					return util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED), nil
				}
				pccRule = util.CreatePccRule(ruleID, precedence, nil, appID)
				// Set QoS Data: the policy's ARP with the pre-emption the media component suggests
				qosData := newRuleQosData(smPolicy, ruleID, var5qi, resolvePolicyArp(smPolicy), medComp, pending.suppFeat)
				if pcfContext.IsStandardisedGbr5QI(var5qi) {
					// update Qos Data according to request BitRate
					var ul, dl bool
					qosData, ul, dl = updateQosInMedComp(qosData, medComp)
					if problemDetail := modifyRemainBitRate(smPolicy, &qosData, ul, dl); problemDetail != nil {
						return problemDetail, nil
					}
				}
				util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, nil, &qosData, nil, nil)
			} else {
				pccRule = existingPccRule
				// The rule now carries this media too: see reauthorizeSharedRule.
				if problemDetail := reauthorizeSharedRule(smPolicy, pccRule, pending, func(base models.QosData) qosDemand {
					return mediaDemand(base, medComp, nil, pending.suppFeat)
				}); problemDetail != nil {
					return problemDetail, nil
				}
			}
			// Modify provisioning of traffic routing information
			if traffRoutSupp {
				routedRule, problemDetails := provisioningOfTrafficRoutingInfo(smPolicy, appID, routeReq, medComp.GetFStatus())
				if problemDetails != nil {
					return problemDetails, nil
				}
				pccRule = routedRule
			}
			key := fmt.Sprintf("%d", medComp.GetMedCompN())
			relatedPccRuleIds[key] = pccRule.GetPccRuleId()
			updateSMpolicy = true
		}
	}

	// Update of traffic routing information
	// TODO: check ascUpdateData.AfAppId with appSessCtx.AscReqData.AfAppId (now ascUpdateData.AfAppId is empty)
	if afRoutReqRm, _ := ascUpdateData.GetAfRoutReqOk(); afRoutReqRm != nil && traffRoutSupp {
		logger.PolicyAuthorizationLog.Infof("update traffic routing info - [%+v]", afRoutReqRm)
		ascReqData.SetAfRoutReq(transferAfRoutReqRmToAfRoutReq(*afRoutReqRm))
		// Update SmPolicyDecision
		routeReq, _ := ascReqData.GetAfRoutReqOk()
		pccRule, problemDetails := provisioningOfTrafficRoutingInfo(smPolicy,
			ascReqData.GetAfAppId(), routeReq, "")
		if problemDetails != nil {
			return problemDetails, nil
		}
		key := fmt.Sprintf("appID-%s", ascReqData.GetAfAppId())
		relatedPccRuleIds[key] = pccRule.GetPccRuleId()
		updateSMpolicy = true
	}

	// The rules this modification installed or gave the session a share of, before those it left alone.
	reportedRuleIds := slices.Collect(maps.Values(relatedPccRuleIds))
	installedRuleIds := slices.Clone(reportedRuleIds)
	hasNewRules := len(relatedPccRuleIds) > 0
	// Merge Original PccRuleId and new
	maps.Copy(relatedPccRuleIds, appSession.RelatedPccRuleIds)

	// Event Subscription. The modification is a JSON merge patch (TS 29.514, clause 4.2.3.2): one that does not
	// name the subscription leaves it as it is, and only null removes it.
	evSubsc := mergeEvSubscPatch(ascReqData, ascUpdateData)
	if problemDetails := checkEventsSubscription(evSubsc); problemDetails != nil {
		return problemDetails, nil
	}
	// Applied for a subscription left as it is too: the rules installed above are new to it.
	eventSubs, eventsChanged := subscribeAfEvents(smPolicy, evSubsc.GetEvents(), slices.Collect(maps.Values(relatedPccRuleIds)))
	updateSMpolicy = updateSMpolicy || eventsChanged
	if _, subscribed := eventSubs[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]; !subscribed {
		reportedRuleIds = allocationWatchedElsewhere(appSession, reportedRuleIds)
	} else if _, before := appSession.Events[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]; !before {
		// Nothing was asked yet about the rules the session already had.
		reportedRuleIds = slices.Collect(maps.Values(relatedPccRuleIds))
		updateSMpolicy = updateSMpolicy || len(reportedRuleIds) > 0
	}
	_, hadUsageReport := appSession.Events[models.AFEVENTPCF_USAGE_REPORT]
	storedEvSubsc, _ := ascReqData.GetEvSubscOk()
	usgThres, _ := evSubsc.GetUsgThresOk()
	storedUsgThres, hadThreshold := storedEvSubsc.GetUsgThresOk()
	if usgThres == nil && (hadThreshold || monitorsUsage(appSession, slices.Collect(maps.Values(relatedPccRuleIds)))) {
		// The threshold is null, or its event is gone: the usage is not monitored any more (TS 29.514, clause
		// 4.2.3.2, NOTE 2 and NOTE 3).
		if stopUsageMonitoring(appSession, slices.Collect(maps.Values(relatedPccRuleIds)), removed) {
			updateSMpolicy = true
		}
	}
	ascReqData.EvSubsc = evSubsc
	appSession.Events = eventSubs
	appSession.EventUri = evSubsc.GetNotifUri()

	// Modification provisioning of sponsored connectivity information. What the patch does not name stays as it is
	// (TS 29.514, clause 4.2.3.2): the sponsor then applies to the rules installed above and to a new threshold.
	sponsorBefore := sponsorOf(ascReqData)
	sponsorNamed := ascUpdateData.HasAspId() || ascUpdateData.HasSponId() || ascUpdateData.HasSponStatus()
	if aspID := ascUpdateData.GetAspId(); aspID != "" {
		ascReqData.SetAspId(aspID)
	}
	if sponID := ascUpdateData.GetSponId(); sponID != "" {
		ascReqData.SetSponId(sponID)
	}
	if ascUpdateData.HasSponStatus() {
		ascReqData.SetSponStatus(ascUpdateData.GetSponStatus())
	}
	if sponsorNamed || (isSponsored(ascReqData) && (hasNewRules || !reflect.DeepEqual(usgThres, storedUsgThres) ||
		usgThres != nil && !thresholdInForce(appSession, slices.Collect(maps.Values(relatedPccRuleIds)), *usgThres))) {
		// A subscription that stays without its threshold is active, with nothing to monitor; a new one needs it.
		if _, subscribed := eventSubs[models.AFEVENTPCF_USAGE_REPORT]; subscribed && usgThres == nil &&
			sponsorNamed && isSponsored(ascReqData) && !hadUsageReport {
			problemDetail := util.GetProblemDetail("UsageThreshold is nil in USAGE REPORT Subscription", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return problemDetail, nil
		}
		if err := sponsorRules(appSession, relatedPccRuleIds, usgThres, removed, &updateSMpolicy); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return problemDetail, nil
		}
	}

	// The rules the modification installs or shares take the session's sponsor, and all its rules do when the
	// sponsor changes.
	sponsoredRules := installedRuleIds
	if sponsorOf(ascReqData) != sponsorBefore {
		sponsoredRules = slices.Collect(maps.Values(relatedPccRuleIds))
	}
	if problemDetail := refuseSponsorConflict(smPolicy, appSession, sponsoredRules, sponsorOf(ascReqData)); problemDetail != nil {
		return problemDetail, nil
	}

	// Nothing below refuses the modification: it is applied.
	committed = true

	if len(relatedPccRuleIds) > 0 {
		appSession.RelatedPccRuleIds = relatedPccRuleIds
		appSession.PccRuleIdMapToCompId = reverseStringMap(relatedPccRuleIds)
	}
	appSessCtx.SetEvsNotif(*models.NewEventsNotificationWithDefaults())
	evsNotif, _ := appSessCtx.GetEvsNotifOk()
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		if _, exist := eventSubs[models.AFEVENTPCF_PLMN_CHG]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_PLMN_CHG,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if plmnID, ok := smPolicy.PolicyContext.GetServingNetworkOk(); ok {
				evsNotif.SetPlmnId(*models.NewPlmnIdNid(plmnID.GetMcc(), plmnID.GetMnc()))
			}
		}
		if _, exist := eventSubs[models.AFEVENTPCF_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if v, ok := smPolicy.PolicyContext.GetAccessTypeOk(); ok {
				evsNotif.SetAccessType(*v)
			}
			if v, ok := smPolicy.PolicyContext.GetRatTypeOk(); ok {
				evsNotif.SetRatType(*v)
			}
		}
	}
	if len(evsNotif.GetEvNotifs()) == 0 {
		appSessCtx.EvsNotif = nil
	}

	// TODO: MPS Service
	logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Updated", appSessID)

	if smPolicy.ArrangeExistEventSubscription() {
		updateSMpolicy = true
	}
	// What the AF is answered with is marshalled after the lock is released, so it is a copy.
	response := snapshotAppSessionContext(appSessCtx)

	// Send Notification to SMF
	if updateSMpolicy {
		// A snapshot, not the stored decision: what goes out is marshalled after the lock is
		// released. Cloned directly because the lock is held here.
		notified := snapshotForNotification(smPolicy.PolicyDecision)
		withRemovals(notified, removed)
		notifySmf := queueSmfNotification(smPolicy, notified, recordChangedRules(notified, reportedRuleIds))
		unlockPolicy()

		notifySmf()
	}
	return nil, response
}

// HandleDeleteEventsSubsc - deletes the Events Subscription subresource
func HandleDeleteEventsSubscContext(request *httpwrapper.Request) *httpwrapper.Response {
	appSessID := request.Params["appSessionId"]
	logger.PolicyAuthorizationLog.Debugf("handle Del AppSessions Events Subsc, AppSessionId[%s]", appSessID)

	problemDetails := DeleteEventsSubscContextProcedure(appSessID)
	if problemDetails == nil {
		stats.IncrementPcfPolicyAuthorizationStats("delete", "events_subscriptions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	} else {
		stats.IncrementPcfPolicyAuthorizationStats("delete", "events_subscriptions", "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
}

func DeleteEventsSubscContextProcedure(appSessID string) *models.ProblemDetails {
	pcfSelf := pcfContext.PCF_Self()
	var appSession *pcfContext.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessID); ok {
		appSession = val.(*pcfContext.AppSessionData)
	}
	if appSession == nil {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		return problemDetail
	}
	// A background data transfer session has no SM policy and so nothing to subscribe to.
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		return util.GetProblemDetail("cannot find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
	}

	// See the PolicyMu contract: held from the first change to this session's policy until just
	// before the notification, which is a blocking POST to the SMF. The deferred OnceFunc covers
	// the early returns; the explicit call before the send is not undone by it. Taken before the
	// subscription is cleared, because the PUT and PATCH handlers read and write the same fields
	// under it.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()

	recordChangedRules := smPolicy.TrackPccRuleChanges()
	removed := models.NewSmPolicyDecisionWithDefaults()
	changed := false
	if monitorsUsage(appSession, slices.Collect(maps.Values(appSession.RelatedPccRuleIds))) {
		// The usage is monitored for the subscription that ends.
		changed = stopUsageMonitoring(appSession, slices.Collect(maps.Values(appSession.RelatedPccRuleIds)), removed)
	}
	appSession.Events = nil
	appSession.EventUri = ""
	appSession.AppSessionContext.EvsNotif = nil
	if ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk(); ascReqData != nil {
		ascReqData.EvSubsc = nil
	}

	logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Del Events Subsc success", appSessID)

	// Send Notification to SMF
	if smPolicy.ArrangeExistEventSubscription() || changed {
		// A snapshot, not the stored decision: what goes out is marshalled after the lock is
		// released. Cloned directly because the lock is held here.
		notified := snapshotForNotification(smPolicy.PolicyDecision)
		withRemovals(notified, removed)
		notifySmf := queueSmfNotification(smPolicy, notified, recordChangedRules(notified, nil))
		unlockPolicy()

		notifySmf()
	}
	return nil
}

// HandleUpdateEventsSubsc - creates or modifies an Events Subscription subresource
func HandleUpdateEventsSubscContext(request *httpwrapper.Request) *httpwrapper.Response {
	EventsSubscReqData := request.Body.(models.EventsSubscReqData)
	appSessID := request.Params["appSessionId"]
	logger.PolicyAuthorizationLog.Debugf("handle Put AppSessions Events Subsc, AppSessionId[%s]", appSessID)

	response, locationHeader, status, problemDetails := UpdateEventsSubscContextProcedure(appSessID, EventsSubscReqData)
	if problemDetails != nil {
		stats.IncrementPcfPolicyAuthorizationStats("update", "events_subscriptions", "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else if status == http.StatusCreated {
		stats.IncrementPcfPolicyAuthorizationStats("update", "events_subscriptions", "SUCCESS")
		headers := http.Header{
			locationHeaderKey: {locationHeader},
		}
		return httpwrapper.NewResponse(http.StatusCreated, headers, response)
	} else if status == http.StatusOK {
		stats.IncrementPcfPolicyAuthorizationStats("update", "events_subscriptions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if status == http.StatusNoContent {
		stats.IncrementPcfPolicyAuthorizationStats("update", "events_subscriptions", "SUCCESS")
		return httpwrapper.NewResponse(http.StatusNoContent, nil, response)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementPcfPolicyAuthorizationStats("update", "events_subscriptions", "FAILURE")
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func SendAppSessionEventNotification(appSession *pcfContext.AppSessionData, request models.EventsNotification) {
	logger.PolicyAuthorizationLog.Debugln("send App Session Event Notification")
	if appSession == nil {
		logger.PolicyAuthorizationLog.Warnln("send App Session Event Notification Error[appSession is nil]")
		return
	}
	sendAppSessionEventNotificationTo(appSession.AppSessionId, appSession.EventUri, request)
}

// sendAppSessionEventNotificationTo sends the notification to a callback URI the caller has
// already read, for callers that took it under PolicyMu and must not hold the lock for the send.
func sendAppSessionEventNotificationTo(appSessID, uri string, request models.EventsNotification) {
	if uri != "" {
		request.SetEvSubsUri(eventsSubscriptionUri(appSessID))
		postAppSessionCallbackJSON(uri, request, "App Session Event Notification")
	}
}

// eventsSubscriptionUri is the URI of an application session's Events Subscription resource: the
// identifier the AF knows the subscription by, which is what the "evSubsUri" attribute of every
// notification carries (TS 29.514 clause 5.6.2.9, table 5.6.2.9-1). It is not the AF's own callback URI.
func eventsSubscriptionUri(appSessID string) string {
	return fmt.Sprintf("%s/events-subscription",
		util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSessID))
}

func UpdateEventsSubscContextProcedure(appSessID string, eventsSubscReqData models.EventsSubscReqData) (
	*models.EventsSubscPutData, string, int, *models.ProblemDetails,
) {
	pcfSelf := pcfContext.PCF_Self()

	var appSession *pcfContext.AppSessionData
	if val, ok := pcfSelf.AppSessionPool.Load(appSessID); ok {
		appSession = val.(*pcfContext.AppSessionData)
	}
	if appSession == nil {
		problemDetail := util.GetProblemDetail("can't find app session", util.APPLICATION_SESSION_CONTEXT_NOT_FOUND)
		return nil, "", int(problemDetail.GetStatus()), problemDetail
	}
	// A background data transfer session has no SM policy and so nothing to subscribe to.
	smPolicy := appSession.SmPolicyData
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("cannot find related PDU Session", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		return nil, "", int(problemDetail.GetStatus()), problemDetail
	}

	if problemDetails := checkEventsSubscription(&eventsSubscReqData); problemDetails != nil {
		return nil, "", int(problemDetails.GetStatus()), problemDetails
	}

	// See the PolicyMu contract: held from the first change to this session's policy until just
	// before the notification, which is a blocking POST to the SMF. The deferred OnceFunc covers
	// the early returns; the explicit call before the send is not undone by it.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()

	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	// Stored as it applies: a later modification that does not name the subscription takes the threshold from it.
	dropUnsubscribedUsgThres(&eventsSubscReqData)
	usgThres, _ := eventsSubscReqData.GetUsgThresOk()
	// UMC support = 5 in 29512. Checked before the first change, for nothing here is put back.
	if usgThres != nil && isSponsored(ascReqData) && !util.CheckSuppFeat(smPolicy.PolicyDecision.GetSuppFeat(), 5) {
		problemDetail := util.GetProblemDetail("usage monitor control is not supported in SMF", util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		return nil, "", int(problemDetail.GetStatus()), problemDetail
	}

	created := appSession.Events == nil
	relatedRuleIds := slices.Collect(maps.Values(appSession.RelatedPccRuleIds))
	recordChangedRules := smPolicy.TrackPccRuleChanges()
	eventSubs, updataSmPolicy := subscribeAfEvents(smPolicy, eventsSubscReqData.GetEvents(), relatedRuleIds)
	// The allocation of the session's rules is asked about when it is first subscribed to.
	var reportedRuleIds []string
	if _, subscribed := eventSubs[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]; subscribed {
		if _, before := appSession.Events[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]; !before && len(relatedRuleIds) > 0 {
			reportedRuleIds = relatedRuleIds
			updataSmPolicy = true
		}
	}
	// The usage is monitored for the threshold of the subscription, and not at all without one (TS 29.514, clause
	// 4.2.6.4).
	removed := models.NewSmPolicyDecisionWithDefaults()
	storedEvSubsc, _ := ascReqData.GetEvSubscOk()
	storedUsgThres, _ := storedEvSubsc.GetUsgThresOk()
	switch {
	case usgThres == nil && monitorsUsage(appSession, relatedRuleIds):
		if stopUsageMonitoring(appSession, relatedRuleIds, removed) {
			updataSmPolicy = true
		}
	case usgThres != nil && isSponsored(ascReqData) &&
		(appSession.UsageMonitoringId == "" || !reflect.DeepEqual(usgThres, storedUsgThres) ||
			!thresholdInForce(appSession, relatedRuleIds, *usgThres)):
		if err := sponsorRules(appSession, appSession.RelatedPccRuleIds, usgThres, removed, &updataSmPolicy); err != nil {
			problemDetail := util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			return nil, "", int(problemDetail.GetStatus()), problemDetail
		}
	}
	appSessCtx := appSession.AppSessionContext
	// update Context
	if !ascReqData.HasEvSubsc() {
		ascReqData.SetEvSubsc(models.EventsSubscReqData{})
	}
	evSubsc, _ := ascReqData.GetEvSubscOk()
	evSubsc.SetEvents(eventsSubscReqData.GetEvents())
	if eventsSubscReqData.HasUsgThres() {
		evSubsc.SetUsgThres(eventsSubscReqData.GetUsgThres())
	} else {
		evSubsc.UsgThres = nil
	}
	if eventsSubscReqData.GetNotifUri() != "" {
		evSubsc.SetNotifUri(eventsSubscReqData.GetNotifUri())
	} else {
		evSubsc.NotifUri = nil
	}
	appSessCtx.EvsNotif = nil
	// update app Session
	appSession.EventUri = eventsSubscReqData.GetNotifUri()
	appSession.Events = eventSubs

	resp := models.EventsSubscPutData{
		EventsSubscReqData: &eventsSubscReqData,
	}
	appSessCtx.SetEvsNotif(*models.NewEventsNotificationWithDefaults())
	evsNotif, _ := appSessCtx.GetEvsNotifOk()
	evsNotif.SetEvSubsUri(eventsSubscriptionUri(appSessID))
	// Set Event Subsciption related Data
	if len(eventSubs) > 0 {
		if _, exist := eventSubs[models.AFEVENTPCF_PLMN_CHG]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_PLMN_CHG,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if plmnID, ok := smPolicy.PolicyContext.GetServingNetworkOk(); ok {
				evsNotif.SetPlmnId(*models.NewPlmnIdNid(plmnID.GetMcc(), plmnID.GetMnc()))
			}
		}
		if _, exist := eventSubs[models.AFEVENTPCF_ACCESS_TYPE_CHANGE]; exist {
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE,
			}
			evsNotif.SetEvNotifs(append(evsNotif.GetEvNotifs(), afNotif))
			if accessType, ok := smPolicy.PolicyContext.GetAccessTypeOk(); ok {
				evsNotif.SetAccessType(*accessType)
			}
			if ratType, ok := smPolicy.PolicyContext.GetRatTypeOk(); ok {
				evsNotif.SetRatType(*ratType)
			}
		}
	}
	if len(evsNotif.GetEvNotifs()) == 0 {
		appSessCtx.EvsNotif = nil
	}

	resp.EventsNotification, _ = appSessCtx.GetEvsNotifOk()

	changed := appSession.SmPolicyData.ArrangeExistEventSubscription()

	// Send Notification to SMF
	if updataSmPolicy || changed {
		// A snapshot, not the stored decision: what goes out is marshalled after the lock is
		// released. Cloned directly because the lock is held here.
		notified := snapshotForNotification(smPolicy.PolicyDecision)
		withRemovals(notified, removed)
		notifySmf := queueSmfNotification(smPolicy, notified, recordChangedRules(notified, reportedRuleIds))
		unlockPolicy()

		notifySmf()
	}
	if created {
		locationHeader := eventsSubscriptionUri(appSessID)
		logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Create Subscription", appSessID)
		return &resp, locationHeader, http.StatusCreated, nil
	}
	if resp.EventsNotification != nil {
		logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Modify Subscription", appSessID)
		return &resp, "", http.StatusOK, nil
	}
	logger.PolicyAuthorizationLog.Debugf("app session Id[%s] Modify Subscription", appSessID)
	return &resp, "", http.StatusNoContent, nil
}

func SendAppSessionTermination(appSession *pcfContext.AppSessionData, request models.TerminationInfo) {
	logger.PolicyAuthorizationLog.Debugln("send App Session Termination")
	if appSession == nil {
		logger.PolicyAuthorizationLog.Warnln("send App Session Termination Error[appSession is nil]")
		return
	}
	// Read under the session's lock, and sent without it.
	lock := appSession.StateLock()
	lock.Lock()
	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	uri := ascReqData.GetNotifUri()
	lock.Unlock()
	if uri != "" {
		request.SetResUri(util.GetResourceUri(models.SERVICENAME_NPCF_POLICYAUTHORIZATION, appSession.AppSessionId))
		postAppSessionCallbackJSON(uri, request, "App Session Termination")
	}
}

// Handle Create/ Modify Background Data Transfer Policy Indication
// bdtPolicyIndication works out the response data for a background data transfer policy indication
// (TS 29.514, clauses 4.2.2.4 and 4.2.3.4): whether the transfer policy bdtRefID refers to is in its time
// window. It reads the policy from the UDR and writes nothing, so that a caller can ask without holding the
// session's lock and publish the result only once it has it.
func bdtPolicyIndication(pcfSelf *pcfContext.PCFContext, reqSuppFeat, bdtRefID string,
) (*models.AppSessionContextRespData, error) {
	var requestSuppFeat pcfContext.SupportedFeature
	if tempRequestSuppFeat, err := pcfContext.NewSupportedFeature(reqSuppFeat); err != nil {
		logger.PolicyAuthorizationLog.Errorln("sponsored connectivity is disabled by AF")
	} else {
		requestSuppFeat = *tempRequestSuppFeat
	}
	pcfSuppFeat := pcfSelf.PcfSuppFeats[models.SERVICENAME_NPCF_POLICYAUTHORIZATION]
	suppFeat, err := (&pcfSuppFeat).NegotiateWith(&requestSuppFeat)
	if err != nil {
		return nil, fmt.Errorf("failed to negotiate supported features: %w", err)
	}

	respData := models.NewAppSessionContextRespData()
	respData.SetServAuthInfo(models.SERVAUTHINFO_TP_NOT_KNOWN)
	respData.SetSuppFeat(suppFeat.String())
	client := util.GetNudrClient(getDefaultUdrUri(pcfSelf))
	apiReadIndividualBdtDataRequest := client.IndividualBdtDataDocumentAPI.ReadIndividualBdtData(context.Background(), bdtRefID)
	bdtData, resp, err1 := client.IndividualBdtDataDocumentAPI.ReadIndividualBdtDataExecute(apiReadIndividualBdtDataRequest)
	if err1 != nil {
		return nil, fmt.Errorf("UDR Get BdtData error[%s]", err1.Error())
	} else if resp == nil || resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("UDR Get BdtData error")
	} else {
		defer func() {
			if rspCloseErr := resp.Body.Close(); rspCloseErr != nil {
				logger.PolicyAuthorizationLog.Errorf(
					"ReadIndividualBdtDataExecute response body cannot close: %+v", rspCloseErr)
			}
		}()
		transPolicy := bdtData.GetTransPolicy()
		recTimeInt := transPolicy.GetRecTimeInt()
		if recTimeInt.GetStartTime().After(time.Now()) {
			respData.SetServAuthInfo(models.SERVAUTHINFO_TP_NOT_YET_OCURRED)
		} else if recTimeInt.GetStopTime().Before(time.Now()) {
			respData.SetServAuthInfo(models.SERVAUTHINFO_TP_EXPIRED)
		}
	}
	return respData, nil
}

// provisioning of sponsored connectivity information
//
// The charging data of the PCC rules is changed for them only: an entry another rule refers to as well is copied
// first (chargingDataToChange).
//
// Called only from postAppSessCtxProcedure and ModAppSessionContextProcedure, both of which
// hold PolicyMu across the call. This writes the session's stored decision and must not take
// the lock itself: sync.RWMutex is not reentrant, so acquiring it here would wedge the
// session for good.
func handleSponsoredConnectivityInformation(smPolicy *pcfContext.UeSmPolicyData, relatedPccRuleIds map[string]string,
	aspID, sponID string, sponStatus models.SponsoringStatus, umData *models.UsageMonitoringData,
	updateSMpolicy *bool,
) error {
	decision := smPolicy.PolicyDecision
	// Sorted, for the identifiers of new charging data not to depend on the order of a map.
	ruleIDs := slices.Compact(slices.Sorted(maps.Values(relatedPccRuleIds)))
	nextChgID := func() string {
		chgID := util.GetChgId(smPolicy.ChargingIdGenarator)
		smPolicy.ChargingIdGenarator++
		return chgID
	}
	copies := make(map[string]*models.ChargingData)
	toChange := func(chgID string) *models.ChargingData {
		if data, copied := copies[chgID]; copied {
			return data
		}
		data := chargingDataToChange(decision, chgID, ruleIDs, nextChgID)
		copies[chgID] = data
		return data
	}
	if sponStatus == models.SPONSORINGSTATUS_SPONSOR_DISABLED {
		logger.PolicyAuthorizationLog.Debugln("sponsored connectivity is disabled by AF")
		// Whatever sponsor the rules have: a patch can name another sponsor as it disables sponsoring, and the
		// rules still have the one before it. Those they share with another session have that session's
		// sponsor, which refuseSponsorConflict keeps.
		for _, pccRuleID := range ruleIDs {
			pccRule := decision.GetPccRules()[pccRuleID]
			refs := slices.Clone(pccRule.GetRefChgData())
			for n, chgID := range refs {
				if decision.GetChgDecs()[chgID].GetSponsorId() == "" {
					continue
				}
				// disables sponsoring a service
				chgData := toChange(chgID)
				chgData.SetSponsorId("")
				chgData.SetAppSvcProvId("")
				chgData.SetReportingLevel(models.REPORTINGLEVEL_SER_ID_LEVEL)
				decision.GetChgDecs()[chgData.GetChgId()] = chgData
				refs[n] = chgData.GetChgId()
				*updateSMpolicy = true
			}
			pccRule.SetRefChgData(refs)
		}
	} else {
		if umData != nil {
			supp := util.CheckSuppFeat(decision.GetSuppFeat(), 5) // UMC support = 5 in 29512
			if !supp {
				err := fmt.Errorf("usage monitor control is not supported in SMF")
				return err
			}
		}
		newChgID := ""
		for _, pccRuleID := range ruleIDs {
			pccRule := decision.GetPccRules()[pccRuleID]
			var chgData *models.ChargingData
			if pccRule.HasRefChgData() {
				chgData = toChange(pccRule.GetRefChgData()[0])
			}
			if chgData == nil {
				if newChgID == "" {
					newChgID = nextChgID()
				}
				chgData = models.NewChargingData(newChgID)
			}
			// TODO: PCF, based on operator policies, shall check whether it is required to
			// validate the sponsored connectivity data.
			// If it is required, it shall perform the authorizations based on sponsored data connectivity profiles.
			// If the authorization fails, the PCF shall send HTTP "403 Forbidden" with the "cause" attribute set to
			// "UNAUTHORIZED_SPONSORED_DATA_CONNECTIVITY"
			pccRule.SetRefChgData([]string{chgData.GetChgId()})
			chgData.SetReportingLevel(models.REPORTINGLEVEL_SPON_CON_LEVEL)
			chgData.SetSponsorId(sponID)
			chgData.SetAppSvcProvId(aspID)
			if umData != nil {
				pccRule.SetRefUmData([]string{umData.GetUmId()})
			}
			util.SetPccRuleRelatedData(decision, pccRule, nil, nil, chgData, umData)
			*updateSMpolicy = true
		}
		// TODO: handling UE is roaming in VPLMN case
	}
	return nil
}

// chargingDataToChange is the charging data called chgID, for a change to the PCC rules ruleIDs: the entry itself,
// or a copy of it under an identifier from newID when a rule outside them refers to it as well. The rules an
// application session installs at once share their charging data, and a rule it lets go of can stay with another
// session: changed in place, the charging data would change that session's sponsor as well. It is nil when the
// decision has no such entry.
func chargingDataToChange(decision *models.SmPolicyDecision, chgID string, ruleIDs []string, newID func() string) *models.ChargingData {
	data := decision.GetChgDecs()[chgID]
	if data == nil {
		return nil
	}
	for id, rule := range decision.GetPccRules() {
		if !slices.Contains(ruleIDs, id) && slices.Contains(rule.GetRefChgData(), chgID) {
			copied := *data
			copied.SetChgId(newID())
			return &copied
		}
	}
	return data
}

// maxRulePrecedence is the highest precedence value of a PCC rule. Those from minReflectiveQosPrecedence to
// maxReflectiveQosPrecedence are for the rules subject to reflective QoS (TS 29.512, clause 5.6.2.6, NOTE 4).
const (
	maxRulePrecedence          = 255
	minReflectiveQosPrecedence = 70
	maxReflectiveQosPrecedence = 99
)

// allocatePrecedence is the precedence value of a new PCC rule for an application function: the lowest that is
// free after the given one, or the lowest free when there is none. The caller holds PolicyMu.
//
// It is below those of the slice policy's rules, for the lower value has the higher precedence (TS 29.244,
// clause 8.2.11). These usually include one that matches all traffic, and a media flow whose rule came after
// it was set up and never used: the UPF took all its packets for the other rule's. The precedence of a rule
// the UE asked for is the UE's choice, and does not count.
func allocatePrecedence(smPolicy *pcfContext.UeSmPolicyData, after int32) (int32, error) {
	pccRules := smPolicy.PolicyDecision.GetPccRules()
	var end int32 = maxRulePrecedence + 1
	for id, rule := range pccRules {
		if p := rule.GetPrecedence(); p > 0 && !smPolicy.IsDynamicPccRule(id) {
			end = min(end, p)
		}
	}
	for _, start := range []int32{after + 1, 1} {
		for p := start; p < end; p++ {
			if p >= minReflectiveQosPrecedence && p <= maxReflectiveQosPrecedence {
				continue
			}
			if !precedenceInUse(pccRules, p) {
				return p, nil
			}
		}
	}
	return 0, fmt.Errorf("no precedence left for a PCC rule before those of the slice policy, which start at %d", end)
}

// highestPrecedence is the highest precedence value of the PCC rules of ruleIDs, media by media, that the PCF made
// itself, 0 if there is none. The slice policy's do not count: those of the media come before them. The caller
// holds PolicyMu.
func highestPrecedence(smPolicy *pcfContext.UeSmPolicyData, ruleIDs map[string]string) int32 {
	var highest int32
	for _, pccRuleID := range ruleIDs {
		if smPolicy.IsDynamicPccRule(pccRuleID) {
			highest = max(highest, smPolicy.PolicyDecision.GetPccRules()[pccRuleID].GetPrecedence())
		}
	}
	return highest
}

// precedenceInUse tells whether one of pccRules has precedence p.
func precedenceInUse(pccRules map[string]*models.PccRule, p int32) bool {
	for _, rule := range pccRules {
		if rule.GetPrecedence() == p {
			return true
		}
	}
	return false
}

// maxQosFlowId is the highest QoS flow identifier (TS 23.501 clause 5.7.1.1, table 5.7.1.1-1).
const maxQosFlowId = 63

// allocatePccRuleId is the identifier of a new PCC rule of smPolicy, which its QoS data and traffic
// control data have too. The caller holds PolicyMu.
//
// The SMF takes the QoS data identifier for the QFI of the rule's QoS flow, so it has to be one:
// counting up without end, a PDU session was refused its media once it had had some 60 rules, which
// an IMS session that stays up reaches in a few days of calls. The count goes on from the last
// identifier given and starts over after the highest, so that one just released is seldom given again
// at once. It can be when it is the next in turn, and then the SMF is told of a modified rule.
//
// None of the three may have the identifier already. The decision's provisioned rules are numbered
// apart from their traffic control data, so a number free among the rules can be another rule's
// traffic control data, which the new rule would overwrite: a call on hold would close that rule's
// gate.
func allocatePccRuleId(smPolicy *pcfContext.UeSmPolicyData) (int32, error) {
	decision := smPolicy.PolicyDecision
	next := smPolicy.PccRuleIdGenarator
	for range maxQosFlowId {
		if next < 1 || next > maxQosFlowId {
			next = 1
		}
		id := next
		next++

		key := strconv.Itoa(int(id))
		_, isRule := decision.GetPccRules()[key]
		_, isQosData := decision.GetQosDecs()[key]
		_, isTcData := decision.GetTraffContDecs()[key]
		if isRule || isQosData || isTcData {
			continue
		}
		smPolicy.PccRuleIdGenarator = next
		smPolicy.MarkDynamicPccRule(key)

		return id, nil
	}

	return 0, fmt.Errorf("no PCC rule identifier left for the PDU session: all %d are in use", maxQosFlowId)
}

func getFlowInfos(subComp *models.MediaSubComponent) ([]models.FlowInformation, error) {
	var flows []models.FlowInformation
	if subComp.HasEthfDescs() {
		return nil, fmt.Errorf("flow description with mac address not supported")
	}
	if subComp.GetFlowUsage() == models.FLOWUSAGE_RTCP {
		subComp.SetFStatus(models.FLOWSTATUS_ENABLED)
	}
	if subComp.GetFStatus() == models.FLOWSTATUS_REMOVED {
		return nil, nil
	}
	// gate control
	statusUsage := map[models.FlowDirectionRm]bool{
		models.FLOWDIRECTIONRM_UPLINK:   true,
		models.FLOWDIRECTIONRM_DOWNLINK: true,
	}
	switch subComp.GetFStatus() {
	case models.FLOWSTATUS_ENABLED_UPLINK:
		statusUsage[models.FLOWDIRECTIONRM_DOWNLINK] = false
	case models.FLOWSTATUS_ENABLED_DOWNLINK:
		statusUsage[models.FLOWDIRECTIONRM_UPLINK] = false
	case models.FLOWSTATUS_DISABLED:
		statusUsage[models.FLOWDIRECTIONRM_DOWNLINK] = false
		statusUsage[models.FLOWDIRECTIONRM_UPLINK] = false
	}
	// a flow both ways is open while either of its directions is
	statusUsage[models.FLOWDIRECTIONRM_BIDIRECTIONAL] = statusUsage[models.FLOWDIRECTIONRM_UPLINK] ||
		statusUsage[models.FLOWDIRECTIONRM_DOWNLINK]
	for _, desc := range subComp.GetFDescs() {
		flowDesc, flowDir, err := flowDescFromN5toN7(desc)
		if err != nil {
			return nil, err
		}
		flowInfo := models.NewFlowInformation()
		flowInfo.SetFlowDescription(flowDesc)
		flowInfo.SetFlowDirection(flowDir)
		flowInfo.SetPacketFilterUsage(statusUsage[flowDir])
		flowInfo.SetTosTrafficClass(subComp.GetTosTrCl())
		flows = append(flows, *flowInfo)
	}
	return flows, nil
}

// flowDescFromN5toN7 turns a flow description of the AF (N5) into one of a PCC rule (N7) and the direction it
// applies in. On N5 the direction is the IPFilterRule's own, "in" for the uplink and "out" for the downlink (TS
// 29.214, clause 5.3.8, which TS 29.514 refers to); on N7 a flow description is always written "permit out", its
// direction given in "flowDirection" (TS 29.512, clause 5.6.2.14). "inout", for both directions, is accepted too.
// Only the direction keyword at the start is read as one: an address or port that reads the same is left alone.
//
// A flow description on N7 is written as for the downlink whatever its direction, the remote end as the source
// and the UE as the destination (TS 29.244, clause 5.2.1A.2A, NOTE 1). The AF writes an uplink flow as its
// packets go, from the UE, so its two ends are swapped. Left as they were, the UE was given an uplink packet
// filter with its own address as the remote one, which none of its packets match.
func flowDescFromN5toN7(n5Flow string) (n7Flow string, direction models.FlowDirectionRm, err error) {
	for _, d := range []struct {
		keyword   string
		direction models.FlowDirectionRm
	}{
		{"permit out ", models.FLOWDIRECTIONRM_DOWNLINK},
		{"permit inout ", models.FLOWDIRECTIONRM_BIDIRECTIONAL},
		{"permit in ", models.FLOWDIRECTIONRM_UPLINK},
	} {
		if rest, found := strings.CutPrefix(n5Flow, d.keyword); found {
			if d.direction == models.FLOWDIRECTIONRM_UPLINK {
				if rest, found = swapFlowEnds(rest); !found {
					break
				}
			}
			return "permit out " + rest, d.direction, nil
		}
	}
	return "", "", fmt.Errorf("invalid flow description[%s]", n5Flow)
}

// swapFlowEnds exchanges the source and the destination, each an address and an optional port, of the rest of a
// flow description: "<protocol> from <source> to <destination>". It reports false for anything else, options
// included, which the AF may not use (TS 29.214, clause 5.3.8).
func swapFlowEnds(flow string) (string, bool) {
	fields := strings.Fields(flow)
	if len(fields) < 5 || fields[1] != "from" {
		return "", false
	}
	to := slices.Index(fields, "to")
	if to < 3 { // not there, or before the source
		return "", false
	}
	source, destination := fields[2:to], fields[to+1:]
	for _, end := range [][]string{source, destination} {
		if len(end) < 1 || len(end) > 2 {
			return "", false
		}
	}
	return fmt.Sprintf("%s from %s to %s", fields[0], strings.Join(destination, " "), strings.Join(source, " ")), true
}

func updateQosInMedComp(qosData models.QosData, comp *models.MediaComponent) (models.QosData,
	bool, bool,
) {
	var dlExist bool
	var ulExist bool
	updatedQosData := qosData
	if comp.GetFStatus() == models.FLOWSTATUS_REMOVED {
		updatedQosData.SetMaxbrDl("")
		updatedQosData.SetMaxbrUl("")
		return updatedQosData, ulExist, dlExist
	}
	maxBwUl := 0.0
	maxBwDl := 0.0
	minBwUl := 0.0
	minBwDl := 0.0
	for _, subsComp := range comp.GetMedSubComps() {
		for _, flow := range subsComp.GetFDescs() {
			_, dir, err := flowDescFromN5toN7(flow)
			if err != nil {
				logger.PolicyAuthorizationLog.Errorf(
					"flowDescFromN5toN7 error in updateQosInMedComp: %+v", err)
			}
			both := false
			if dir == models.FLOWDIRECTIONRM_BIDIRECTIONAL {
				both = true
			}
			if subsComp.GetFlowUsage() != models.FLOWUSAGE_RTCP {
				// not RTCP
				if both || dir == models.FLOWDIRECTIONRM_UPLINK {
					ulExist = true
					if comp.GetMarBwUl() != "" {
						bwUl, err := pcfContext.ConvertBitRateToKbps(comp.GetMarBwUl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += bwUl
					}
					if comp.GetMirBwUl() != "" {
						bwUl, err := pcfContext.ConvertBitRateToKbps(comp.GetMirBwUl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						minBwUl += bwUl
					}
				}
				if both || dir == models.FLOWDIRECTIONRM_DOWNLINK {
					dlExist = true
					if comp.GetMarBwDl() != "" {
						bwDl, err := pcfContext.ConvertBitRateToKbps(comp.GetMarBwDl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += bwDl
					}
					if comp.GetMirBwDl() != "" {
						bwDl, err := pcfContext.ConvertBitRateToKbps(comp.GetMirBwDl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						minBwDl += bwDl
					}
				}
			} else {
				if both || dir == models.FLOWDIRECTIONRM_UPLINK {
					ulExist = true
					if subsComp.GetMarBwUl() != "" {
						bwUl, err := pcfContext.ConvertBitRateToKbps(subsComp.GetMarBwUl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += bwUl
					} else if comp.GetMarBwUl() != "" {
						bwUl, err := pcfContext.ConvertBitRateToKbps(comp.GetMarBwUl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwUl += (0.05 * bwUl)
					}
				}
				if both || dir == models.FLOWDIRECTIONRM_DOWNLINK {
					dlExist = true
					if subsComp.GetMarBwDl() != "" {
						bwDl, err := pcfContext.ConvertBitRateToKbps(subsComp.GetMarBwDl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += bwDl
					} else if comp.GetMarBwDl() != "" {
						bwDl, err := pcfContext.ConvertBitRateToKbps(comp.GetMarBwDl())
						if err != nil {
							logger.PolicyAuthorizationLog.Errorf(
								"pcfContext ConvertBitRateToKbps error in updateQosInMedComp: %+v", err)
						}
						maxBwDl += (0.05 * bwDl)
					}
				}
			}
		}
	}
	// update Downlink MBR
	if maxBwDl == 0.0 {
		updatedQosData.SetMaxbrDl(comp.GetMarBwDl())
	} else {
		updatedQosData.SetMaxbrDl(pcfContext.ConvertBitRateToString(maxBwDl))
	}
	// update Uplink MBR
	if maxBwUl == 0.0 {
		updatedQosData.SetMaxbrUl(comp.GetMarBwUl())
	} else {
		updatedQosData.SetMaxbrUl(pcfContext.ConvertBitRateToString(maxBwUl))
	}
	// if gbr == 0 then assign gbr = mbr

	// update Downlink GBR
	if minBwDl != 0.0 {
		updatedQosData.SetGbrDl(pcfContext.ConvertBitRateToString(minBwDl))
	}
	// update Uplink GBR
	if minBwUl != 0.0 {
		updatedQosData.SetGbrUl(pcfContext.ConvertBitRateToString(minBwUl))
	}
	return updatedQosData, ulExist, dlExist
}

// medCompKeysInOrder returns the keys of the media components in the order of their media component numbers
// (medCompN), ties broken by key. Their map has no order, and the order decides which rule gets which id and
// which precedence: the rules of an application session are installed in it, so that a call whose SDP lists
// the audio before the video always gives the audio the higher priority.
func medCompKeysInOrder[V any](comps map[string]V, medCompN func(V) int32) []string {
	keys := make([]string, 0, len(comps))
	for key := range comps {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(x, y string) int {
		if c := cmp.Compare(medCompN(comps[x]), medCompN(comps[y])); c != 0 {
			return c
		}
		return cmp.Compare(x, y)
	})
	return keys
}

// sortedMedSubComps returns the sub components of comp in the order of their flow numbers, ties broken by
// key. Their map has no order, and the order decides which packet filter ids the flows get and, for the
// rate sums, in which order the floating point values are added.
func sortedMedSubComps(comp *models.MediaComponent) []models.MediaSubComponent {
	subs := comp.GetMedSubComps()
	keys := make([]string, 0, len(subs))
	for key := range subs {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(x, y string) int {
		subX, subY := subs[x], subs[y]
		if c := cmp.Compare(subX.GetFNum(), subY.GetFNum()); c != 0 {
			return c
		}
		return cmp.Compare(x, y)
	})
	out := make([]models.MediaSubComponent, 0, len(keys))
	for _, key := range keys {
		out = append(out, subs[key])
	}
	return out
}

// activeMedSubComps are the sub components of comp, in the order of sortedMedSubComps, whose service data
// flows are authorized. The flow status "REMOVED" removes the flows it is about, whose IP filters are removed
// and which are not taken into account for the authorized QoS (TS 29.514, clause 5.6.3.12): those of the sub
// component that has it, or those of every one when the media component has it.
func activeMedSubComps(comp *models.MediaComponent) []models.MediaSubComponent {
	if comp.GetFStatus() == models.FLOWSTATUS_REMOVED {
		return nil
	}
	return slices.DeleteFunc(sortedMedSubComps(comp), func(sub models.MediaSubComponent) bool {
		return sub.GetFStatus() == models.FLOWSTATUS_REMOVED
	})
}

// enableSubCompsOfRemoved settles the flow status of comp, a "REMOVED" media component as patch leaves it, when
// patch enables sub components of it and gives the component itself no status. A sub component has the status it
// is given, and that of the component is for those given none (TS 29.514, clause 5.6.2.7): the ones patch enables
// are back, and the others stay removed, now each by its own status. When patch removes the component, it is
// removed whole, whatever status its sub components come with.
func enableSubCompsOfRemoved(comp *models.MediaComponent, patch *models.MediaComponentRm) {
	if comp.GetFStatus() != models.FLOWSTATUS_REMOVED || patch.HasFStatus() {
		return
	}
	enabled := func(key string) bool {
		status := patch.GetMedSubComps()[key].GetFStatus()
		return status != "" && status != models.FLOWSTATUS_REMOVED
	}
	subs := comp.GetMedSubComps()
	if !slices.ContainsFunc(slices.Collect(maps.Keys(subs)), enabled) {
		return
	}
	comp.FStatus = nil
	for key, sub := range subs {
		if !enabled(key) {
			sub.SetFStatus(models.FLOWSTATUS_REMOVED)
			subs[key] = sub
		}
	}
}

// mediaRemoved tells whether comp has no service data flow left to authorize because its flow status, or that
// of each of its sub components, is "REMOVED" (see activeMedSubComps). The application session keeps the
// component, which a later modification can enable again, and no PCC rule is installed for it.
func mediaRemoved(comp *models.MediaComponent) bool {
	return comp.GetFStatus() == models.FLOWSTATUS_REMOVED ||
		len(comp.GetMedSubComps()) > 0 && len(activeMedSubComps(comp)) == 0
}

// kbpsOrZero converts a bit rate string, and counts one that does not convert as no rate, after logging it.
func kbpsOrZero(rate string) float64 {
	if rate == "" {
		return 0
	}
	kbps, err := pcfContext.ConvertBitRateToKbps(rate)
	if err != nil {
		logger.PolicyAuthorizationLog.Errorf("pcfContext ConvertBitRateToKbps error in updateQosInMedSubComps: %+v", err)
		return 0
	}
	return kbps
}

// subCompDirections tells whether a sub component has a flow in the uplink and one in the downlink.
func subCompDirections(subsComp *models.MediaSubComponent) (ul, dl bool) {
	for _, flow := range subsComp.GetFDescs() {
		_, dir, err := flowDescFromN5toN7(flow)
		if err != nil {
			logger.PolicyAuthorizationLog.Errorf(
				"flowDescFromN5toN7 error in updateQosInMedSubComps: %+v", err)
		}
		both := dir == models.FLOWDIRECTIONRM_BIDIRECTIONAL
		ul = ul || both || dir == models.FLOWDIRECTIONRM_UPLINK
		dl = dl || both || dir == models.FLOWDIRECTIONRM_DOWNLINK
	}
	return ul, dl
}

// mediaRates adds up the rates the sub components of a media component ask for in one direction, in Kbps.
type mediaRates struct {
	max float64
	// compMax: a non-RTCP sub component takes the maximum bandwidth of the media component;
	// compRtcp: an RTCP one takes 5% of it; media: there is a non-RTCP flow, which the minimum
	// bandwidth of the media component is guaranteed to.
	compMax, compRtcp, media bool
}

// add counts a sub component that has a flow in this direction, with its own maximum bandwidth, if any.
func (r *mediaRates) add(subLevel string, rtcp bool) {
	switch {
	case subLevel != "":
		r.max += kbpsOrZero(subLevel)
	case rtcp:
		r.compRtcp = true
	default:
		r.compMax = true
	}
	if !rtcp {
		r.media = true
	}
}

// total is the maximum and the minimum rate of the direction, given the maximum and minimum bandwidths of the
// media component. They are the bandwidth of the media component as a whole (TS 29.513, clause 7.3.3: the
// authorized QoS is per combination of service data flows "as described within a medComponents attribute"),
// so each is counted once however many sub components fall back on it.
func (r *mediaRates) total(compMax, compMin string) (maxBw, minBw float64) {
	maxBw = r.max
	if r.compMax {
		maxBw += kbpsOrZero(compMax)
	}
	if r.compRtcp {
		maxBw += 0.05 * kbpsOrZero(compMax)
	}
	if r.media {
		minBw = kbpsOrZero(compMin)
	}
	return maxBw, minBw
}

// updateQosInMedSubComps sets the rates of the QoS data of the rule that carries all the sub components of a
// media component, from what they ask for (TS 29.513, tables 7.3.3-1 and 7.3.3-2).
//
// The maximum bit rate of the rule is the sum of the maximum bandwidths of its sub components, so it has to be
// worked out over every sub component and set once. Working it out one sub component at a time, each
// overwriting the result of the one before, left the rule with the rate of whichever sub component came last,
// and the order of the sub components is that of a map. A sub component's own maximum bandwidth counts once for
// each direction it has a flow in; the media component's bandwidths count once for the media component.
func updateQosInMedSubComps(qosData *models.QosData, comp *models.MediaComponent,
	subsComps []models.MediaSubComponent,
) (updatedQosData models.QosData, ulExist, dlExist bool) {
	updatedQosData = *qosData
	if comp.GetFStatus() == models.FLOWSTATUS_REMOVED {
		updatedQosData.SetMaxbrDl("")
		updatedQosData.SetMaxbrUl("")
		return updatedQosData, false, false
	}

	// by flow number, so that the sums are added in the same order every time
	ordered := slices.Clone(subsComps)
	slices.SortStableFunc(ordered, func(x, y models.MediaSubComponent) int {
		return cmp.Compare(x.GetFNum(), y.GetFNum())
	})

	var ulRates, dlRates mediaRates
	for i := range ordered {
		subsComp := &ordered[i]
		rtcp := subsComp.GetFlowUsage() == models.FLOWUSAGE_RTCP
		ul, dl := subCompDirections(subsComp)
		if ul {
			ulExist = true
			ulRates.add(subsComp.GetMarBwUl(), rtcp)
		}
		if dl {
			dlExist = true
			dlRates.add(subsComp.GetMarBwDl(), rtcp)
		}
	}
	maxBwUl, minBwUl := ulRates.total(comp.GetMarBwUl(), comp.GetMirBwUl())
	maxBwDl, minBwDl := dlRates.total(comp.GetMarBwDl(), comp.GetMirBwDl())

	// update Downlink MBR
	if maxBwDl == 0.0 {
		updatedQosData.SetMaxbrDl(comp.GetMarBwDl())
	} else {
		updatedQosData.SetMaxbrDl(pcfContext.ConvertBitRateToString(maxBwDl))
	}
	// update Uplink MBR
	if maxBwUl == 0.0 {
		updatedQosData.SetMaxbrUl(comp.GetMarBwUl())
	} else {
		updatedQosData.SetMaxbrUl(pcfContext.ConvertBitRateToString(maxBwUl))
	}
	// A GBR that is not set takes the value of the MBR, when the rate is taken from the budget
	// (DebitForAuthorizedQos).
	if minBwDl != 0.0 {
		updatedQosData.SetGbrDl(pcfContext.ConvertBitRateToString(minBwDl))
	}
	if minBwUl != 0.0 {
		updatedQosData.SetGbrUl(pcfContext.ConvertBitRateToString(minBwUl))
	}
	return updatedQosData, ulExist, dlExist
}

// storeMediaComp records comp as the media component compN of the application session.
func storeMediaComp(appSessCtx *models.AppSessionContext, compN string, comp models.MediaComponent) {
	reqData, _ := appSessCtx.GetAscReqDataOk()
	if reqData == nil {
		return
	}
	if !reqData.HasMedComponents() {
		reqData.SetMedComponents(map[string]models.MediaComponent{})
	}
	reqData.GetMedComponents()[compN] = comp
}

// cloneAscReqData copies the request data of an application session as deep as a modification writes into
// it: it deletes and adds media components, and sets the fields of the event subscription.
func cloneAscReqData(d models.AppSessionContextReqData) models.AppSessionContextReqData {
	if d.HasMedComponents() {
		d.SetMedComponents(maps.Clone(d.GetMedComponents()))
	}
	if d.HasEvSubsc() {
		d.SetEvSubsc(d.GetEvSubsc()) // a copy of the struct
	}
	return d
}

// snapshotAppSessionContext copies an application session context as deep as the handlers write into it, for
// an answer that is marshalled once the session's lock is released. The caller holds the session's StateLock.
func snapshotAppSessionContext(appSessCtx *models.AppSessionContext) *models.AppSessionContext {
	if appSessCtx == nil {
		return nil
	}
	snapshot := *appSessCtx
	if reqData, _ := appSessCtx.GetAscReqDataOk(); reqData != nil {
		snapshot.SetAscReqData(cloneAscReqData(*reqData))
	}
	// The getters return copies, which the setters keep.
	if appSessCtx.HasAscRespData() {
		snapshot.SetAscRespData(appSessCtx.GetAscRespData())
	}
	if appSessCtx.HasEvsNotif() {
		snapshot.SetEvsNotif(appSessCtx.GetEvsNotif())
	}
	return &snapshot
}

// snapshotAppSessionForRollback returns a function that puts an application session, and the SM policy it is
// bound to, back to what they are now. The caller holds the SM policy's PolicyMu across the snapshot and the
// restore, which also guards the session's event subscription (see PolicyMu).
//
// Of the request data, only the fields a modification writes are saved and put back: its media components,
// its traffic routing requirements and its event subscription. The others, such as the notification URI the
// PCF reports the session's termination to, are only read once the session is created, and some of their
// readers do not hold the lock; writing them back, even unchanged, would race with those readers.
func snapshotAppSessionForRollback(appSession *pcfContext.AppSessionData) (restore func()) {
	restorePolicy := appSession.SmPolicyData.SnapshotForRollback()
	appSessCtx := appSession.AppSessionContext
	related := maps.Clone(appSession.RelatedPccRuleIds)
	byRule := maps.Clone(appSession.PccRuleIdMapToCompId)
	events := maps.Clone(appSession.Events)
	eventURI := appSession.EventUri
	usageMonitoringID := appSession.UsageMonitoringId
	evsNotif, _ := appSessCtx.GetEvsNotifOk()
	reqData, _ := appSessCtx.GetAscReqDataOk()
	restoreReqData := snapshotModifiedReqData(reqData)
	return func() {
		restorePolicy()
		appSession.RelatedPccRuleIds = maps.Clone(related)
		appSession.PccRuleIdMapToCompId = maps.Clone(byRule)
		appSession.Events = maps.Clone(events)
		appSession.EventUri = eventURI
		appSession.UsageMonitoringId = usageMonitoringID
		appSessCtx.EvsNotif = evsNotif
		restoreReqData()
	}
}

// snapshotModifiedReqData returns a function that puts back the fields of reqData that a modification of the
// application session writes, and no other: the media components, which it deletes and adds, the traffic
// routing requirements and the sponsor, which it replaces, and the event subscription, whose fields it sets.
// They are put back into the struct the session holds, which is what its other readers have.
func snapshotModifiedReqData(reqData *models.AppSessionContextReqData) (restore func()) {
	if reqData == nil {
		return func() {}
	}
	hadMedComps := reqData.HasMedComponents()
	medComps := maps.Clone(reqData.GetMedComponents())
	// Replaced, never written through, so the pointers keep the old values.
	afRoutReq, _ := reqData.GetAfRoutReqOk()
	aspID, _ := reqData.GetAspIdOk()
	sponID, _ := reqData.GetSponIdOk()
	sponStatus, _ := reqData.GetSponStatusOk()
	var evSubsc *models.EventsSubscReqData
	if reqData.HasEvSubsc() {
		copied := reqData.GetEvSubsc()
		evSubsc = &copied
	}
	return func() {
		if hadMedComps {
			reqData.SetMedComponents(maps.Clone(medComps))
		} else {
			reqData.MedComponents = nil
		}
		reqData.AfRoutReq = afRoutReq
		reqData.AspId, reqData.SponId, reqData.SponStatus = aspID, sponID, sponStatus
		if evSubsc != nil {
			reqData.SetEvSubsc(*evSubsc)
		} else {
			reqData.EvSubsc = nil
		}
	}
}

// removeMediaComp removes media component compN from the application session: the rules installed for it, and
// the component the session keeps. What it takes out of the decision is recorded in removed, for the SMF to be
// told of (see RemovePccRule).
//
// It goes by what the installation recorded in RelatedPccRuleIds -- "medCompN" for a rule of the component as
// a whole, "medCompN-fNum" for one of its sub components -- and not by the shape of the stored component: a
// component kept with an empty map of sub components was installed as a whole, for its application, and
// going by its sub components would leave that rule installed. Sub components that share a rule remove it
// once, and a rule that another component or application session holds as well (see ruleHeldElsewhere) is
// only let go of: it stays installed for them, without the usage monitoring of this session unless another
// component of it holds the rule.
//
// It tells whether it changed a rule -- removed it, or let go of one that stays, whose QoS then becomes what
// the others need -- of which the SMF is then to be told.
func removeMediaComp(appSession *pcfContext.AppSessionData, compN string,
	removed *models.SmPolicyDecision,
) (changedRules bool) {
	reqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	comp, exist := reqData.GetMedComponents()[compN]
	if !exist {
		return false
	}
	smPolicy := appSession.SmPolicyData
	key := strconv.Itoa(int(comp.GetMedCompN()))
	// Let go of every mapping of the component before deciding on any of its rules, so that one sub component
	// does not count as holding the rule of another.
	var released []string
	for mapKey, pccRuleID := range appSession.RelatedPccRuleIds {
		if mapKey != key && !strings.HasPrefix(mapKey, key+"-") {
			continue
		}
		delete(appSession.RelatedPccRuleIds, mapKey)
		if !slices.Contains(released, pccRuleID) {
			released = append(released, pccRuleID)
		}
	}
	slices.Sort(released)
	// The rules that stay for others are not monitored for this session any more: it no longer holds them, and
	// its later end of the monitoring goes by the rules it does (see stopUsageMonitoring).
	if monitorsUsage(appSession, released) {
		var letGo []string
		for _, pccRuleID := range released {
			if heldByAnotherSession(appSession, pccRuleID) &&
				!slices.Contains(slices.Collect(maps.Values(appSession.RelatedPccRuleIds)), pccRuleID) {
				letGo = append(letGo, pccRuleID)
			}
		}
		if smPolicy.StopUsageMonitoring(letGo, usageNeededElsewhere(appSession), removed) {
			changedRules = true
		}
	}
	for _, pccRuleID := range released {
		if ruleHeldElsewhere(appSession, pccRuleID) {
			// It stays for the others, with the rates they need rather than the ones this component did.
			if rule, ok := smPolicy.PolicyDecision.GetPccRules()[pccRuleID]; ok {
				if problem := reauthorizeSharedRule(smPolicy, rule, pendingMedia{}, nil); problem != nil {
					logger.PolicyAuthorizationLog.Warnf("QoS of rule %s left as it was: %s", pccRuleID, problem.GetDetail())
				}
				changedRules = true
			}
			continue
		}
		delete(appSession.PccRuleIdMapToCompId, pccRuleID)
		if err := smPolicy.RemovePccRule(pccRuleID, removed); err != nil {
			logger.PolicyAuthorizationLog.Warnln(err.Error())
			continue
		}
		changedRules = true
	}
	delete(reqData.GetMedComponents(), compN)
	return changedRules
}

// mediaRules are the PCC rules media component compN of the application session is installed on, by
// RelatedPccRuleIds (see removeMediaComp).
func mediaRules(appSession *pcfContext.AppSessionData, compN string) []*models.PccRule {
	reqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	comp, exist := reqData.GetMedComponents()[compN]
	if !exist {
		return nil
	}
	key := strconv.Itoa(int(comp.GetMedCompN()))
	var rules []*models.PccRule
	for _, mapKey := range slices.Sorted(maps.Keys(appSession.RelatedPccRuleIds)) {
		if mapKey != key && !strings.HasPrefix(mapKey, key+"-") {
			continue
		}
		rule, ok := appSession.SmPolicyData.PolicyDecision.GetPccRules()[appSession.RelatedPccRuleIds[mapKey]]
		if ok && !slices.Contains(rules, rule) {
			rules = append(rules, rule)
		}
	}
	return rules
}

// qosDemand is what the media one holder of a PCC rule has it carry ask of its QoS: the rates, and the
// directions they are asked in, and the pre-emption it suggests, if any (see suggestedPreemption).
type qosDemand struct {
	qos         models.QosData
	ul, dl      bool
	preemptCap  *models.PreemptionCapability
	preemptVuln *models.PreemptionVulnerability
}

// mediaDemand is what a media component asks of QoS data with base's 5QI and ARP and no rates: through those of
// its sub components given, if any, or as a whole. suppFeat are the features negotiated for its application
// session, which decide whether the pre-emption it suggests counts.
func mediaDemand(base models.QosData, comp *models.MediaComponent, subs []models.MediaSubComponent, suppFeat string) qosDemand {
	var d qosDemand
	if len(subs) > 0 {
		d.qos, d.ul, d.dl = updateQosInMedSubComps(&base, comp, subs)
	} else {
		d.qos, d.ul, d.dl = updateQosInMedComp(base, comp)
	}
	d.preemptCap, d.preemptVuln = suggestedPreemption(comp, suppFeat)
	return d
}

// pendingMedia is media the procedure at hand installs rules for, which its application session does not record
// yet: the components, the rule each component or sub component ("medCompN", "medCompN-fNum") is on, and the
// features negotiated for that application session.
type pendingMedia struct {
	comps    map[string]models.MediaComponent
	ruleIDs  map[string]string
	suppFeat string
}

// ruleDemands are what the media every application session of the PDU session installed pccRuleID for ask of
// its QoS, from the components the sessions keep, and what the pending media installed on it do.
func ruleDemands(smPolicy *pcfContext.UeSmPolicyData, pccRuleID string, base models.QosData,
	pending pendingMedia,
) []qosDemand {
	var demands []qosDemand
	for _, appSessionID := range smPolicy.AppSessionIds() {
		val, ok := pcfContext.PCF_Self().AppSessionPool.Load(appSessionID)
		if !ok {
			continue
		}
		appSession, ok := val.(*pcfContext.AppSessionData)
		if !ok || appSession.AppSessionContext == nil {
			continue
		}
		reqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
		respData, _ := appSession.AppSessionContext.GetAscRespDataOk()
		demands = append(demands, mediaDemands(reqData.GetMedComponents(),
			appSession.RelatedPccRuleIds, pccRuleID, base, respData.GetSuppFeat())...)
	}
	return append(demands, mediaDemands(pending.comps, pending.ruleIDs, pccRuleID, base, pending.suppFeat)...)
}

// mediaDemands are what the media components comps ask of the QoS of pccRuleID, by ruleIDs, the rule each of
// them or of their sub components is on: one demand for each component, of the sub components the rule
// carries or of the component as a whole. A rule for an application ("appID-...") carries no media.
//
// The keys of ruleIDs are made of the "medCompN" and "fNum" attributes, so components and sub components are
// found by those, not by their map keys: TS 29.514 has the maps keyed by them, but a consumer that keys them
// otherwise must not have a holder's demand taken from another component, or left out.
func mediaDemands(comps map[string]models.MediaComponent, ruleIDs map[string]string, pccRuleID string,
	base models.QosData, suppFeat string,
) []qosDemand {
	byMedCompN := mediaCompsByMedCompN(comps)
	var demands []qosDemand
	subsOf := make(map[string][]models.MediaSubComponent)
	for _, key := range slices.Sorted(maps.Keys(ruleIDs)) {
		if ruleIDs[key] != pccRuleID {
			continue
		}
		compN, fNum, isSub := strings.Cut(key, "-")
		comp, ok := byMedCompN[compN]
		if !ok {
			continue // not a media component
		}
		if !isSub {
			demands = append(demands, mediaDemand(base, &comp, nil, suppFeat))
			continue
		}
		if sub, ok := medSubCompByFNum(&comp, fNum); ok && sub.GetFStatus() != models.FLOWSTATUS_REMOVED {
			subsOf[compN] = append(subsOf[compN], sub)
		}
	}
	for _, compN := range slices.Sorted(maps.Keys(subsOf)) {
		comp := byMedCompN[compN]
		demands = append(demands, mediaDemand(base, &comp, subsOf[compN], suppFeat))
	}
	return demands
}

// mediaCompsByMedCompN are the media components comps by their "medCompN" attribute, in the form the keys of
// RelatedPccRuleIds give it. Of components with the same number, the first in medCompKeysInOrder is taken.
func mediaCompsByMedCompN(comps map[string]models.MediaComponent) map[string]models.MediaComponent {
	byMedCompN := make(map[string]models.MediaComponent, len(comps))
	for _, key := range medCompKeysInOrder(comps, func(c models.MediaComponent) int32 { return c.GetMedCompN() }) {
		comp := comps[key]
		medCompN := strconv.Itoa(int(comp.GetMedCompN()))
		if _, taken := byMedCompN[medCompN]; !taken {
			byMedCompN[medCompN] = comp
		}
	}
	return byMedCompN
}

// medSubCompByFNum is the sub component of comp whose "fNum" attribute is fNum, in the form the keys of
// RelatedPccRuleIds give it. Of sub components with the same number, the first in sortedMedSubComps is taken.
func medSubCompByFNum(comp *models.MediaComponent, fNum string) (models.MediaSubComponent, bool) {
	for _, sub := range sortedMedSubComps(comp) {
		if strconv.Itoa(int(sub.GetFNum())) == fNum {
			return sub, true
		}
	}
	return models.MediaSubComponent{}, false
}

// reauthorizeSharedRule makes the QoS of a guaranteed bit rate PCC rule that is, or was, shared carry what its
// holders need: in each direction, the largest maximum rate any of them asks, and the largest guarantee (see
// addGuarantee) -- they share the very flows, which need the rate once, not once for each. pending is the media
// the procedure at hand has already put on rules, and extra, if given, the demand of media about to be
// installed on this one: no session records them yet. The budget gives back what the rule held and takes what
// it now needs (see ReauthorizeSharedQos), so a holder that asks for more is refused with what the others have
// left as it was, and one that lets go of the rule gives back what only it needed. The rates of a rule no media
// holds are left as they are, for its caller to remove the rule if nobody holds it.
//
// The ARP of every QoS data of the rule, of any 5QI, is likewise what its holders need now (see
// combineHolderArps), so the pre-emption a holder suggested goes when the holder does, and a holder that joins
// the rule has its own counted. It is worked out from the ARP the QoS data has whatever its holders suggest,
// which the session records; for a rule the PCF installed without recording it, such as one the slice policy
// supplied, that is the ARP installed when the rule is first shared. A rule no media holds any longer returns
// to that ARP, even if an application session still holds it for its traffic routing.
func reauthorizeSharedRule(smPolicy *pcfContext.UeSmPolicyData, pccRule *models.PccRule, pending pendingMedia,
	extra func(base models.QosData) qosDemand,
) *models.ProblemDetails {
	for _, qosID := range pccRule.GetRefQosData() {
		installed, ok := smPolicy.PolicyDecision.GetQosDecs()[qosID]
		if !ok || installed == nil {
			continue
		}
		baseArp, recorded := smPolicy.BaseArp(qosID)
		if !recorded {
			baseArp = *util.DefaultArp()
			if installedArp, ok := installed.GetArpOk(); ok {
				baseArp = *util.CopyArp(installedArp)
			}
			smPolicy.SetBaseArp(qosID, baseArp)
		}
		base := *installed
		base.UnsetGbrUl()
		base.UnsetGbrDl()
		base.UnsetMaxbrUl()
		base.UnsetMaxbrDl()
		demands := ruleDemands(smPolicy, pccRule.GetPccRuleId(), base, pending)
		if extra != nil {
			demands = append(demands, extra(base))
		}
		arp := combineHolderArps(baseArp, demands)
		// Without media demands, as for a rule left to an application session that holds it only for its
		// traffic routing ("appID-..."), the ARP returns to its base, and the rates are left as they are.
		if len(demands) == 0 || !pcfContext.IsStandardisedGbr5QI(installed.GetVar5qi()) {
			updated := *installed
			updated.SetArp(arp)
			smPolicy.PolicyDecision.GetQosDecs()[qosID] = &updated
			continue
		}
		base.SetArp(arp)
		combined := base
		var ul, dl pcfContext.SharedGuarantee
		for _, d := range demands {
			combined.SetMaxbrUl(largerRate(combined.GetMaxbrUl(), d.qos.GetMaxbrUl()))
			combined.SetMaxbrDl(largerRate(combined.GetMaxbrDl(), d.qos.GetMaxbrDl()))
			if d.ul {
				ul.Asked = true
				addGuarantee(&ul, d.qos.GetGbrUl(), d.qos.GetMaxbrUl())
			}
			if d.dl {
				dl.Asked = true
				addGuarantee(&dl, d.qos.GetGbrDl(), d.qos.GetMaxbrDl())
			}
		}
		if combined.GetMaxbrUl() == "" {
			combined.UnsetMaxbrUl()
		}
		if combined.GetMaxbrDl() == "" {
			combined.UnsetMaxbrDl()
		}
		if err := smPolicy.ReauthorizeSharedQos(&combined, ul, dl); err != nil {
			return util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		}
		smPolicy.PolicyDecision.GetQosDecs()[qosID] = &combined
	}
	return nil
}

// addGuarantee adds to g what one holder asks to be guaranteed in its direction: its guaranteed rate, or, when
// it asks for none, its maximum rate, which a media without a guaranteed rate is guaranteed as far as the budget
// goes (see DebitForAuthorizedQos).
func addGuarantee(g *pcfContext.SharedGuarantee, gbr, maxbr string) {
	if gbr != "" {
		if kbps, err := pcfContext.ConvertBitRateToKbps(gbr); err == nil {
			g.Explicit = max(g.Explicit, kbps)
		}
		return
	}
	if kbps, err := pcfContext.ConvertBitRateToKbps(maxbr); err == nil {
		g.Implicit = max(g.Implicit, kbps)
	}
}

// largerRate is the larger of two bit rates, either of which can be absent ("").
func largerRate(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	aKbps, errA := pcfContext.ConvertBitRateToKbps(a)
	bKbps, errB := pcfContext.ConvertBitRateToKbps(b)
	if errA != nil || (errB == nil && bKbps > aKbps) {
		return b
	}
	return a
}

// ruleHeldElsewhere tells whether a PCC rule appSession lets go of is still installed for something else: for
// another of its media components, or for another application session of the PDU session, which can be given
// the very rule (an AF's sessions with the same flows, or the same application identifier, share it). Such a
// rule stays, with the guaranteed rate it took once, until the last of them lets go of it. The caller holds
// the PDU session's PolicyMu, under which every application session's mappings are written.
func ruleHeldElsewhere(appSession *pcfContext.AppSessionData, pccRuleID string) bool {
	return slices.Contains(slices.Collect(maps.Values(appSession.RelatedPccRuleIds)), pccRuleID) ||
		heldByAnotherSession(appSession, pccRuleID)
}

// heldByAnotherSession tells whether another application session of the SM policy has media or traffic routing
// on the PCC rule. The caller holds PolicyMu.
func heldByAnotherSession(appSession *pcfContext.AppSessionData, pccRuleID string) bool {
	return anotherHolder(appSession, pccRuleID, func(*pcfContext.AppSessionData) bool { return true })
}

// stopUsageMonitoring ends the usage monitoring of appSession on the PCC rules, recording in removed what goes
// with it. A rule another application session holds as well keeps the usage monitoring data that session asked
// for, and no other. It tells whether it changed a rule. The caller holds PolicyMu.
func stopUsageMonitoring(appSession *pcfContext.AppSessionData, pccRuleIDs []string, removed *models.SmPolicyDecision) bool {
	appSession.UsageMonitoringId = ""
	return appSession.SmPolicyData.StopUsageMonitoring(pccRuleIDs, usageNeededElsewhere(appSession), removed)
}

// usageNeededElsewhere tells, for a PCC rule and the usage monitoring data it refers to, whether an application
// session other than appSession holds the rule and monitors its usage for that data. The caller holds PolicyMu.
func usageNeededElsewhere(appSession *pcfContext.AppSessionData) func(pccRuleID, umID string) bool {
	return func(pccRuleID, umID string) bool {
		return anotherHolder(appSession, pccRuleID, func(other *pcfContext.AppSessionData) bool {
			return other.UsageMonitoringId == umID
		})
	}
}

// monitorsUsage tells whether the usage of appSession can be monitored on its PCC rules pccRuleIDs: it has a usage
// monitoring identifier, or one of them still refers to the usage monitoring data of its sponsor. stopUsageMonitoring
// clears the identifier before the SMF has accepted the change, and a refusal of it puts the data back on the rules
// (see RefusePccRules): the monitoring is then still to be stopped. The caller holds PolicyMu.
func monitorsUsage(appSession *pcfContext.AppSessionData, pccRuleIDs []string) bool {
	if appSession.UsageMonitoringId != "" {
		return true
	}
	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	if ascReqData.GetAspId() == "" || ascReqData.GetSponId() == "" {
		return false
	}
	umID := util.GetUmId(ascReqData.GetAspId(), ascReqData.GetSponId())
	rules := appSession.SmPolicyData.PolicyDecision.GetPccRules()
	return slices.ContainsFunc(pccRuleIDs, func(id string) bool { return slices.Contains(rules[id].GetRefUmData(), umID) })
}

// thresholdInForce tells whether the decision monitors the usage of appSession's sponsor up to usgThres on each of
// its PCC rules pccRuleIDs. The stored subscription has the threshold last asked for, and the SMF's refusal of it
// puts back what the SMF has (see RefusePccRules): the same threshold asked for again is then a change to make.
// The caller holds PolicyMu.
func thresholdInForce(appSession *pcfContext.AppSessionData, pccRuleIDs []string, usgThres models.UsageThreshold) bool {
	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	if ascReqData.GetAspId() == "" || ascReqData.GetSponId() == "" {
		return false
	}
	umID := util.GetUmId(ascReqData.GetAspId(), ascReqData.GetSponId())
	decision := appSession.SmPolicyData.PolicyDecision
	if um := decision.GetUmDecs()[umID]; um == nil || !reflect.DeepEqual(*um, util.CreateUmData(umID, usgThres)) {
		return false
	}
	rules := decision.GetPccRules()
	return !slices.ContainsFunc(pccRuleIDs, func(id string) bool { return !slices.Contains(rules[id].GetRefUmData(), umID) })
}

// isSponsored tells whether the connectivity of an application session is sponsored, and not disabled.
func isSponsored(ascReqData *models.AppSessionContextReqData) bool {
	return ascReqData.GetAspId() != "" && ascReqData.GetSponId() != "" &&
		ascReqData.GetSponStatus() != models.SPONSORINGSTATUS_SPONSOR_DISABLED
}

// sponsor is the sponsor of an application session's connectivity: the application service provider and the
// sponsor, or neither when the connectivity is not sponsored or its sponsoring is disabled.
type sponsor struct {
	aspID, sponID string
}

// sponsorOf is the sponsor the request makes the session's connectivity have.
func sponsorOf(ascReqData *models.AppSessionContextReqData) sponsor {
	if !isSponsored(ascReqData) {
		return sponsor{}
	}
	return sponsor{aspID: ascReqData.GetAspId(), sponID: ascReqData.GetSponId()}
}

// refuseSponsorConflict refuses a request that gives the PCC rules pccRuleIDs the sponsor s while an application
// session of the SM policy other than self holds one of them with another sponsor, or with none. A PCC rule refers
// to one charging data and one usage monitoring data (TS 29.512, clause 4.2.6.2.1), so the sessions that share a
// rule share its sponsor: applied, the request would charge the other session's media to s, or stop the
// monitoring of its usage. Nor can the rule be split, for identical flows in two rules match only the one with the
// higher precedence. The PCF refuses sponsored connectivity it does not authorize (TS 29.514, clause 4.2.3.5), and
// the caller puts back what the request changed. self is nil for a session being created. The caller holds
// PolicyMu.
func refuseSponsorConflict(smPolicy *pcfContext.UeSmPolicyData, self *pcfContext.AppSessionData, pccRuleIDs []string,
	s sponsor,
) *models.ProblemDetails {
	for _, appSessionID := range smPolicy.AppSessionIds() {
		val, ok := pcfContext.PCF_Self().AppSessionPool.Load(appSessionID)
		if !ok {
			continue
		}
		other, ok := val.(*pcfContext.AppSessionData)
		if !ok || other == self {
			continue
		}
		ascReqData, _ := other.AppSessionContext.GetAscReqDataOk()
		if sponsorOf(ascReqData) == s {
			continue
		}
		held := slices.Collect(maps.Values(other.RelatedPccRuleIds))
		for _, pccRuleID := range slices.Sorted(slices.Values(pccRuleIDs)) {
			if slices.Contains(held, pccRuleID) {
				return util.GetProblemDetail(fmt.Sprintf("PCC rule %s is shared with application session %s, which has another sponsor",
					pccRuleID, appSessionID), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
			}
		}
	}
	return nil
}

// sponsorRules applies the sponsor the application session has to the PCC rules, by component, with their usage
// monitored for usgThres, if any. It ends the monitoring for a sponsor that is disabled or that the session does not
// have any more, recording in removed what goes with it. The caller holds PolicyMu.
func sponsorRules(appSession *pcfContext.AppSessionData, pccRuleIDs map[string]string, usgThres *models.UsageThreshold,
	removed *models.SmPolicyDecision, updateSMpolicy *bool,
) error {
	ascReqData, _ := appSession.AppSessionContext.GetAscReqDataOk()
	aspID, sponID := ascReqData.GetAspId(), ascReqData.GetSponId()
	if aspID == "" || sponID == "" {
		return nil
	}
	umID := util.GetUmId(aspID, sponID)
	var umData *models.UsageMonitoringData
	if usgThres != nil {
		umData = new(util.CreateUmData(umID, *usgThres))
	}
	if monitorsUsage(appSession, slices.Collect(maps.Values(pccRuleIDs))) &&
		(appSession.UsageMonitoringId != umID || !isSponsored(ascReqData)) {
		// TODO: As a result, PCF gets the accumulated usage of the sponsored data connectivity
		if stopUsageMonitoring(appSession, slices.Collect(maps.Values(pccRuleIDs)), removed) {
			*updateSMpolicy = true
		}
	}
	if err := handleSponsoredConnectivityInformation(appSession.SmPolicyData, pccRuleIDs, aspID, sponID,
		ascReqData.GetSponStatus(), umData, updateSMpolicy); err != nil {
		return err
	}
	if umData != nil && isSponsored(ascReqData) {
		appSession.UsageMonitoringId = umID
	}
	return nil
}

// allocationWatchedElsewhere are the PCC rules of pccRuleIDs that another application session of the SM policy holds
// and subscribes to the successful resource allocation of. Installed or shared anew by appSession, such a rule
// allocates resources for that session's media too, whose application function is told when they are (see
// appSessionReportView), whether or not appSession subscribes. The caller holds PolicyMu.
func allocationWatchedElsewhere(appSession *pcfContext.AppSessionData, pccRuleIDs []string) []string {
	return slices.DeleteFunc(slices.Clone(pccRuleIDs), func(pccRuleID string) bool {
		return !anotherHolder(appSession, pccRuleID, func(other *pcfContext.AppSessionData) bool {
			_, subscribed := other.Events[models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION]
			return subscribed
		})
	})
}

// anotherHolder tells whether an application session of the SM policy other than appSession that holds the PCC
// rule satisfies matches. The caller holds PolicyMu.
func anotherHolder(appSession *pcfContext.AppSessionData, pccRuleID string,
	matches func(*pcfContext.AppSessionData) bool,
) bool {
	for _, appSessionID := range appSession.SmPolicyData.AppSessionIds() {
		val, ok := pcfContext.PCF_Self().AppSessionPool.Load(appSessionID)
		if !ok {
			continue
		}
		other, ok := val.(*pcfContext.AppSessionData)
		if !ok || other == appSession {
			continue
		}
		if slices.Contains(slices.Collect(maps.Values(other.RelatedPccRuleIds)), pccRuleID) && matches(other) {
			return true
		}
	}
	return false
}

// func removeMediaSubComp(appSession *pcfContext.AppSessionData, compN, fNum string) {
// 	key := fmt.Sprintf("%s-%s", compN, fNum)
// 	idMaps := appSession.RelatedPccRuleIds
// 	smPolicy := appSession.SmPolicyData
// 	if idMaps != nil {
// 		if appSession.AppSessionContext.AscReqData.MedComponents == nil {
// 			return
// 		}
// 		if comp, exist := appSession.AppSessionContext.AscReqData.MedComponents[compN]; exist {
// 			pccRuleID := idMaps[key]
// 			smPolicy.RemovePccRule(pccRuleID, nil)
// 			delete(appSession.RelatedPccRuleIds, key)
// 			delete(comp.MedSubComps, fNum)
// 			appSession.AppSessionContext.AscReqData.MedComponents[compN] = comp
// 		}
// 	}
// 	return
// }

func extractUmData(umID string, eventSubs map[models.AfEventPcf]models.AfNotifMethod,
	threshold *models.UsageThreshold,
) (umData *models.UsageMonitoringData, err error) {
	if _, umExist := eventSubs[models.AFEVENTPCF_USAGE_REPORT]; umExist {
		if threshold == nil {
			return nil, fmt.Errorf("UsageThreshold is nil in USAGE REPORT Subscription")
		} else {
			tmp := util.CreateUmData(umID, *threshold)
			umData = &tmp
		}
	}
	return
}

// modifyRemainBitRate settles a flow's guaranteed rates against the session's remaining budget.
//
// Called only from postAppSessCtxProcedure, ModAppSessionContextProcedure and
// handleCombinedMediaSubComponents, all of which hold PolicyMu across the call. It writes the
// budget the field's contract puts under that lock and must not take it itself: sync.RWMutex is
// not reentrant.
func modifyRemainBitRate(smPolicy *pcfContext.UeSmPolicyData, qosData *models.QosData,
	ulExist, dlExist bool,
) *models.ProblemDetails {
	// The budget arithmetic and the ledger write are one transaction in the context package; see
	// DebitForAuthorizedQos. Every caller here holds the session's PolicyMu across it.
	if err := smPolicy.DebitForAuthorizedQos(qosData, ulExist, dlExist); err != nil {
		return util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
	}
	return nil
}

// Called only from postAppSessCtxProcedure and ModAppSessionContextProcedure, both of which
// hold PolicyMu across the call. This writes the session's stored decision and must not take
// the lock itself: sync.RWMutex is not reentrant, so acquiring it here would wedge the
// session for good.
func provisioningOfTrafficRoutingInfo(smPolicy *pcfContext.UeSmPolicyData, appID string,
	routeReq *models.AfRoutingRequirement, fStatus models.FlowStatus,
) (*models.PccRule, *models.ProblemDetails) {
	var tcData *models.TrafficControlData
	var pccRule *models.PccRule

	// TODO : handle temporal or spatial validity
	_, existingPccRule, found := util.GetPccRuleByAfAppId(smPolicy.PolicyDecision.GetPccRules(), appID)
	if found {
		pccRule = existingPccRule
		// Update TcData
		var tcID string
		if len(pccRule.GetRefTcData()) > 0 {
			// 1 PCC rule only supports 1 TrafficControlData
			// TODO: 1 PCC rule supports multiple TrafficControlData
			// Re-use the original tcID
			tcID = pccRule.GetRefTcData()[0]
			if !smPolicy.PolicyDecision.HasTraffContDecs() {
				logger.PolicyAuthorizationLog.Errorf("TraffContDecs is nil, tcID[%s]", tcID)
				tcData = util.CreateTcData(0, tcID, fStatus)
			} else {
				if data, exists := smPolicy.PolicyDecision.GetTraffContDecs()[tcID]; exists {
					tcData = data
				} else {
					logger.PolicyAuthorizationLog.Errorf("TraffContDecs[%s] not found", tcID)
					tcData = util.CreateTcData(0, tcID, fStatus)
				}
			}
		} else {
			// The traffic control data of a rule has the rule's identifier, which no other has: see
			// allocatePccRuleId.
			tcID = pccRule.GetPccRuleId()
			tcData = util.CreateTcData(0, tcID, fStatus)
			pccRule.SetRefTcData([]string{tcID})
		}
		tcData.SetRouteToLocs(routeReq.GetRouteToLocs())
		if routeReq.HasUpPathChgSub() {
			tcData.SetUpPathChgEvent(routeReq.GetUpPathChgSub())
		} else {
			tcData.UnsetUpPathChgEvent()
		}
		if routeReq.HasAppReloc() {
			pccRule.SetAppReloc(routeReq.GetAppReloc())
		} else {
			pccRule.AppReloc = nil
		}
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, nil, nil, nil)
		logger.PolicyAuthorizationLog.Infof("update Traffic Control Data[%s] in PCC rule[%s]",
			tcID, pccRule.GetPccRuleId())
	} else {
		// Create a Pcc Rule if afappID dose not match any pcc rule
		ruleID, err := allocatePccRuleId(smPolicy)
		if err != nil {
			return nil, util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		}
		precedence, err := allocatePrecedence(smPolicy, 0)
		if err != nil {
			return nil, util.GetProblemDetail(err.Error(), util.REQUESTED_SERVICE_NOT_AUTHORIZED)
		}
		pccRule = util.CreatePccRule(ruleID, precedence, nil, appID)
		tcData = util.CreateTcData(ruleID, "", fStatus)
		tcData.SetRouteToLocs(routeReq.GetRouteToLocs())
		if routeReq.HasUpPathChgSub() {
			tcData.SetUpPathChgEvent(routeReq.GetUpPathChgSub())
		} else {
			tcData.UnsetUpPathChgEvent()
		}
		pccRule.SetRefTcData([]string{tcData.GetTcId()})
		util.SetPccRuleRelatedData(smPolicy.PolicyDecision, pccRule, tcData, nil, nil, nil)
		logger.PolicyAuthorizationLog.Infof("create PCC rule[%s] with new Traffic Control Data[%s]",
			pccRule.GetPccRuleId(), tcData.GetTcId())
	}
	return pccRule, nil
}

func reverseStringMap(srcMap map[string]string) map[string]string {
	if srcMap == nil {
		return nil
	}
	reverseMap := make(map[string]string)
	for key, value := range srcMap {
		reverseMap[value] = key
	}
	return reverseMap
}

// checkEventsSubscription refuses a subscription to events with nowhere to send them: the "notifUri" attribute
// shall be included with the events (TS 29.514, clauses 4.2.2.2, 4.2.3.2 and 4.2.6.2). Accepted without it, the
// application function was told it had subscribed and was never notified.
func checkEventsSubscription(evSubsc *models.EventsSubscReqData) *models.ProblemDetails {
	if len(evSubsc.GetEvents()) > 0 && evSubsc.GetNotifUri() == "" {
		return util.GetProblemDetail("an events subscription needs a notifUri", util.ERROR_REQUEST_PARAMETERS)
	}
	return nil
}

// mergeEvSubscPatch is the events subscription an application session has after a modification: the stored one
// when the modification does not name it, none when it is null, and otherwise the stored one with the events,
// the notification URI and the usage threshold the modification gives. "events" is the complete list of events,
// a given threshold completely replaces the stored one rather than being merged with it, and the threshold goes
// with its event (TS 29.514, clause 4.2.3.2 and its NOTE 3). The other attributes are for
// features the PCF does not support, and those of the modification are left out. The stored subscription is not
// changed.
func mergeEvSubscPatch(stored *models.AppSessionContextReqData, update models.AppSessionContextUpdateData) *models.EventsSubscReqData {
	storedSubsc, _ := stored.GetEvSubscOk()
	patch, given := update.GetEvSubscOk()
	if !given {
		dropUnsubscribedUsgThres(storedSubsc)
		return storedSubsc
	}
	if patch == nil {
		return nil
	}
	merged := models.NewEventsSubscReqDataWithDefaults()
	if storedSubsc != nil {
		*merged = *storedSubsc
	}
	if patch.GetEvents() != nil {
		merged.SetEvents(patch.GetEvents())
	}
	if notifUri := patch.GetNotifUri(); notifUri != "" {
		merged.SetNotifUri(notifUri)
	}
	if usgThresRm, ok := patch.GetUsgThresOk(); ok {
		merged.UsgThres = transferUsageThresholdRmToUsageThreshold(usgThresRm)
	}
	dropUnsubscribedUsgThres(merged)
	return merged
}

// dropUnsubscribedUsgThres takes the usage threshold out of an events subscription without the usage report event:
// the usage is monitored for the subscription to it, and not otherwise (TS 29.514, clause 4.2.6.4).
func dropUnsubscribedUsgThres(evSubsc *models.EventsSubscReqData) {
	if evSubsc != nil && !slices.ContainsFunc(evSubsc.GetEvents(), func(subs models.AfEventSubscription) bool {
		return subs.GetEvent() == models.AFEVENTPCF_USAGE_REPORT
	}) {
		evSubsc.UsgThres = nil
	}
}

// subscribeAfEvents makes the decision of smPolicy ask the SMF for what the events an application session
// subscribes to need: their policy control request triggers and, for QoS notification control, the "qnc" of the
// QoS data of the session's PCC rules, ruleIDs. It returns the subscribed events with their notification
// methods, nil if there are none, and whether the decision changed. The caller holds PolicyMu.
func subscribeAfEvents(smPolicy *pcfContext.UeSmPolicyData, events []models.AfEventSubscription, ruleIDs []string) (
	eventSubs map[models.AfEventPcf]models.AfNotifMethod, changed bool,
) {
	for _, subs := range events {
		if subs.GetNotifMethod() == "" {
			// default value "EVENT_DETECTION"
			subs.SetNotifMethod(models.AFNOTIFMETHOD_EVENT_DETECTION)
		}
		if eventSubs == nil {
			eventSubs = make(map[models.AfEventPcf]models.AfNotifMethod, len(events))
		}
		eventSubs[subs.GetEvent()] = subs.GetNotifMethod()
		var trig models.PolicyControlRequestTrigger
		switch subs.GetEvent() {
		case models.AFEVENTPCF_ACCESS_TYPE_CHANGE:
			trig = models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH
		case models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION:
			// The SMF reports a PCC rule that fails without being asked to (TS 29.512, clause 4.2.4.15).
			continue
		case models.AFEVENTPCF_PLMN_CHG:
			trig = models.POLICYCONTROLREQUESTTRIGGER_PLMN_CH
		case models.AFEVENTPCF_QOS_NOTIF:
			// Subscriptions to Service Data Flow QoS notification control
			qosDecs := smPolicy.PolicyDecision.GetQosDecs()
			for _, pccRuleID := range ruleIDs {
				for _, qosID := range smPolicy.PolicyDecision.GetPccRules()[pccRuleID].GetRefQosData() {
					// The SMF only learns of notification control from the decision it is sent,
					// and the trigger below may already be installed.
					if qosData := qosDecs[qosID]; qosData != nil && !qosData.GetQnc() {
						qosData.SetQnc(true)
						changed = true
					}
				}
			}
			trig = models.POLICYCONTROLREQUESTTRIGGER_QOS_NOTIF
		case models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION:
			// Subscription to resources allocation outcome; see requestAllocationReports
			trig = models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO
		case models.AFEVENTPCF_USAGE_REPORT:
			trig = models.POLICYCONTROLREQUESTTRIGGER_US_RE
		default:
			logger.PolicyAuthorizationLog.Warnf("af Event [%v] is unknown, skipping", subs.GetEvent())
			continue
		}
		if !util.CheckPolicyControlReqTrig(smPolicy.PolicyDecision.GetPolicyCtrlReqTriggers(), trig) {
			smPolicy.PolicyDecision.SetPolicyCtrlReqTriggers(append(smPolicy.PolicyDecision.GetPolicyCtrlReqTriggers(), trig))
			changed = true
		}
	}
	return eventSubs, changed
}

// queueSmfNotification queues the notification of a decision to the SMF (see QueueNotification), asking it for the
// outcomes of the PCC rules ruleIDs. It returns the function that sends it, which the caller must call, once it has
// released PolicyMu: the send is a blocking POST. The caller holds PolicyMu.
func queueSmfNotification(smPolicy *pcfContext.UeSmPolicyData, notified *models.SmPolicyDecision, ruleIDs []string) (send func()) {
	requestAllocationReports(notified, ruleIDs)
	smPolicyID := fmt.Sprintf("%s-%d", smPolicy.PcfUe.Supi, smPolicy.PolicyContext.GetPduSessionId())
	notification := models.NewSmPolicyNotification()
	notification.SetResourceUri(util.GetResourceUri(models.SERVICENAME_NPCF_SMPOLICYCONTROL, smPolicyID))
	if notified != nil {
		notification.SetSmPolicyDecision(*notified)
	}
	notifyURI := smPolicy.PolicyContext.GetNotificationUri()
	deliver := smPolicy.QueueNotification(ruleIDs)
	return func() {
		deliver(func() error {
			logger.PolicyAuthorizationLog.Debugf("send SM Policy[%s] Update Notification", smPolicyID)
			return notifyevent.DispatchSendSMPolicyUpdateNotifyEvent(notifyURI, notification)
		})
	}
}

// requestAllocationReports asks the SMF, in a decision about to be notified, to report when the resources of
// the PCC rules ruleIDs are allocated (TS 29.512, clause 4.2.6.5.5). The SMF reports the rules named here and
// no others, so the trigger alone gets no report. It is put in the notification and not in the stored decision,
// where it would ask again about the same rules with every later change.
func requestAllocationReports(notified *models.SmPolicyDecision, ruleIDs []string) {
	var requested []string
	for _, id := range slices.Compact(slices.Sorted(slices.Values(ruleIDs))) {
		if notified.GetPccRules()[id] != nil {
			requested = append(requested, id)
		}
	}
	if len(requested) == 0 {
		return
	}
	notified.SetLastReqRuleData(append(notified.GetLastReqRuleData(), *models.NewRequestedRuleData(requested,
		[]models.RequestedRuleDataType{models.REQUESTEDRULEDATATYPE_SUCC_RES_ALLO})))
}
