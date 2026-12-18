// SPDX-FileCopyrightText: 2025 Canonical Ltd
// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"context"
	"fmt"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/logger"
	stats "github.com/omec-project/pcf/metrics"
	"github.com/omec-project/pcf/polling"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/httpwrapper"
	"github.com/omec-project/util/idgenerator"
)

var getSlicePccPolicy = polling.GetSlicePccPolicy

// defaultFallbackAmbrRate is used for both uplink and downlink when falling
// back to default session AMBR (e.g., when AMBR or QoS is unavailable)
const defaultFallbackAmbrRate = "1 Mbps"

// SmPoliciesPost -
func HandleCreateSmPolicyRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.SMpolicyLog.Debugln("handle CreateSmPolicy")
	requestDataType := request.Body.(models.SmPolicyContextData)
	header, response, problemDetails := createSMPolicyProcedure(requestDataType)
	if response != nil {
		stats.IncrementPcfSmPolicyStats("create", requestDataType.GetDnn(), "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	} else if problemDetails != nil {
		stats.IncrementPcfSmPolicyStats("create", requestDataType.GetDnn(), "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		stats.IncrementPcfSmPolicyStats("create", requestDataType.GetDnn(), "FAILURE")
		return httpwrapper.NewResponse(http.StatusNotFound, nil, nil)
	}
}

// lookupSmPolicy reads one session's policy data under the lock that guards the map.
//
// The map is mutated by session create and release while the configuration poll loop iterates it,
// so every access takes the lock. A read left outside it is not merely racy: a Go map read
// concurrent with a write is a fatal runtime error, and half-locking a map reads as safe while
// being exactly as dangerous as not locking at all.
func lookupSmPolicy(ue *pcfContext.UeContext, smPolicyID string) *pcfContext.UeSmPolicyData {
	if ue == nil {
		return nil
	}
	ue.SmPolicyDataMu.RLock()
	defer ue.SmPolicyDataMu.RUnlock()
	return ue.SmPolicyData[smPolicyID]
}

func createSMPolicyProcedure(request models.SmPolicyContextData) (
	header http.Header, response *models.SmPolicyDecision, problemDetails *models.ProblemDetails,
) {
	var err error
	logger.SMpolicyLog.Debugln("handle Create SM Policy Request")

	reqNnssai := request.GetSliceInfo()
	if request.GetSupi() == "" || reqNnssai.GetSst() < 0 || reqNnssai.GetSst() > math.MaxUint8 {
		problemDetail := util.GetProblemDetail("Errorneous/Missing Mandotory IE", util.ERROR_INITIAL_PARAMETERS)
		logger.SMpolicyLog.Warnln("Errorneous/Missing Mandotory IE", util.ERROR_INITIAL_PARAMETERS)
		return nil, nil, problemDetail
	}

	pcfSelf := pcfContext.PCF_Self()
	var ue *pcfContext.UeContext
	if val, exist := pcfSelf.UePool.Load(request.GetSupi()); exist {
		ue = val.(*pcfContext.UeContext)
	}

	if ue == nil {
		problemDetail := util.GetProblemDetail("Supi is not supported in PCF", util.USER_UNKNOWN)
		logger.SMpolicyLog.Warnf("Supi[%s] is not supported in PCF", request.GetSupi())
		return nil, nil, problemDetail
	}
	udrUri := getUdrUri(ue)
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.SMpolicyLog.Warnf("can not find corresponding UDR with UE[%s]", ue.Supi)
		return nil, nil, problemDetail
	}
	var smData *models.SmPolicyData
	smPolicyID := fmt.Sprintf("%s-%d", ue.Supi, request.GetPduSessionId())
	smPolicyData := lookupSmPolicy(ue, smPolicyID)
	if smPolicyData == nil || smPolicyData.SmPolicyData == nil {
		client := util.GetNudrClient(udrUri)
		var response *http.Response
		apiReadSessionManagementPolicyDataRequest := client.SessionManagementPolicyDataDocumentAPI.ReadSessionManagementPolicyData(context.Background(), ue.Supi)
		apiReadSessionManagementPolicyDataRequest = apiReadSessionManagementPolicyDataRequest.Snssai(request.GetSliceInfo())
		apiReadSessionManagementPolicyDataRequest = apiReadSessionManagementPolicyDataRequest.Dnn(request.GetDnn())
		smData, response, err = client.SessionManagementPolicyDataDocumentAPI.ReadSessionManagementPolicyDataExecute(apiReadSessionManagementPolicyDataRequest)
		if err != nil || response == nil || response.StatusCode != http.StatusOK {
			problemDetail := util.GetProblemDetail("Can't find UE SM Policy Data in UDR", util.USER_UNKNOWN)
			logger.SMpolicyLog.Warnf("can not find UE[%s] SM Policy Data in UDR", ue.Supi)
			return nil, nil, problemDetail
		}
		defer func() {
			if rspCloseErr := response.Body.Close(); rspCloseErr != nil {
				logger.SMpolicyLog.Errorf(
					"ReadSessionManagementPolicyDataExecute response body cannot close: %+v", rspCloseErr)
			}
		}()
		// TODO: subscribe to UDR
	} else {
		smData = smPolicyData.SmPolicyData
	}
	servingNetwork, _ := request.GetServingNetworkOk()
	amPolicy := ue.FindAMPolicy(request.GetAccessType(), servingNetwork)
	if amPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find corresponding AM Policy", util.POLICY_CONTEXT_DENIED)
		logger.SMpolicyLog.Warnln("can not find corresponding AM Policy")
		// message.SendHttpResponseMessage(httpChannel, nil, int(rsp.Status), rsp)
		return nil, nil, problemDetail
	}
	// TODO: check service restrict
	if ue.Gpsi == "" {
		ue.Gpsi = request.GetGpsi()
	}
	if ue.Pei == "" {
		ue.Pei = request.GetPei()
	}
	if smPolicyData != nil {
		ue.SmPolicyDataMu.Lock()
		delete(ue.SmPolicyData, smPolicyID)
		ue.SmPolicyDataMu.Unlock()
	}
	smPolicyData = ue.NewUeSmPolicyData(smPolicyID, request, smData)

	// Policy Decision
	snssai := models.Snssai{
		Sst: reqNnssai.GetSst(),
	}
	if sd, ok := reqNnssai.GetSdOk(); ok {
		snssai.SetSd(*sd)
	}
	subsSessAmbr, _ := request.GetSubsSessAmbrOk()
	subsDefQos, _ := request.GetSubsDefQosOk()
	decision, problemDetail := buildSmPolicyDecision(ue.Supi, snssai, request.GetDnn(), subsSessAmbr, subsDefQos)
	if problemDetail != nil {
		return nil, nil, problemDetail
	}
	// TODO: See how UDR used
	dnnData := util.GetSMPolicyDnnData(*smData, request.GetSliceInfo(), request.GetDnn())
	if dnnData != nil {
		if online, ok := dnnData.GetOnlineOk(); ok {
			decision.SetOnline(*online)
		}
		if offline, ok := dnnData.GetOfflineOk(); ok {
			decision.SetOffline(*offline)
		}
		if ipv4Index, ok := dnnData.GetIpv4IndexOk(); ok {
			decision.SetIpv4Index(*ipv4Index)
		}
		if ipv6Index, ok := dnnData.GetIpv6IndexOk(); ok {
			decision.SetIpv6Index(*ipv6Index)
		}
		// Set Aggregate GBR if exist
		var remainGbrUL, remainGbrDL *float64
		if dnnData.GetGbrDl() != "" {
			var gbrDL float64
			gbrDL, err = pcfContext.ConvertBitRateToKbps(dnnData.GetGbrDl())
			if err != nil {
				logger.SMpolicyLog.Warnln(err.Error())
			} else {
				remainGbrDL = &gbrDL
				logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate DL GBR[%.2f Kbps]", request.GetDnn(), gbrDL)
			}
		}
		if dnnData.GetGbrUl() != "" {
			var gbrUL float64
			gbrUL, err = pcfContext.ConvertBitRateToKbps(dnnData.GetGbrUl())
			if err != nil {
				logger.SMpolicyLog.Warnln(err.Error())
			} else {
				remainGbrUL = &gbrUL
				logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate UL GBR[%.2f Kbps]", request.GetDnn(), gbrUL)
			}
		}
		// The session was published by NewUeSmPolicyData above, so the budget is set under PolicyMu.
		smPolicyData.SeedRemainGbr(remainGbrUL, remainGbrDL)
	} else {
		logger.SMpolicyLog.Warnf(
			"Policy Subscription Info: SMPolicyDnnData is null for dnn[%s] in UE[%s]", request.GetDnn(), ue.Supi)
		if online, ok := request.GetOnlineOk(); ok {
			decision.SetOnline(*online)
		}
		if offline, ok := request.GetOfflineOk(); ok {
			decision.SetOffline(*offline)
		}
	}

	requestSuppFeat, err := pcfContext.NewSupportedFeature(request.GetSuppFeat())
	if err != nil {
		logger.SMpolicyLog.Errorf("NewSupportedFeature error: %+v", err)
	}
	suppFeat := pcfSelf.PcfSuppFeats[models.SERVICENAME_NPCF_SMPOLICYCONTROL]
	result, err := suppFeat.NegotiateWith(requestSuppFeat)
	if err != nil {
		logger.SMpolicyLog.Errorf("NegotiateWith error: %+v", err)
	}
	decision.SetSuppFeat(result.String())
	if qosFlowUsage, ok := request.GetQosFlowUsageOk(); ok {
		decision.SetQosFlowUsage(*qosFlowUsage)
	}
	// TODO: Trigger about UMC, ADC, NetLoc,...
	decision.SetPolicyCtrlReqTriggers(slices.Clone(pcfContext.BaselinePolicyCtrlReqTriggers))

	smPolicyData.StorePolicyDecision(decision)
	// TODO: PCC rule, PraInfo ...
	locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_SMPOLICYCONTROL, smPolicyID)
	header = http.Header{
		locationHeaderKey: {locationHeader},
	}
	logger.SMpolicyLog.Debugf("SMPolicy PduSessionId[%d] Create", request.GetPduSessionId())
	logger.SMpolicyLog.Debugf("SM Policy Decision Sent to SMF: %v", decision)

	return header, decision, nil
}

func buildSmPolicyDecision(imsi string, snssai models.Snssai, dnn string, subscribedSessionAmbr *models.Ambr, subscribedQos *models.SubscribedDefaultQos) (response *models.SmPolicyDecision, problemDetails *models.ProblemDetails) {
	pccPolicy := getSlicePccPolicy(snssai)
	if pccPolicy == nil {
		problemDetail := util.GetProblemDetail("Can't find in local policy", util.USER_UNKNOWN)
		logger.SMpolicyLog.Warnf("can not find slice %+v in local policy", snssai)
		return nil, problemDetail
	}
	logger.SMpolicyLog.Debugf("pcc Policy data exists in PcfPccPolicyData for slice %+v", snssai)

	decision := initSmPolicyDecisionFromPccPolicy(pccPolicy)
	var subscribedArp *models.Arp
	if subscribedQos != nil {
		arp := subscribedQos.GetArp()
		subscribedArp = util.CopyArp(&arp)
	}
	sessionRules, err := polling.GetImsiSessionRules(dnn, imsi, subscribedArp)
	if err != nil {
		logger.SMpolicyLog.Warnf("failed to get the session rules from the webconsole, using default values for %s, %v", imsi, err)
		decision.SessRules = buildDefaultSessionPolicy(dnn, subscribedSessionAmbr, subscribedQos)
		return &decision, nil
	}

	if len(sessionRules) == 0 {
		logger.SMpolicyLog.Warnf("no session rules found for %s in DNN %s", imsi, dnn)
		problemDetail := util.GetProblemDetail("can not find local policy", util.USER_UNKNOWN)
		return nil, problemDetail
	}
	for _, sessRule := range sessionRules {
		var copiedRule models.SessionRule
		err := util.DeepCopyViaJSON(*sessRule, &copiedRule)
		if err != nil {
			logger.SMpolicyLog.Errorf("failed to copy session rule %s: %v", sessRule.GetSessRuleId(), err)
			continue
		}
		decision.GetSessRules()[sessRule.GetSessRuleId()] = &copiedRule
	}
	return &decision, nil
}

func initSmPolicyDecisionFromPccPolicy(pccPolicy *polling.PccPolicy) models.SmPolicyDecision {
	sessRules := make(map[string]*models.SessionRule)
	pccRules := make(map[string]*models.PccRule)
	qosDecs := make(map[string]*models.QosData)
	traffContDecs := make(map[string]*models.TrafficControlData)
	decision := models.NewSmPolicyDecision()
	for id, rule := range pccPolicy.PccRules {
		var cp models.PccRule
		if err := util.DeepCopyViaJSON(*rule, &cp); err != nil {
			logger.SMpolicyLog.Errorf("failed to copy PCC rule %s: %v", id, err)
			continue
		}
		pccRules[id] = &cp
	}
	for id, qos := range pccPolicy.QosDecs {
		var cp models.QosData
		if err := util.DeepCopyViaJSON(*qos, &cp); err != nil {
			logger.SMpolicyLog.Errorf("failed to copy QoS data %s: %v", id, err)
			continue
		}
		qosDecs[id] = &cp
	}
	for id, tc := range pccPolicy.TraffContDecs {
		var cp models.TrafficControlData
		if err := util.DeepCopyViaJSON(*tc, &cp); err != nil {
			logger.SMpolicyLog.Errorf("failed to copy traffic control data %s: %v", id, err)
			continue
		}
		traffContDecs[id] = &cp
	}
	decision.SetSessRules(sessRules) // This is just to initialize the map/pointer
	decision.SetPccRules(pccRules)
	decision.SetQosDecs(qosDecs)
	decision.SetTraffContDecs(traffContDecs)
	// Left unset when no rule has charging data, so a decision without any carries no chgDecs.
	if len(pccPolicy.ChgDecs) > 0 {
		chgDecs := make(map[string]*models.ChargingData, len(pccPolicy.ChgDecs))
		for id, chg := range pccPolicy.ChgDecs {
			var cp models.ChargingData
			if err := util.DeepCopyViaJSON(*chg, &cp); err != nil {
				logger.SMpolicyLog.Errorf("failed to copy charging data %s: %v", id, err)
				continue
			}
			chgDecs[id] = &cp
		}
		decision.SetChgDecs(chgDecs)
	}
	return *decision
}

func buildDefaultSessionPolicy(dnn string, ambr *models.Ambr, qos *models.SubscribedDefaultQos) *map[string]*models.SessionRule {
	idGenerator := idgenerator.NewGenerator(1, math.MaxInt16)
	id, err := idGenerator.Allocate()
	if err != nil {
		logger.CtxLog.Errorf("ID generator allocation failed: %v", err)
		return nil
	}
	key := fmt.Sprintf("%s-%d", dnn, id)
	buildSessPolicy := map[string]*models.SessionRule{
		key: buildDefaultSessionRule(key, ambr, qos),
	}
	return &buildSessPolicy
}

// buildDefaultSessionRule builds the session rule used when the webconsole gives none. The
// subscribed default QoS and the subscribed Session-AMBR are each authorized when the SMF provided
// them (TS 29.512 clause 4.2.2.6 and clause 5.6.2.7 NOTE 1), and each falls back to a default
// on its own when it is absent. The subscribed ARP goes through util.CopyArp, so an attribute it
// lacks or has out of range is filled in. Without a subscribed default QoS the ARP is
// util.DefaultArp: its priority level is left to local operator policy (TS 29.512 clause 4.2.2.9),
// and levels 1-8 are kept for prioritized services (TS 29.513 table 7.3.3-2 NOTE 1).
func buildDefaultSessionRule(key string, ambr *models.Ambr, qos *models.SubscribedDefaultQos) *models.SessionRule {
	authDefQos := models.NewAuthorizedDefaultQos()
	sessionRule := models.NewSessionRule(key)
	if qos != nil {
		arp := qos.GetArp()
		authDefQos.SetVar5qi(qos.GetVar5qi())
		authDefQos.SetArp(*util.CopyArp(&arp))
	} else {
		authDefQos.SetVar5qi(5)
		authDefQos.SetArp(*util.DefaultArp())
	}
	sessionRule.SetAuthDefQos(*authDefQos)
	if ambr != nil {
		sessionRule.SetAuthSessAmbr(*ambr)
	} else {
		sessionRule.SetAuthSessAmbr(models.Ambr{
			Downlink: defaultFallbackAmbrRate,
			Uplink:   defaultFallbackAmbrRate,
		})
	}
	return sessionRule
}

// sessionRulesToUpdate returns the session rules affected by a session-level policy
// change. Rule keys are not derived from the PDU session id (they come from the
// webconsole or the default builder, e.g. "internet-1"), so the legacy
// "SessRuleId-<PduSessionId>" key is preferred when present, otherwise every
// session rule in the decision is returned. Nil entries are skipped.
func sessionRulesToUpdate(decision *models.SmPolicyDecision, pduSessionId int32) []*models.SessionRule {
	sessRules := decision.GetSessRules()
	if rule, ok := sessRules[fmt.Sprintf("SessRuleId-%d", pduSessionId)]; ok && rule != nil {
		return []*models.SessionRule{rule}
	}
	result := make([]*models.SessionRule, 0, len(sessRules))
	for _, rule := range sessRules {
		if rule != nil {
			result = append(result, rule)
		}
	}
	return result
}

// SmPoliciessmPolicyIDDeletePost -
func HandleDeleteSmPolicyContextRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.SMpolicyLog.Infoln("handle DeleteSmPolicyContext")
	smPolicyID := request.Params["smPolicyId"]
	getResponse, getProblemDetails := getSmPolicyContextProcedure(smPolicyID)
	smPolicyDnn := "UNKNOWN_DNN"
	if getProblemDetails == nil {
		policyContext, _ := getResponse.GetContextOk()
		smPolicyDnn = policyContext.GetDnn()
	}
	problemDetails := deleteSmPolicyContextProcedure(smPolicyID)
	if problemDetails != nil {
		stats.IncrementPcfSmPolicyStats("delete", smPolicyDnn, "FAILURE")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		stats.IncrementPcfSmPolicyStats("delete", smPolicyDnn, "SUCCESS")
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	}
}

func deleteSmPolicyContextProcedure(smPolicyID string) *models.ProblemDetails {
	logger.AMpolicyLog.Debugln("handle SM Policy Delete")

	pcfSelf := pcfContext.PCF_Self()
	ue := pcfSelf.PCFUeFindByPolicyId(smPolicyID)
	logger.SMpolicyLog.Infof("smPolicyID: %v, ue: %v", smPolicyID, ue)
	smPolicy := lookupSmPolicy(ue, smPolicyID)
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
		return problemDetail
	}

	// Unsubscrice UDR
	ue.SmPolicyDataMu.Lock()
	delete(ue.SmPolicyData, smPolicyID)
	ue.SmPolicyDataMu.Unlock()
	logger.SMpolicyLog.Debugf("SMPolicy smPolicyID[%s] DELETE", smPolicyID)

	// Release related App Session
	terminationInfo := models.TerminationInfo{
		TermCause: models.TERMINATIONCAUSE_PDU_SESSION_TERMINATION,
	}
	for _, appSessionID := range smPolicy.AppSessionIds() {
		if val, exist := pcfSelf.AppSessionPool.Load(appSessionID); exist {
			appSession := val.(*pcfContext.AppSessionData)
			SendAppSessionTermination(appSession, terminationInfo)
			pcfSelf.AppSessionPool.Delete(appSessionID)
			logger.SMpolicyLog.Debugf("SMPolicy[%s] DELETE Related AppSession[%s]", smPolicyID, appSessionID)
		}
	}
	return nil
}

// SmPoliciessmPolicyIDGet -
func HandleGetSmPolicyContextRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.SMpolicyLog.Infoln("handle GetSmPolicyContext")
	smPolicyID := request.Params["smPolicyId"]
	response, problemDetails := getSmPolicyContextProcedure(smPolicyID)
	if response != nil {
		policyContext, _ := response.GetContextOk()
		stats.IncrementPcfSmPolicyStats("get", policyContext.GetDnn(), "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		stats.IncrementPcfSmPolicyStats("get", "UNKNOWN_DNN", "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementPcfSmPolicyStats("get", "UNKNOWN_DNN", "FAILURE")
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func getSmPolicyContextProcedure(smPolicyID string) (
	response *models.SmPolicyControl, problemDetails *models.ProblemDetails,
) {
	logger.SMpolicyLog.Debugln("handle GET SM Policy Request")

	ue := pcfContext.PCF_Self().PCFUeFindByPolicyId(smPolicyID)
	smPolicyData := lookupSmPolicy(ue, smPolicyID)
	if smPolicyData == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
		return nil, problemDetail
	}
	// A snapshot: this response is marshalled by the HTTP layer after this returns, and handing
	// back the stored decision would mean marshalling containers another goroutine may be writing.
	stored := smPolicyData.SnapshotPolicyDecision()
	if stored == nil {
		problemDetail := util.GetProblemDetail("no policy decision stored for smPolicyID", util.CONTEXT_NOT_FOUND)
		logger.SMpolicyLog.Warnln(problemDetail.GetDetail())

		return nil, problemDetail
	}
	// Copied under PolicyMu, which the SM policy update holds across every write it makes to the
	// stored context: the UE address a UE_IP_CH report changes, and the serving network, access and
	// RAT type and the rest that the other triggers change. Copying the struct reads every field
	// without naming one, so it races those writes unless it holds the same lock -- a reader that
	// copies the whole context is easy to miss. Only the copy needs the lock: the writers replace
	// the context's fields rather than writing through its pointers, so what this copy points at is
	// never modified after it is taken.
	//
	// Taken on its own because SnapshotPolicyDecision above has already released it, and none of
	// this function's callers holds it; a sync.RWMutex is not reentrant.
	smPolicyData.PolicyMu.RLock()
	policyContext := *smPolicyData.PolicyContext
	smPolicyData.PolicyMu.RUnlock()
	response = models.NewSmPolicyControl(policyContext, *stored)
	logger.SMpolicyLog.Debugf("SMPolicy smPolicyID[%s] GET", smPolicyID)
	return response, nil
}

// SmPoliciessmPolicyIDUpdatePost -
func HandleUpdateSmPolicyContextRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.SMpolicyLog.Infoln("handle UpdateSmPolicyContext")
	requestDataType := request.Body.(models.SmPolicyUpdateContextData)
	smPolicyID := request.Params["smPolicyId"]
	getResponse, getProblemDetails := getSmPolicyContextProcedure(smPolicyID)
	smPolicyDnn := "UNKNOWN_DNN"
	if getProblemDetails == nil {
		policyContext, _ := getResponse.GetContextOk()
		smPolicyDnn = policyContext.GetDnn()
	}
	response, problemDetails := updateSmPolicyContextProcedure(requestDataType, smPolicyID)
	if response != nil {
		stats.IncrementPcfSmPolicyStats("update", smPolicyDnn, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		stats.IncrementPcfSmPolicyStats("update", smPolicyDnn, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	stats.IncrementPcfSmPolicyStats("update", smPolicyDnn, "FAILURE")
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func updateSmPolicyContextProcedure(request models.SmPolicyUpdateContextData, smPolicyID string) (
	response *models.SmPolicyDecision, problemDetails *models.ProblemDetails,
) {
	logger.SMpolicyLog.Debugln("handle updateSmPolicyContext")

	ue := pcfContext.PCF_Self().PCFUeFindByPolicyId(smPolicyID)
	smPolicy := lookupSmPolicy(ue, smPolicyID)
	if smPolicy == nil {
		problemDetail := util.GetProblemDetail("smPolicyID not found in PCF", util.CONTEXT_NOT_FOUND)
		logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
		return nil, problemDetail
	}

	// See the PolicyMu contract. Held across every change this procedure makes to the session's
	// stored decision and released before the application-function notifications below, which are
	// blocking POSTs to each AF. The deferred OnceFunc covers the early returns, and does not undo
	// the explicit release.
	smPolicy.PolicyMu.Lock()
	unlockPolicy := sync.OnceFunc(smPolicy.PolicyMu.Unlock)
	defer unlockPolicy()

	smPolicyDecision := smPolicy.PolicyDecision
	smPolicyContext := smPolicy.PolicyContext
	errCause := ""
	// A refused UE resource request, answered with its own cause. Like errCause, it is answered only once the
	// rule reports this request carries have been passed on to the application functions: the failed rules are
	// removed already, and their sessions are to be told and to let go of them whatever the answer.
	var rejected *models.ProblemDetails

	// For App Session Notification
	afEventsNotification := models.EventsNotification{}

	// The rule reports first: they are about the decisions the SMF was given before this request, and settle
	// only the outcomes awaited of those. The answer to it is recorded after them, from what they leave.
	var failRules []models.RuleReport
	var successRuleIDs, refusedRuleIDs []string
	for _, rule := range request.GetRuleReports() {
		if rule.GetRuleStatus() == models.RULESTATUS_ACTIVE && !rule.HasFailureCode() {
			for _, pccRuleID := range rule.GetPccRuleIds() {
				if smPolicy.ConfirmPccRule(pccRuleID) {
					successRuleIDs = append(successRuleIDs, pccRuleID)
				}
			}
			continue
		}
		failRules = append(failRules, rule)
		// A rule whose modification failed is still active, as it was before it (TS 29.512, clause
		// 4.2.4.15): it is kept, for the SMF enforces it until it is told to remove it, and put back below to
		// what the SMF enforces.
		if rule.GetRuleStatus() == models.RULESTATUS_ACTIVE {
			refusedRuleIDs = append(refusedRuleIDs, rule.GetPccRuleIds()...)
		} else {
			// release fail pccRules in SmPolicy
			for _, pccRuleID := range rule.GetPccRuleIds() {
				if err := smPolicy.RemovePccRule(pccRuleID, nil); err != nil {
					logger.SMpolicyLog.Warnf(
						"SM Policy Notification about failed installing PccRule[%s]", err.Error())
				}
			}
		}
	}
	// Together, for rules share data that goes back only if all of them do.
	if unknown := smPolicy.RefusePccRules(refusedRuleIDs); len(unknown) > 0 {
		logger.SMpolicyLog.Warnf("the SMF failed to modify PCC rules %v, of which no earlier version is known", unknown)
	}
	if len(failRules) > 0 {
		afNotif := models.AfEventNotification{
			Event: models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION,
		}
		afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))
	}
	// Only a UE-initiated request has a PCC rule modified here.
	var recordChangedRules func(*models.SmPolicyDecision, []string) []string
	if request.HasUeInitResReq() {
		recordChangedRules = smPolicy.TrackPccRuleChanges()
	}

	for _, trigger := range request.GetRepPolicyCtrlReqTriggers() {
		switch trigger {
		case models.POLICYCONTROLREQUESTTRIGGER_PLMN_CH: // PLMN Change
			servingNetwork, ok := request.GetServingNetworkOk()
			if !ok {
				errCause = "Serving Network is nil in Trigger PLMN_CH"
				break
			}
			smPolicyContext.SetServingNetwork(*servingNetwork)
			afEventsNotification.SetPlmnId(*models.NewPlmnIdNid(servingNetwork.GetMcc(), servingNetwork.GetMnc()))
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_PLMN_CHG,
			}
			afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))

			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE:
			// UE intiate resource modification to SMF (subsclause 4.2.4.17 in TS29512)
			req, ok := request.GetUeInitResReqOk()
			if !ok {
				errCause = "UeInitResReq is nil in Trigger RES_MO_RE"
				break
			}
			reqQos, _ := req.GetReqQosOk()
			switch req.GetRuleOp() {
			case models.RULEOPERATION_CREATE_PCC_RULE:
				if reqQos == nil || len(req.GetPackFiltInfo()) < 1 {
					errCause = "Parameter Erroneous/Missing in Create Pcc Rule"
					break
				}
				// TODO: Packet Filters are covered by outstanding pcc rule
				infos := util.ConvertPacketInfoToFlowInformation(req.GetPackFiltInfo())
				if infos == nil {
					errCause = "Failed to convert packet filter info"
					break
				}
				id, err := allocatePccRuleId(smPolicy)
				if err != nil {
					problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED)
					logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
					rejected = problemDetail
					break
				}
				// Set PackFiltId
				for i := range infos {
					infos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
					smPolicy.PackFiltIdGenarator++
				}
				pccRule := util.CreatePccRule(id, req.GetPrecedence(), infos, "")
				// Add Traffic control Data
				tcData := util.CreateTcData(id, "", "")
				qosData := util.CreateQosData(id, reqQos.GetVar5qi(), resolvePolicyArp(smPolicy))
				// TODO: Set MBR
				gbrDl, gbrUl, err := smPolicy.DecreaseRemainGBR(qosData.GetQosId(), reqQos)
				if err != nil {
					problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED)
					logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
					rejected = problemDetail
					break
				}
				qosData.SetGbrDl(gbrDl)
				qosData.SetGbrUl(gbrUl)
				if qosData.GetGbrDl() != "" || qosData.GetGbrUl() != "" {
					remainUl, remainDl := smPolicy.RemainingGbrKbps()
					logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate decrease DL %s UL %s, then remain DL[%s] UL[%s]",
						smPolicyContext.GetDnn(), qosData.GetGbrDl(), qosData.GetGbrUl(), remainDl, remainUl)
				}
				util.SetPccRuleRelatedData(smPolicyDecision, pccRule, tcData, &qosData, nil, nil)
				// link Packet filters to PccRule
				for _, info := range infos {
					smPolicy.PackFiltMapToPccRuleId[info.GetPackFiltId()] = pccRule.GetPccRuleId()
				}
			case models.RULEOPERATION_DELETE_PCC_RULE:
				if req.GetPccRuleId() == "" {
					errCause = "Parameter Erroneous/Missing in Create Pcc Rule"
					break
				}
				err := smPolicy.RemovePccRule(req.GetPccRuleId(), nil)
				if err != nil {
					errCause = err.Error()
				}
			case models.RULEOPERATION_MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS,
				models.RULEOPERATION_MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS,
				models.RULEOPERATION_MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS,
				models.RULEOPERATION_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS:
				if req.GetPccRuleId() == "" ||
					(req.GetRuleOp() != models.RULEOPERATION_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS &&
						len(req.GetPackFiltInfo()) < 1) {
					errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
					break
				}
				if liveRule, exist := smPolicyDecision.GetPccRules()[req.GetPccRuleId()]; exist {
					// Work on a copy and commit it only after all validation succeeded
					updatedRule := *liveRule
					rule := &updatedRule
					// Validate and convert packet filters before mutating any state
					infos := util.ConvertPacketInfoToFlowInformation(req.GetPackFiltInfo())
					if len(req.GetPackFiltInfo()) > 0 && infos == nil {
						errCause = "Failed to convert packet filter info"
						break
					}
					// Modify Qos if included
					precedence, _ := req.GetPrecedenceOk()
					rule.Precedence = precedence
					if req.HasReqQos() && len(rule.GetRefQosData()) != 0 {
						qosId := rule.GetRefQosData()[0]
						if qosData, exist := smPolicyDecision.GetQosDecs()[qosId]; exist {
							gbrDl, gbrUl, err := smPolicy.ReplaceGbrDebit(qosId, reqQos)
							if err != nil {
								problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED)
								logger.SMpolicyLog.Warnln(problemDetail.GetDetail())
								rejected = problemDetail
								break
							}
							qosData.SetVar5qi(reqQos.GetVar5qi())
							qosData.SetGbrDl(gbrDl)
							qosData.SetGbrUl(gbrUl)
							if qosData.GetGbrDl() != "" || qosData.GetGbrUl() != "" {
								remainUl, remainDl := smPolicy.RemainingGbrKbps()
								logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate decrease DL %s UL %s, then remain DL[%s] UL[%s]",
									smPolicyContext.GetDnn(), qosData.GetGbrDl(), qosData.GetGbrUl(), remainDl, remainUl)
							}
							smPolicyDecision.GetQosDecs()[qosId] = qosData
						} else {
							errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
							break
						}
					}
					switch req.GetRuleOp() {
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS:
						// Set PackFiltId
						for i := range infos {
							infos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
							smPolicy.PackFiltMapToPccRuleId[infos[i].GetPackFiltId()] = req.GetPccRuleId()
							smPolicy.PackFiltIdGenarator++
						}
						rule.SetFlowInfos(append(rule.GetFlowInfos(), infos...))
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS:
						// Replace all Packet Filters
						for _, info := range rule.GetFlowInfos() {
							delete(smPolicy.PackFiltMapToPccRuleId, info.GetPackFiltId())
						}
						// Set PackFiltId
						for i := range infos {
							infos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
							smPolicy.PackFiltMapToPccRuleId[infos[i].GetPackFiltId()] = req.GetPccRuleId()
							smPolicy.PackFiltIdGenarator++
						}
						rule.SetFlowInfos(infos)
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS:
						removeId := make(map[string]bool)
						for _, info := range infos {
							delete(smPolicy.PackFiltMapToPccRuleId, info.GetPackFiltId())
							removeId[info.GetPackFiltId()] = true
						}
						result := []models.FlowInformation{}
						for _, info := range rule.GetFlowInfos() {
							if _, exist := removeId[info.GetPackFiltId()]; !exist {
								result = append(result, info)
							}
						}
						rule.SetFlowInfos(result)
					}
					smPolicyDecision.GetPccRules()[req.GetPccRuleId()] = rule
				} else {
					errCause = fmt.Sprintf("can not find the pccRuleId[%s] in Session[%d]", req.GetPccRuleId(), smPolicyContext.GetPduSessionId())
				}
			}

		case models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH: // UE Access Type Change (subsclause 4.2.4.8 in TS29512)
			if request.GetAccessType() == "" {
				errCause = "Access Type is empty in Trigger AC_TY_CH"
				break
			}
			// TODO: activate or deactivate 3GPP PS Data Off handling (TS 29.512 clause 4.2.4.8).
			// Assigned, not set: a request without an access type clears the session's, and there is no
			// accessor that unsets it.
			accessType, _ := request.GetAccessTypeOk()
			smPolicyContext.AccessType = accessType
			if accessType != nil {
				afEventsNotification.SetAccessType(*accessType)
			}
			if request.GetRatType() != "" {
				smPolicyContext.SetRatType(request.GetRatType())
				afEventsNotification.SetRatType(request.GetRatType())
			}
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE,
			}
			afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_UE_IP_CH: // SMF notice PCF "ipv4Address" & ipv6AddressPrefix (always)
			// TODO: Decide new Session Rule / Pcc rule
			//
			// These two fields are what session binding matches an application function's request
			// against, so they are written under SmPolicyDataMu, the lock the four finders in
			// context/ue.go read them under. It is taken inside PolicyMu, which this procedure holds
			// across every write it makes to the context; the copy in getSmPolicyContextProcedure
			// reads the addresses under PolicyMu instead.
			//
			// The released address is compared by value. Both are *string off a decoded request
			// body, so the pointers are never equal however the addresses compare, and the release
			// was dead in every case -- a report that only released an address left the session
			// bound to one the SMF had already given back.
			ue.SmPolicyDataMu.Lock()
			if relIpv4 := request.GetRelIpv4Address(); relIpv4 != "" && relIpv4 == smPolicyContext.GetIpv4Address() {
				smPolicyContext.SetIpv4Address("")
			}
			if relIpv6 := request.GetRelIpv6AddressPrefix(); relIpv6 != "" && relIpv6 == smPolicyContext.GetIpv6AddressPrefix() {
				smPolicyContext.SetIpv6AddressPrefix("")
			}
			if request.GetIpv4Address() != "" {
				smPolicyContext.SetIpv4Address(request.GetIpv4Address())
			}
			if request.GetIpv6AddressPrefix() != "" {
				smPolicyContext.SetIpv6AddressPrefix(request.GetIpv6AddressPrefix())
			}
			ue.SmPolicyDataMu.Unlock()
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_UE_MAC_CH: // SMF notice PCF when SMF detect new UE MAC
		case models.POLICYCONTROLREQUESTTRIGGER_AN_CH_COR:
		// Access Network Charging Correlation Info (subsclause 4.2.6.5.1, 4.2.4.13 in TS29512)
		// request.AccNetChIds
		case models.POLICYCONTROLREQUESTTRIGGER_US_RE: // UMC (subsclause 4.2.4.10, 5.8 in TS29512)
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_USAGE_REPORT,
			}
			afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))
		case models.POLICYCONTROLREQUESTTRIGGER_APP_STA: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.POLICYCONTROLREQUESTTRIGGER_APP_STO: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.POLICYCONTROLREQUESTTRIGGER_AN_INFO: // NetLoc (subsclause 4.2.4.9, 5.8 in TS29512)
		case models.POLICYCONTROLREQUESTTRIGGER_CM_SES_FAIL: // Credit Management Session Failure
			// request.CreditManageStatus
		case models.POLICYCONTROLREQUESTTRIGGER_PS_DA_OFF:
			// 3GPP PS Data Off status changed (subsclause 4.2.4.8, 5.8 in TS29512) (always)
			// The SMF reports the status the UE indicated (TS 29.512 clause 4.2.4.8). The stored one is what
			// the AC_TY_CH trigger is evaluated against later, so a report without it leaves it as it was.
			status, ok := request.GetVar3gppPsDataOffStatusOk()
			if !ok {
				errCause = "3gppPsDataOffStatus is nil in Trigger PS_DA_OFF"
				break
			}
			// TODO: activate or deactivate 3GPP PS Data Off handling (TS 29.512 clause 4.2.4.8).
			smPolicyContext.SetVar3gppPsDataOffStatus(*status)
		case models.POLICYCONTROLREQUESTTRIGGER_DEF_QOS_CH:
			// Default QoS Change (subsclause 4.2.4.5 in TS29512) (always)
			subsDefQos, ok := request.GetSubsDefQosOk()
			if !ok {
				errCause = "SubsDefQos  is nil in Trigger DEF_QOS_CH"
				break
			}
			smPolicyContext.SetSubsDefQos(*subsDefQos)
			sessRules := sessionRulesToUpdate(smPolicyDecision, smPolicyContext.GetPduSessionId())
			if len(sessRules) == 0 {
				errCause = "No session rule found in Trigger DEF_QOS_CH"
				break
			}
			for _, sessRule := range sessRules {
				if !sessRule.HasAuthDefQos() {
					sessRule.SetAuthDefQos(*models.NewAuthorizedDefaultQos())
				}
				authQos, _ := sessRule.GetAuthDefQosOk()
				authQos.SetVar5qi(subsDefQos.GetVar5qi())
				authQos.SetArp(subsDefQos.GetArp())
				if subsDefQos.HasPriorityLevel() {
					authQos.SetPriorityLevel(subsDefQos.GetPriorityLevel())
				} else {
					authQos.SetPriorityLevelNil()
				}
			}
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_SE_AMBR_CH: // Session Ambr Change (subsclause 4.2.4.4 in TS29512) (always)
			if !request.HasSubsSessAmbr() {
				errCause = "SubsSessAmbr  is nil in Trigger SE_AMBR_CH"
				break
			}
			smPolicyContext.SetSubsSessAmbr(request.GetSubsSessAmbr())
			sessRules := sessionRulesToUpdate(smPolicyDecision, smPolicyContext.GetPduSessionId())
			if len(sessRules) == 0 {
				errCause = "No session rule found in Trigger SE_AMBR_CH"
				break
			}
			for _, sessRule := range sessRules {
				sessRule.SetAuthSessAmbr(request.GetSubsSessAmbr())
			}
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_QOS_NOTIF:
			// SMF notify PCF when receiving from RAN that QoS can/can't be guaranteed (subsclause 4.2.4.20 in TS29512) (always)
			// request.QncReports
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_QOS_NOTIF,
			}
			afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))
			afEventsNotification.SetQncReports(request.GetQncReports())
		case models.POLICYCONTROLREQUESTTRIGGER_NO_CREDIT: // Out of Credit
		case models.POLICYCONTROLREQUESTTRIGGER_PRA_CH: // Presence Reporting (subsclause 4.2.6.5.6, 4.2.4.16, 5.8 in TS29512)
			// request.RepPraInfos
		case models.POLICYCONTROLREQUESTTRIGGER_SAREA_CH: // Change Of Service Area
			if !request.HasUserLocationInfo() {
				errCause = "UserLocationInfo  is nil in Trigger SAREA_CH"
				break
			}
			smPolicyContext.SetUserLocationInfo(request.GetUserLocationInfo())
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_SCNN_CH: // Change of Serving Network Function
			if !request.HasServNfId() {
				errCause = "ServNfId  is nil in Trigger SCNN_CH"
				break
			}
			smPolicyContext.SetServNfId(request.GetServNfId())
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_RE_TIMEOUT: // Revalidation TimeOut (subsclause 4.2.4.13 in TS29512)
			// formatTimeStr := time.Now()
			// formatTimeStr = formatTimeStr.Add(time.Second * 60)
			// formatTimeStrAdd := formatTimeStr.Format(pcfContext.GetTimeformat())
			// formatTime, err := time.Parse(pcfContext.GetTimeformat(), formatTimeStrAdd)
			// if err == nil {
			// 	smPolicyDecision.RevalidationTime = &formatTime
			// }
		case models.POLICYCONTROLREQUESTTRIGGER_RES_RELEASE:
			// Outcome of request Pcc rule removal (subsclause 4.2.6.5.2, 5.8 in TS29512)
		case models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO:
			// Successful resource allocation (subsclause 4.2.6.5.5, 4.2.4.14 in TS29512)
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION,
			}
			afEventsNotification.SetEvNotifs(append(afEventsNotification.GetEvNotifs(), afNotif))
		case models.POLICYCONTROLREQUESTTRIGGER_RAT_TY_CH: // Change of RatType
			if request.GetRatType() == "" {
				errCause = "RatType is empty in Trigger RAT_TY_CH"
				break
			}
			smPolicyContext.SetRatType(request.GetRatType())
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_REF_QOS_IND_CH: // Change of reflective Qos Indication from UE
			refQosIndication, _ := request.GetRefQosIndicationOk()
			smPolicyContext.RefQosIndication = refQosIndication
			// TODO: modify Decision about RefQos in Pcc rule
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_NUM_OF_PACKET_FILTER: // Interworking Only (always)
		case models.POLICYCONTROLREQUESTTRIGGER_UE_STATUS_RESUME: // UE State Resume
			// TODO
		case models.POLICYCONTROLREQUESTTRIGGER_UE_TZ_CH: // UE TimeZome Change
			if request.GetUeTimeZone() == "" {
				errCause = "Ue TimeZone is empty in Trigger UE_TZ_CH"
				break
			}
			smPolicyContext.SetUeTimeZone(request.GetUeTimeZone())
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		}
	}

	failed := errCause != "" || rejected != nil
	var askedRuleIDs []string
	if recordChangedRules != nil && !failed {
		askedRuleIDs = recordChangedRules(smPolicyDecision, nil)
	}

	// What each application session's notification is built from is taken here, under the lock that
	// removed the failed rules, with the release of the sessions' mappings of them: once the lock is
	// released, a modification of a session could map its media to other rules, and the failure of the
	// ones it had would no longer be found to report.
	var reports []appSessionReport
	if afEventsNotification.GetEvNotifs() != nil {
		reports = appSessionReports(smPolicy, ruleIdsOf(failRules), successRuleIDs)
	}
	// The response is marshalled by the HTTP layer after this returns, so it cannot be the stored
	// decision itself. Snapshot taken while the lock is still held, then released — the
	// notifications below send to application functions over the network.
	answered := snapshotForNotification(smPolicyDecision)
	if recordChangedRules == nil {
		leaveOutAwaitedRules(smPolicy, answered)
		if !failed {
			askedRuleIDs = smPolicy.AwaitUndelivered(answered)
		}
		smPolicy.LeaveOutRefusedData(answered)
	}
	requestAllocationReports(answered, askedRuleIDs)
	unlockPolicy()

	sendSmPolicyRelatedAppSessionNotification(reports, afEventsNotification, request.GetAccuUsageReports())

	if rejected != nil {
		return nil, rejected
	}
	if errCause != "" {
		problemDetail := util.GetProblemDetail(errCause, util.ERROR_TRIGGER_EVENT)
		logger.SMpolicyLog.Warnln(errCause)
		return nil, problemDetail
	}
	logger.SMpolicyLog.Debugf("SMPolicy smPolicyID[%s] Update", smPolicyID)
	// message.SendHttpResponseMessage(httpChannel, nil, http.StatusOK, *smPolicyDecision)
	return answered, nil
}

// leaveOutAwaitedRules takes out of answered, a copy of the decision, the PCC rules with an outcome the SMF has yet
// to report, and the data only they refer to. The SMF has been given them, and can hold them behind a procedure
// in progress: repeated in an answer, a modification it goes on to refuse would be tried again. A decision is a
// change to the policy in force, so what it leaves out stays as it is (TS 29.512, clause 4.2.6.1). The caller
// holds PolicyMu.
func leaveOutAwaitedRules(smPolicy *pcfContext.UeSmPolicyData, answered *models.SmPolicyDecision) {
	rules := answered.GetPccRules()
	awaited := make(map[string]*models.PccRule)
	for id, rule := range rules {
		if smPolicy.AwaitsPccRuleOutcome(id) {
			awaited[id] = rule
			delete(rules, id)
		}
	}
	for _, rule := range awaited {
		leaveOutUnreferenced(answered.GetQosDecs(), rule, rules, (*models.PccRule).GetRefQosData)
		leaveOutUnreferenced(answered.GetTraffContDecs(), rule, rules, (*models.PccRule).GetRefTcData)
		leaveOutUnreferenced(answered.GetChgDecs(), rule, rules, (*models.PccRule).GetRefChgData)
		leaveOutUnreferenced(answered.GetUmDecs(), rule, rules, (*models.PccRule).GetRefUmData)
	}
}

// leaveOutUnreferenced deletes from decs what rule refers to and none of rules does.
func leaveOutUnreferenced[T any](decs map[string]*T, rule *models.PccRule, rules map[string]*models.PccRule,
	refs func(*models.PccRule) []string,
) {
	for _, id := range refs(rule) {
		if !slices.ContainsFunc(slices.Collect(maps.Values(rules)), func(other *models.PccRule) bool {
			return slices.Contains(refs(other), id)
		}) {
			delete(decs, id)
		}
	}
}

// sendSmPolicyRelatedAppSessionNotification tells the application functions of the SM policy's application
// sessions about the events of an SMF report they subscribed to (TS 29.514, clause 4.2.5), each from its report
// (see appSessionReports). The sends are blocking POSTs: the caller has released PolicyMu before calling this,
// as it must.
func sendSmPolicyRelatedAppSessionNotification(reports []appSessionReport, notification models.EventsNotification,
	usageReports []models.AccuUsageReport,
) {
	for _, view := range reports {
		if len(view.events) == 0 {
			continue
		}
		sessionNotif := models.EventsNotification{}
		for _, notif := range notification.GetEvNotifs() {
			if _, found := view.events[notif.GetEvent()]; !found {
				continue
			}
			switch notif.GetEvent() {
			case models.AFEVENTPCF_ACCESS_TYPE_CHANGE:
				if accessType, ok := notification.GetAccessTypeOk(); ok {
					sessionNotif.SetAccessType(*accessType)
				}
				if ratType, ok := notification.GetRatTypeOk(); ok {
					sessionNotif.SetRatType(*ratType)
				}
			case models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION:
				if len(view.failedFlows) == 0 {
					continue
				}
				sessionNotif.SetFailedResourcAllocReports(append(sessionNotif.GetFailedResourcAllocReports(),
					models.ResourcesAllocationInfo{
						McResourcStatus: models.MEDIACOMPONENTRESOURCESSTATUS_INACTIVE.Ptr(),
						Flows:           view.failedFlows,
					}))
			case models.AFEVENTPCF_PLMN_CHG:
				if plmnID, ok := notification.GetPlmnIdOk(); ok {
					sessionNotif.SetPlmnId(*plmnID)
				}
			case models.AFEVENTPCF_QOS_NOTIF:
				// the reports of the SMF that are about a rule of this session, with only its rules: a report
				// can be about the rules of other sessions too, which are not this AF's to know
				for _, report := range notification.GetQncReports() {
					if own := ownRuleIds(report.GetRefPccRuleIds(), view.hasRule); len(own) > 0 {
						report.SetRefPccRuleIds(own) // report is a copy; own a slice of its own
						sessionNotif.SetQncReports(append(sessionNotif.GetQncReports(), report))
					}
				}
				if !sessionNotif.HasQncReports() {
					continue
				}
			case models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION:
				if len(view.successFlows) == 0 {
					continue
				}
				notif.SetFlows(append(notif.GetFlows(), view.successFlows...))
			case models.AFEVENTPCF_USAGE_REPORT:
				usage, found := usageOfSession(usageReports, view.usageMonitoringIds)
				if !found {
					continue
				}
				sessionNotif.SetUsgRep(usage)
			default:
				continue
			}
			sessionNotif.SetEvNotifs(append(sessionNotif.GetEvNotifs(), notif))
		}
		if sessionNotif.GetEvNotifs() != nil {
			sendAppSessionEventNotificationTo(view.appSessionID, view.eventURI, sessionNotif)
		}
	}
}

// appSessionReport is what an application session's notification of an SMF report is built from, copied
// under PolicyMu.
type appSessionReport struct {
	appSessionID string
	events       map[models.AfEventPcf]models.AfNotifMethod
	eventURI     string
	// the media flows of the session that the rules of the report carry
	failedFlows, successFlows []models.Flows
	// the PCC rules of the session, after those the SMF failed to install are released
	rules map[string]bool
	// the usage monitoring data the rules of the session refer to
	usageMonitoringIds []string
}

func (r appSessionReport) hasRule(pccRuleID string) bool { return r.rules[pccRuleID] }

// appSessionReports are what the notifications of an SMF report to the application sessions of the SM policy
// are built from, one for each session (see appSessionReportView). The caller holds PolicyMu, the lock it removed
// the rules the SMF failed to install under, and sends the notifications once it has released it.
func appSessionReports(smPolicy *pcfContext.UeSmPolicyData, failedRuleIDs, successRuleIDs []string) []appSessionReport {
	var reports []appSessionReport
	for _, appSessionID := range slices.Sorted(slices.Values(smPolicy.AppSessionIds())) {
		val, exist := pcfContext.PCF_Self().AppSessionPool.Load(appSessionID)
		if !exist {
			continue
		}
		appSession, ok := val.(*pcfContext.AppSessionData)
		if !ok {
			continue
		}
		reports = append(reports, appSessionReportView(smPolicy, appSession, failedRuleIDs, successRuleIDs))
	}
	return reports
}

// appSessionReportView copies what the notification of an SMF report to appSession is built from, and releases
// the session's mappings of the rules the SMF failed to install, whose rules the caller has already removed: the
// session no longer has them, whether or not it subscribed to the failure. A rule the SMF only failed to modify
// is still there, and keeps its mappings. The caller holds PolicyMu.
//
// It goes by RelatedPccRuleIds, which maps each media component or sub component to its rule. Several sub
// components of a media component share one rule, and the reverse map, PccRuleIdMapToCompId, keeps only one
// of them for it: a report built from it would leave the others out, and a release by it would leave them
// pointing at a rule that is gone.
func appSessionReportView(smPolicy *pcfContext.UeSmPolicyData, appSession *pcfContext.AppSessionData,
	failedRuleIDs, successRuleIDs []string,
) appSessionReport {
	view := appSessionReport{
		appSessionID: appSession.AppSessionId,
		events:       maps.Clone(appSession.Events),
		eventURI:     appSession.EventUri,
		failedFlows:  mediaFlowsOfRules(failedRuleIDs, appSession.RelatedPccRuleIds),
		successFlows: mediaFlowsOfRules(successRuleIDs, appSession.RelatedPccRuleIds),
	}
	pccRules := smPolicy.PolicyDecision.GetPccRules()
	for key, pccRuleID := range appSession.RelatedPccRuleIds {
		if _, kept := pccRules[pccRuleID]; !kept && slices.Contains(failedRuleIDs, pccRuleID) {
			delete(appSession.RelatedPccRuleIds, key)
			delete(appSession.PccRuleIdMapToCompId, pccRuleID)
		}
	}
	view.rules = make(map[string]bool, len(appSession.RelatedPccRuleIds))
	for _, pccRuleID := range appSession.RelatedPccRuleIds {
		if view.rules[pccRuleID] {
			continue // a rule several sub components share
		}
		view.rules[pccRuleID] = true
		if pccRule, exist := pccRules[pccRuleID]; exist && len(pccRule.GetRefUmData()) > 0 {
			view.usageMonitoringIds = append(view.usageMonitoringIds, pccRule.GetRefUmData()[0])
		}
	}
	return view
}

// ownRuleIds are the PCC rules of pccRuleIDs that hasRule says are the session's, in a new slice.
func ownRuleIds(pccRuleIDs []string, hasRule func(string) bool) []string {
	var own []string
	for _, pccRuleID := range pccRuleIDs {
		if hasRule(pccRuleID) {
			own = append(own, pccRuleID)
		}
	}
	return own
}

// ruleIdsOf are the PCC rules the reports are about.
func ruleIdsOf(reports []models.RuleReport) []string {
	var ids []string
	for _, report := range reports {
		ids = append(ids, report.GetPccRuleIds()...)
	}
	return ids
}

// mediaFlowsOfRules are the media flows of an application session that the PCC rules carry, by media
// component number, from the session's map of media components and sub components to rules: a rule installed
// for a media component as a whole ("compN") is a flow of that component, one installed for sub components
// ("compN-fNum", several of which can share one rule) adds their flow numbers. A rule the session installed
// for an application ("appID-...") is no media flow.
func mediaFlowsOfRules(pccRuleIDs []string, byComp map[string]string) []models.Flows {
	var comps []models.Flows
	subs := make(map[int32]models.Flows)
	for _, key := range slices.Sorted(maps.Keys(byComp)) {
		if !slices.Contains(pccRuleIDs, byComp[key]) {
			continue
		}
		compPart, fNumPart, hasSub := strings.Cut(key, "-")
		compN, err := strconv.ParseInt(compPart, 10, 32)
		if err != nil {
			continue // not a media component
		}
		if !hasSub {
			comps = append(comps, models.Flows{MedCompN: int32(compN)})
			continue
		}
		fNum, err := strconv.ParseInt(fNumPart, 10, 32)
		if err != nil {
			logger.SMpolicyLog.Errorf("flow number of %q: %+v", key, err)
			continue
		}
		flow := subs[int32(compN)]
		flow.SetMedCompN(int32(compN))
		flow.SetFNums(append(flow.GetFNums(), int32(fNum)))
		subs[int32(compN)] = flow
	}
	for _, compN := range slices.Sorted(maps.Keys(subs)) {
		flow := subs[compN]
		slices.Sort(flow.GetFNums())
		comps = append(comps, flow)
	}
	return comps
}

// usageOfSession is the usage of the first report about usage monitoring data the session's rules refer to.
func usageOfSession(usageReports []models.AccuUsageReport, usageMonitoringIds []string) (models.AccumulatedUsage, bool) {
	for _, report := range usageReports {
		if !slices.Contains(usageMonitoringIds, report.GetRefUmIds()) {
			continue
		}
		usage := models.AccumulatedUsage{}
		if report.HasTimeUsage() {
			usage.SetDuration(report.GetTimeUsage())
		}
		if report.HasVolUsage() {
			usage.SetTotalVolume(report.GetVolUsage())
		}
		if report.HasVolUsageUplink() {
			usage.SetUplinkVolume(report.GetVolUsageUplink())
		}
		if report.HasVolUsageDownlink() {
			usage.SetDownlinkVolume(report.GetVolUsageDownlink())
		}
		return usage, true
	}
	return models.AccumulatedUsage{}, false
}
