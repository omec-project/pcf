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
		stats.IncrementPcfSmPolicyStats("create", requestDataType.Dnn, "SUCCESS")
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	} else if problemDetails != nil {
		stats.IncrementPcfSmPolicyStats("create", requestDataType.Dnn, "FAILURE")
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		stats.IncrementPcfSmPolicyStats("create", requestDataType.Dnn, "FAILURE")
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
	if val, exist := pcfSelf.UePool.Load(request.Supi); exist {
		ue = val.(*pcfContext.UeContext)
	}

	if ue == nil {
		problemDetail := util.GetProblemDetail("Supi is not supported in PCF", util.USER_UNKNOWN)
		logger.SMpolicyLog.Warnf("Supi[%s] is not supported in PCF", request.Supi)
		return nil, nil, problemDetail
	}
	udrUri := getUdrUri(ue)
	if udrUri == "" {
		problemDetail := util.GetProblemDetail("Can't find corresponding UDR with UE", util.USER_UNKNOWN)
		logger.SMpolicyLog.Warnf("can not find corresponding UDR with UE[%s]", ue.Supi)
		return nil, nil, problemDetail
	}
	var smData *models.SmPolicyData
	smPolicyID := fmt.Sprintf("%s-%d", ue.Supi, request.PduSessionId)
	smPolicyData := lookupSmPolicy(ue, smPolicyID)
	if smPolicyData == nil || smPolicyData.SmPolicyData == nil {
		client := util.GetNudrClient(udrUri)
		var response *http.Response
		apiReadSessionManagementPolicyDataRequest := client.SessionManagementPolicyDataDocumentAPI.ReadSessionManagementPolicyData(context.Background(), ue.Supi)
		apiReadSessionManagementPolicyDataRequest = apiReadSessionManagementPolicyDataRequest.Snssai(request.SliceInfo)
		apiReadSessionManagementPolicyDataRequest = apiReadSessionManagementPolicyDataRequest.Dnn(request.Dnn)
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
	amPolicy := ue.FindAMPolicy(request.GetAccessType(), request.ServingNetwork)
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
		Sst: request.SliceInfo.GetSst(),
		Sd:  request.SliceInfo.Sd,
	}
	decision, problemDetail := buildSmPolicyDecision(ue.Supi, snssai, request.Dnn, request.SubsSessAmbr, request.SubsDefQos)
	if problemDetail != nil {
		return nil, nil, problemDetail
	}
	// TODO: See how UDR used
	dnnData := util.GetSMPolicyDnnData(*smData, request.SliceInfo, request.Dnn)
	if dnnData != nil {
		decision.Online = dnnData.Online
		decision.Offline = dnnData.Offline
		decision.Ipv4Index = dnnData.Ipv4Index
		decision.Ipv6Index = dnnData.Ipv6Index
		// Set Aggregate GBR if exist
		var remainGbrUL, remainGbrDL *float64
		if dnnData.GetGbrDl() != "" {
			var gbrDL float64
			gbrDL, err = pcfContext.ConvertBitRateToKbps(dnnData.GetGbrDl())
			if err != nil {
				logger.SMpolicyLog.Warnln(err.Error())
			} else {
				remainGbrDL = &gbrDL
				logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate DL GBR[%.2f Kbps]", request.Dnn, gbrDL)
			}
		}
		if dnnData.GetGbrUl() != "" {
			var gbrUL float64
			gbrUL, err = pcfContext.ConvertBitRateToKbps(dnnData.GetGbrUl())
			if err != nil {
				logger.SMpolicyLog.Warnln(err.Error())
			} else {
				remainGbrUL = &gbrUL
				logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate UL GBR[%.2f Kbps]", request.Dnn, gbrUL)
			}
		}
		// The session was published by NewUeSmPolicyData above, so the budget is set under PolicyMu.
		smPolicyData.SeedRemainGbr(remainGbrUL, remainGbrDL)
	} else {
		logger.SMpolicyLog.Warnf(
			"Policy Subscription Info: SMPolicyDnnData is null for dnn[%s] in UE[%s]", request.Dnn, ue.Supi)
		decision.Online = request.Online
		decision.Offline = request.Offline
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
	decision.QosFlowUsage = request.QosFlowUsage
	// TODO: Trigger about UMC, ADC, NetLoc,...
	decision.PolicyCtrlReqTriggers = slices.Clone(pcfContext.BaselinePolicyCtrlReqTriggers)

	smPolicyData.StorePolicyDecision(decision)
	// TODO: PCC rule, PraInfo ...
	locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_SMPOLICYCONTROL, smPolicyID)
	header = http.Header{
		locationHeaderKey: {locationHeader},
	}
	logger.SMpolicyLog.Debugf("SMPolicy PduSessionId[%d] Create", request.PduSessionId)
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
	sessionRules, err := polling.GetImsiSessionRules(dnn, imsi)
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
			logger.SMpolicyLog.Errorf("failed to copy session rule %s: %v", sessRule.SessRuleId, err)
			continue
		}
		(*decision.SessRules)[sessRule.SessRuleId] = &copiedRule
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

func buildDefaultSessionRule(key string, ambr *models.Ambr, qos *models.SubscribedDefaultQos) *models.SessionRule {
	authDefQos := models.NewAuthorizedDefaultQos()
	sessionRule := models.NewSessionRule(key)
	if ambr != nil && qos != nil {
		authDefQos.SetVar5qi(qos.GetVar5qi())
		authDefQos.SetArp(qos.GetArp())
		sessionRule.SetAuthDefQos(*authDefQos)
		sessionRule.SetAuthSessAmbr(*ambr)
	} else {
		arp := models.NewArpWithDefaults()
		arp.SetPriorityLevel(1)
		authDefQos.SetVar5qi(5)
		authDefQos.SetArp(*arp)
		sessionRule.SetAuthDefQos(*authDefQos)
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
		smPolicyDnn = getResponse.Context.Dnn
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
		logger.SMpolicyLog.Warnln(problemDetail.Detail)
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
		stats.IncrementPcfSmPolicyStats("get", response.Context.Dnn, "SUCCESS")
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
		logger.SMpolicyLog.Warnln(problemDetail.Detail)
		return nil, problemDetail
	}
	// A snapshot: this response is marshalled by the HTTP layer after this returns, and handing
	// back the stored decision would mean marshalling containers another goroutine may be writing.
	stored := smPolicyData.SnapshotPolicyDecision()
	if stored == nil {
		problemDetail := util.GetProblemDetail("no policy decision stored for smPolicyID", util.CONTEXT_NOT_FOUND)
		logger.SMpolicyLog.Warnln(problemDetail.Detail)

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
		smPolicyDnn = getResponse.Context.Dnn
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
		logger.SMpolicyLog.Warnln(problemDetail.Detail)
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

	// For App Session Notification
	afEventsNotification := models.EventsNotification{}
	for _, trigger := range request.RepPolicyCtrlReqTriggers {
		switch trigger {
		case models.POLICYCONTROLREQUESTTRIGGER_PLMN_CH: // PLMN Change
			if request.ServingNetwork == nil {
				errCause = "Serving Network is nil in Trigger PLMN_CH"
				break
			}
			smPolicyContext.ServingNetwork = request.ServingNetwork
			afEventsNotification.PlmnId = models.NewPlmnIdNid(request.ServingNetwork.GetMcc(), request.ServingNetwork.GetMnc())
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_PLMN_CHG,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)

			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE:
			// UE intiate resource modification to SMF (subsclause 4.2.4.17 in TS29512)
			req := request.UeInitResReq
			if req == nil {
				errCause = "UeInitResReq is nil in Trigger RES_MO_RE"
				break
			}
			switch req.RuleOp {
			case models.RULEOPERATION_CREATE_PCC_RULE:
				if req.ReqQos == nil || len(req.PackFiltInfo) < 1 {
					errCause = "Parameter Erroneous/Missing in Create Pcc Rule"
					break
				}
				// TODO: Packet Filters are covered by outstanding pcc rule
				id := smPolicy.PccRuleIdGenarator
				infos := util.ConvertPacketInfoToFlowInformation(req.PackFiltInfo)
				if infos == nil {
					errCause = "Failed to convert packet filter info"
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
				// TODO: ARP use real Data
				qosData := util.CreateQosData(id, req.ReqQos.Var5qi, 15)
				// TODO: Set MBR
				gbrDl, gbrUl, err := smPolicy.DecreaseRemainGBR(qosData.GetQosId(), req.ReqQos)
				if err != nil {
					problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED)
					logger.SMpolicyLog.Warnln(problemDetail.Detail)
					return nil, problemDetail
				}
				qosData.SetGbrDl(gbrDl)
				qosData.SetGbrUl(gbrUl)
				if qosData.GetGbrDl() != "" || qosData.GetGbrUl() != "" {
					remainUl, remainDl := smPolicy.RemainingGbrKbps()
					logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate decrease DL %s UL %s, then remain DL[%s] UL[%s]",
						smPolicyContext.Dnn, qosData.GetGbrDl(), qosData.GetGbrUl(), remainDl, remainUl)
				}
				util.SetPccRuleRelatedData(smPolicyDecision, pccRule, tcData, &qosData, nil, nil)
				// link Packet filters to PccRule
				for _, info := range infos {
					smPolicy.PackFiltMapToPccRuleId[info.GetPackFiltId()] = pccRule.PccRuleId
				}
				smPolicy.PccRuleIdGenarator++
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
					(req.RuleOp != models.RULEOPERATION_MODIFY_PCC_RULE_WITHOUT_MODIFY_PACKET_FILTERS &&
						len(req.PackFiltInfo) < 1) {
					errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
					break
				}
				if liveRule, exist := smPolicyDecision.PccRules[req.GetPccRuleId()]; exist {
					// Work on a copy and commit it only after all validation succeeded
					updatedRule := *liveRule
					rule := &updatedRule
					// Validate and convert packet filters before mutating any state
					infos := util.ConvertPacketInfoToFlowInformation(req.PackFiltInfo)
					if len(req.PackFiltInfo) > 0 && infos == nil {
						errCause = "Failed to convert packet filter info"
						break
					}
					// Modify Qos if included
					rule.Precedence = req.Precedence
					if req.HasReqQos() && len(rule.GetRefQosData()) != 0 {
						qosId := rule.GetRefQosData()[0]
						if qosData, exist := smPolicyDecision.GetQosDecs()[qosId]; exist {
							gbrDl, gbrUl, err := smPolicy.ReplaceGbrDebit(qosId, req.ReqQos)
							if err != nil {
								problemDetail := util.GetProblemDetail(err.Error(), util.ERROR_TRAFFIC_MAPPING_INFO_REJECTED)
								logger.SMpolicyLog.Warnln(problemDetail.Detail)
								return nil, problemDetail
							}
							qosData.Var5qi = new(req.ReqQos.GetVar5qi())
							qosData.SetGbrDl(gbrDl)
							qosData.SetGbrUl(gbrUl)
							if qosData.GetGbrDl() != "" || qosData.GetGbrUl() != "" {
								remainUl, remainDl := smPolicy.RemainingGbrKbps()
								logger.SMpolicyLog.Debugf("SM Policy Dnn[%s] Data Aggregate decrease DL %s UL %s, then remain DL[%s] UL[%s]",
									smPolicyContext.Dnn, qosData.GetGbrDl(), qosData.GetGbrUl(), remainDl, remainUl)
							}
							(*smPolicyDecision.QosDecs)[qosId] = qosData
						} else {
							errCause = "Parameter Erroneous/Missing in Modify Pcc Rule"
							break
						}
					}
					switch req.RuleOp {
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_ADD_PACKET_FILTERS:
						// Set PackFiltId
						for i := range infos {
							infos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
							smPolicy.PackFiltMapToPccRuleId[infos[i].GetPackFiltId()] = req.GetPccRuleId()
							smPolicy.PackFiltIdGenarator++
						}
						rule.FlowInfos = append(rule.FlowInfos, infos...)
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_REPLACE_PACKET_FILTERS:
						// Replace all Packet Filters
						for _, info := range rule.FlowInfos {
							delete(smPolicy.PackFiltMapToPccRuleId, info.GetPackFiltId())
						}
						// Set PackFiltId
						for i := range infos {
							infos[i].SetPackFiltId(util.GetPackFiltId(smPolicy.PackFiltIdGenarator))
							smPolicy.PackFiltMapToPccRuleId[infos[i].GetPackFiltId()] = req.GetPccRuleId()
							smPolicy.PackFiltIdGenarator++
						}
						rule.FlowInfos = infos
					case models.RULEOPERATION_MODIFY_PCC_RULE_AND_DELETE_PACKET_FILTERS:
						removeId := make(map[string]bool)
						for _, info := range infos {
							delete(smPolicy.PackFiltMapToPccRuleId, info.GetPackFiltId())
							removeId[info.GetPackFiltId()] = true
						}
						result := []models.FlowInformation{}
						for _, info := range rule.FlowInfos {
							if _, exist := removeId[info.GetPackFiltId()]; !exist {
								result = append(result, info)
							}
						}
						rule.FlowInfos = result
					}
					smPolicyDecision.PccRules[req.GetPccRuleId()] = rule
				} else {
					errCause = fmt.Sprintf("can not find the pccRuleId[%s] in Session[%d]", req.GetPccRuleId(), smPolicyContext.GetPduSessionId())
				}
			}

		case models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH: // UE Access Type Change (subsclause 4.2.4.8 in TS29512)
			if request.GetAccessType() == "" {
				errCause = "Access Type is empty in Trigger AC_TY_CH"
				break
			}
			// if request.AccessType == models.AccessType__3_GPP_ACCESS && smPolicyContext.Var3gppPsDataOffStatus {
			// TODO: Handle Data off Status
			// Block Session Service except for Exempt Serice which is described in TS22011, TS 23221
			// }
			smPolicyContext.AccessType = request.AccessType
			afEventsNotification.AccessType = request.AccessType
			if request.GetRatType() != "" {
				smPolicyContext.RatType = request.RatType
				afEventsNotification.RatType = request.RatType
			}
			afNotif := models.AfEventNotification{
				Event: models.AFEVENTPCF_ACCESS_TYPE_CHANGE,
			}
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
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
				smPolicyContext.Ipv4Address = request.Ipv4Address
			}
			if request.GetIpv6AddressPrefix() != "" {
				smPolicyContext.Ipv6AddressPrefix = request.Ipv6AddressPrefix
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
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
		case models.POLICYCONTROLREQUESTTRIGGER_APP_STA: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.POLICYCONTROLREQUESTTRIGGER_APP_STO: // ADC (subsclause 4.2.4.6, 5.8 in TS29512)
			// request.AppDetectionInfos
		case models.POLICYCONTROLREQUESTTRIGGER_AN_INFO: // NetLoc (subsclause 4.2.4.9, 5.8 in TS29512)
		case models.POLICYCONTROLREQUESTTRIGGER_CM_SES_FAIL: // Credit Management Session Failure
			// request.CreditManageStatus
		case models.POLICYCONTROLREQUESTTRIGGER_PS_DA_OFF:
			// 3GPP PS Data Off status changed (subsclause 4.2.4.8, 5.8 in TS29512) (always)
			if smPolicyContext.Var3gppPsDataOffStatus != request.Var3gppPsDataOffStatus {
				// TODO: Handle Data off Status
				// if request.Var3gppPsDataOffStatus {
				// Block Session Service except for Exempt Serice which is described in TS22011, TS 23221
				// } else {
				// UnBlock Session Service
				// }
				smPolicyContext.Var3gppPsDataOffStatus = request.Var3gppPsDataOffStatus
			}
		case models.POLICYCONTROLREQUESTTRIGGER_DEF_QOS_CH:
			// Default QoS Change (subsclause 4.2.4.5 in TS29512) (always)
			if request.SubsDefQos == nil {
				errCause = "SubsDefQos  is nil in Trigger DEF_QOS_CH"
				break
			}
			smPolicyContext.SubsDefQos = request.SubsDefQos
			sessRules := sessionRulesToUpdate(smPolicyDecision, smPolicyContext.GetPduSessionId())
			if len(sessRules) == 0 {
				errCause = "No session rule found in Trigger DEF_QOS_CH"
				break
			}
			for _, sessRule := range sessRules {
				if sessRule.AuthDefQos == nil {
					sessRule.AuthDefQos = models.NewAuthorizedDefaultQos()
				}
				authQos := sessRule.AuthDefQos
				authQos.SetVar5qi(request.SubsDefQos.GetVar5qi())
				authQos.SetArp(request.SubsDefQos.GetArp())
				if request.SubsDefQos.HasPriorityLevel() {
					authQos.SetPriorityLevel(request.SubsDefQos.GetPriorityLevel())
				} else {
					authQos.SetPriorityLevelNil()
				}
			}
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_SE_AMBR_CH: // Session Ambr Change (subsclause 4.2.4.4 in TS29512) (always)
			if request.SubsSessAmbr == nil {
				errCause = "SubsSessAmbr  is nil in Trigger SE_AMBR_CH"
				break
			}
			smPolicyContext.SubsSessAmbr = request.SubsSessAmbr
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
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
			afEventsNotification.QncReports = request.QncReports
		case models.POLICYCONTROLREQUESTTRIGGER_NO_CREDIT: // Out of Credit
		case models.POLICYCONTROLREQUESTTRIGGER_PRA_CH: // Presence Reporting (subsclause 4.2.6.5.6, 4.2.4.16, 5.8 in TS29512)
			// request.RepPraInfos
		case models.POLICYCONTROLREQUESTTRIGGER_SAREA_CH: // Change Of Service Area
			if request.UserLocationInfo == nil {
				errCause = "UserLocationInfo  is nil in Trigger SAREA_CH"
				break
			}
			smPolicyContext.UserLocationInfo = request.UserLocationInfo
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_SCNN_CH: // Change of Serving Network Function
			if request.ServNfId == nil {
				errCause = "ServNfId  is nil in Trigger SCNN_CH"
				break
			}
			smPolicyContext.ServNfId = request.ServNfId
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
			afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
		case models.POLICYCONTROLREQUESTTRIGGER_RAT_TY_CH: // Change of RatType
			if request.GetRatType() == "" {
				errCause = "RatType is empty in Trigger RAT_TY_CH"
				break
			}
			smPolicyContext.RatType = request.RatType
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		case models.POLICYCONTROLREQUESTTRIGGER_REF_QOS_IND_CH: // Change of reflective Qos Indication from UE
			smPolicyContext.RefQosIndication = request.RefQosIndication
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
			smPolicyContext.UeTimeZone = request.UeTimeZone
			logger.SMpolicyLog.Debugf("SM Policy Update(%s) Successfully", trigger)
		}
	}

	var successRules, failRules []models.RuleReport
	for _, rule := range request.RuleReports {
		if rule.RuleStatus == models.RULESTATUS_ACTIVE {
			successRules = append(successRules, rule)
		} else {
			failRules = append(failRules, rule)
			// release fail pccRules in SmPolicy
			for _, pccRuleID := range rule.PccRuleIds {
				if err := smPolicy.RemovePccRule(pccRuleID, nil); err != nil {
					logger.SMpolicyLog.Warnf(
						"SM Policy Notification about failed installing PccRule[%s]", err.Error())
				}
			}
		}
	}
	if len(failRules) > 0 {
		afNotif := models.AfEventNotification{
			Event: models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION,
		}
		afEventsNotification.EvNotifs = append(afEventsNotification.EvNotifs, afNotif)
	}
	// The response is marshalled by the HTTP layer after this returns, so it cannot be the stored
	// decision itself. Snapshot taken while the lock is still held, then released — the
	// notifications below send to application functions over the network, and
	// sendSmPolicyRelatedAppSessionNotification reads each session's rules under its own read
	// lock, which would block against this one.
	answered := snapshotForNotification(smPolicyDecision)
	unlockPolicy()

	if afEventsNotification.EvNotifs != nil {
		sendSmPolicyRelatedAppSessionNotification(
			smPolicy, afEventsNotification, request.AccuUsageReports, successRules, failRules)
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

func sendSmPolicyRelatedAppSessionNotification(smPolicy *pcfContext.UeSmPolicyData,
	notification models.EventsNotification, usageReports []models.AccuUsageReport,
	successRules, failRules []models.RuleReport,
) {
	for _, appSessionId := range smPolicy.AppSessionIds() {
		if val, exist := pcfContext.PCF_Self().AppSessionPool.Load(appSessionId); exist {
			appSession := val.(*pcfContext.AppSessionData)
			// Copied under the lock the subscription PUT, PATCH and DELETE write these fields
			// under, and released before anything is sent: a notification built from half of one
			// subscription and half of the next would go to the wrong callback or carry the wrong
			// events. Taken here, not by the caller, because that caller has released PolicyMu
			// before this runs and must have: the sends below are blocking POSTs.
			smPolicy.PolicyMu.RLock()
			events := maps.Clone(appSession.Events)
			eventURI := appSession.EventUri
			smPolicy.PolicyMu.RUnlock()
			if len(events) == 0 {
				continue
			}
			sessionNotif := models.EventsNotification{}
			for _, notif := range notification.EvNotifs {
				if _, found := events[notif.Event]; found {
					switch notif.Event {
					case models.AFEVENTPCF_ACCESS_TYPE_CHANGE:
						sessionNotif.AccessType = notification.AccessType
						sessionNotif.RatType = notification.RatType
					case models.AFEVENTPCF_FAILED_RESOURCES_ALLOCATION:
						failItem := models.ResourcesAllocationInfo{
							McResourcStatus: models.MEDIACOMPONENTRESOURCESSTATUS_INACTIVE.Ptr(),
						}
						flows := make(map[int32]models.Flows)
						for _, report := range failRules {
							for _, pccRuleId := range report.PccRuleIds {
								if key, exist := appSession.PccRuleIdMapToCompId[pccRuleId]; exist {
									items := strings.Split(key, "-")
									if items[0] != "appId" {
										compN, err := strconv.Atoi(items[0])
										if err != nil {
											logger.SMpolicyLog.Errorf("strconv Atoi error %+v", err)
										}
										compN32 := int32(compN)
										if len(items) == 1 {
											// Comp
											flow := models.Flows{
												MedCompN: compN32,
											}
											failItem.Flows = append(failItem.Flows, flow)
										} else if len(items) == 2 {
											// have subComp
											fNum, err := strconv.Atoi(items[1])
											if err != nil {
												logger.SMpolicyLog.Errorf("strconv Atoi error %+v", err)
											}
											fNum32 := int32(fNum)

											flow, exist := flows[compN32]
											if !exist {
												flow = models.Flows{
													MedCompN: compN32,
													FNums:    []int32{fNum32},
												}
											} else {
												flow.FNums = append(flow.FNums, fNum32)
											}
											flows[compN32] = flow
										}
									}
									// Release related resource
									delete(appSession.PccRuleIdMapToCompId, pccRuleId)
									delete(appSession.RelatedPccRuleIds, key)
								}
							}
						}
						for _, flow := range flows {
							failItem.Flows = append(failItem.Flows, flow)
						}
						if failItem.Flows != nil {
							sessionNotif.FailedResourcAllocReports = append(sessionNotif.FailedResourcAllocReports, failItem)
						} else {
							continue
						}
					case models.AFEVENTPCF_PLMN_CHG:
						sessionNotif.PlmnId = notification.PlmnId
					case models.AFEVENTPCF_QOS_NOTIF:
						for _, report := range sessionNotif.QncReports {
							for _, pccRuleId := range report.RefPccRuleIds {
								if _, exist := appSession.PccRuleIdMapToCompId[pccRuleId]; exist {
									sessionNotif.QncReports = append(sessionNotif.QncReports, report)
									break
								}
							}
						}
						if sessionNotif.QncReports == nil {
							continue
						}
					case models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION:
						// Subscription to resources allocation outcome
						if successRules == nil {
							continue
						}
						flows := make(map[int32]models.Flows)
						for _, report := range successRules {
							for _, pccRuleId := range report.PccRuleIds {
								if key, exist := appSession.PccRuleIdMapToCompId[pccRuleId]; exist {
									items := strings.Split(key, "-")
									if items[0] != "appId" {
										compN, err := strconv.Atoi(items[0])
										if err != nil {
											logger.SMpolicyLog.Errorf("strconv Atoi error %+v", err)
										}
										compN32 := int32(compN)
										if len(items) == 1 {
											// Comp
											flow := models.Flows{
												MedCompN: compN32,
											}
											notif.Flows = append(notif.Flows, flow)
										} else if len(items) == 2 {
											// have subComp
											fNum, err := strconv.Atoi(items[1])
											if err != nil {
												logger.SMpolicyLog.Errorf("strconv Atoi error %+v", err)
											}
											fNum32 := int32(fNum)
											flow, exist := flows[compN32]
											if !exist {
												flow = models.Flows{
													MedCompN: compN32,
													FNums:    []int32{fNum32},
												}
											} else {
												flow.FNums = append(flow.FNums, fNum32)
											}
											flows[compN32] = flow
										}
									}
								}
							}
						}
						for _, flow := range flows {
							notif.Flows = append(notif.Flows, flow)
						}
						if notif.Flows == nil {
							continue
						}
					case models.AFEVENTPCF_USAGE_REPORT:
						for _, report := range usageReports {
							for _, pccRuleId := range appSession.RelatedPccRuleIds {
								if pccRule, exist := appSession.SmPolicyData.PccRule(pccRuleId); exist {
									if pccRule.RefUmData != nil && pccRule.RefUmData[0] == report.GetRefUmIds() {
										accumulatedUsage := models.AccumulatedUsage{}
										if report.HasNextTimeUsage() {
											accumulatedUsage.SetDuration(report.GetTimeUsage())
										}
										if report.HasVolUsage() {
											accumulatedUsage.SetTotalVolume(report.GetVolUsage())
										}
										if report.HasVolUsageUplink() {
											accumulatedUsage.SetUplinkVolume(report.GetVolUsageUplink())
										}
										if report.HasVolUsageDownlink() {
											accumulatedUsage.SetDownlinkVolume(report.GetVolUsageDownlink())
										}
										sessionNotif.SetUsgRep(accumulatedUsage)
										break
									}
								}
							}
							if sessionNotif.UsgRep != nil {
								sessionNotif.EvNotifs = append(sessionNotif.EvNotifs, notif)
								break
							}
						}
						fallthrough
					default:
						continue
					}
					sessionNotif.EvNotifs = append(sessionNotif.EvNotifs, notif)
				}
			}
			if sessionNotif.EvNotifs != nil {
				sendAppSessionEventNotificationTo(appSession.AppSessionId, eventURI, sessionNotif)
			}
		}
	}
}
