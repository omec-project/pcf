// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"context"
	"fmt"
	"net/http"
	"reflect"
	"slices"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/pcf/consumer"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/httpwrapper"
)

const locationHeaderKey = "Location"

func HandleDeletePoliciesPolAssoId(request *httpwrapper.Request) *httpwrapper.Response {
	logger.AMpolicyLog.Infoln("handle AM Policy Association Delete")

	polAssoId := request.Params["polAssoId"]

	problemDetails := DeletePoliciesPolAssoIdProcedure(polAssoId)
	if problemDetails == nil {
		return httpwrapper.NewResponse(http.StatusNoContent, nil, nil)
	} else {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
}

func DeletePoliciesPolAssoIdProcedure(polAssoId string) *models.ProblemDetails {
	ue := pcfContext.PCF_Self().PCFUeFindByPolicyId(polAssoId)
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found  in PCF", util.CONTEXT_NOT_FOUND)
		return problemDetails
	}
	delete(ue.AMPolicyData, polAssoId)
	return nil
}

// HandleGetPoliciesPolAssoId PoliciesPolAssoIdGet -
func HandleGetPoliciesPolAssoId(request *httpwrapper.Request) *httpwrapper.Response {
	logger.AMpolicyLog.Infoln("handle AM Policy Association Get")

	polAssoId := request.Params["polAssoId"]

	response, problemDetails := GetPoliciesPolAssoIdProcedure(polAssoId)
	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func GetPoliciesPolAssoIdProcedure(polAssoId string) (*models.PolicyAssociation, *models.ProblemDetails) {
	ue := pcfContext.PCF_Self().PCFUeFindByPolicyId(polAssoId)
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found  in PCF", util.CONTEXT_NOT_FOUND)
		return nil, problemDetails
	}
	amPolicyData := ue.AMPolicyData[polAssoId]
	rsp := models.PolicyAssociation{
		SuppFeat: amPolicyData.SuppFeat,
	}
	if amPolicyData.Rfsp != 0 {
		rsp.SetRfsp(amPolicyData.Rfsp)
	}
	if amPolicyData.ServAreaRes != nil {
		rsp.SetServAreaRes(*amPolicyData.ServAreaRes)
	}
	if amPolicyData.Triggers != nil {
		rsp.SetTriggers(amPolicyData.Triggers)
		if slices.Contains(amPolicyData.Triggers, models.REQUESTTRIGGER_PRA_CH) {
			rsp.SetPras(amPolicyData.Pras)
		}
	}
	return &rsp, nil
}

func HandleUpdatePostPoliciesPolAssoId(request *httpwrapper.Request) *httpwrapper.Response {
	logger.AMpolicyLog.Infoln("handle AM Policy Association Update")

	polAssoId := request.Params["polAssoId"]
	policyAssociationUpdateRequest := request.Body.(models.PolicyAssociationUpdateRequest)

	response, problemDetails := UpdatePostPoliciesPolAssoIdProcedure(polAssoId, policyAssociationUpdateRequest)
	if response != nil {
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func UpdatePostPoliciesPolAssoIdProcedure(polAssoId string,
	policyAssociationUpdateRequest models.PolicyAssociationUpdateRequest,
) (*models.PolicyUpdate, *models.ProblemDetails) {
	ue := pcfContext.PCF_Self().PCFUeFindByPolicyId(polAssoId)
	if ue == nil || ue.AMPolicyData[polAssoId] == nil {
		problemDetails := util.GetProblemDetail("polAssoId not found  in PCF", util.CONTEXT_NOT_FOUND)
		return nil, problemDetails
	}

	amPolicyData := ue.AMPolicyData[polAssoId]
	var response models.PolicyUpdate
	if policyAssociationUpdateRequest.GetNotificationUri() != "" {
		amPolicyData.NotificationUri = policyAssociationUpdateRequest.GetNotificationUri()
	}
	if policyAssociationUpdateRequest.HasAltNotifIpv4Addrs() {
		amPolicyData.AltNotifIpv4Addrs = policyAssociationUpdateRequest.GetAltNotifIpv4Addrs()
	}
	if policyAssociationUpdateRequest.HasAltNotifIpv6Addrs() {
		amPolicyData.AltNotifIpv6Addrs = policyAssociationUpdateRequest.GetAltNotifIpv6Addrs()
	}
	for _, trigger := range policyAssociationUpdateRequest.GetTriggers() {
		// TODO: Modify the value according to policies
		switch trigger {
		case models.REQUESTTRIGGER_LOC_CH:
			// TODO: report to AF subscriber
			if !policyAssociationUpdateRequest.HasUserLoc() {
				problemDetail := util.GetProblemDetail("UserLoc are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AMpolicyLog.Warnln(
					"UserLoc doesn't exist in Policy Association Requset Update while Triggers include LOC_CH")
				return nil, problemDetail
			}
			amPolicyData.UserLoc, _ = policyAssociationUpdateRequest.GetUserLocOk()
			logger.AMpolicyLog.Infof("Ue[%s] UserLocation %+v", ue.Supi, amPolicyData.UserLoc)
		case models.REQUESTTRIGGER_PRA_CH:
			if !policyAssociationUpdateRequest.HasPraStatuses() {
				problemDetail := util.GetProblemDetail("PraStatuses are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AMpolicyLog.Warnln("PraStatuses doesn't exist in Policy Association",
					"Requset Update while Triggers include PRA_CH")
				return nil, problemDetail
			}
			for praId, praInfo := range policyAssociationUpdateRequest.GetPraStatuses() {
				// TODO: report to AF subscriber
				logger.AMpolicyLog.Infof("Policy Association Presence Id[%s] change state to %s", praId, praInfo.GetPresenceState())
			}
		case models.REQUESTTRIGGER_SERV_AREA_CH:
			if !policyAssociationUpdateRequest.HasServAreaRes() {
				problemDetail := util.GetProblemDetail("ServAreaRes are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AMpolicyLog.Warnln("ServAreaRes doesn't exist in Policy Association",
					"Requset Update while Triggers include SERV_AREA_CH")
				return nil, problemDetail
			} else {
				amPolicyData.ServAreaRes, _ = policyAssociationUpdateRequest.GetServAreaResOk()
				response.SetServAreaRes(policyAssociationUpdateRequest.GetServAreaRes())
			}
		case models.REQUESTTRIGGER_RFSP_CH:
			if policyAssociationUpdateRequest.GetRfsp() == 0 {
				problemDetail := util.GetProblemDetail("Rfsp are nli", util.ERROR_REQUEST_PARAMETERS)
				logger.AMpolicyLog.Warnln("Rfsp doesn't exist in Policy Association Requset Update while Triggers include RFSP_CH")
				return nil, problemDetail
			} else {
				amPolicyData.Rfsp = policyAssociationUpdateRequest.GetRfsp()
				response.SetRfsp(policyAssociationUpdateRequest.GetRfsp())
			}
		}
	}
	// TODO: handle TraceReq
	// TODO: Change Request Trigger Policies if needed
	response.SetTriggers(amPolicyData.Triggers)
	// TODO: Change Policies if needed
	// rsp.Pras
	return &response, nil
}

// HandlePostPolicies Create AM Policy
func HandlePostPolicies(request *httpwrapper.Request) *httpwrapper.Response {
	logger.AMpolicyLog.Debugln("handle AM Policy Create Request")

	polAssoId := request.Params["polAssoId"]
	policyAssociationRequest := request.Body.(models.PolicyAssociationRequest)

	response, locationHeader, problemDetails := PostPoliciesProcedure(polAssoId, policyAssociationRequest)
	headers := http.Header{
		locationHeaderKey: {locationHeader},
	}
	if response != nil {
		return httpwrapper.NewResponse(http.StatusCreated, headers, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
}

func PostPoliciesProcedure(polAssoId string,
	policyAssociationRequest models.PolicyAssociationRequest,
) (*models.PolicyAssociation, string, *models.ProblemDetails) {
	var response models.PolicyAssociation
	pcfSelf := pcfContext.PCF_Self()
	var ue *pcfContext.UeContext
	if val, ok := pcfSelf.UePool.Load(policyAssociationRequest.GetSupi()); ok {
		ue = val.(*pcfContext.UeContext)
	}
	if ue == nil {
		if newUe, err := pcfSelf.NewPCFUe(policyAssociationRequest.GetSupi()); err != nil {
			// supi format dose not match "imsi-..."
			problemDetail := util.GetProblemDetail("Supi Format Error", util.ERROR_REQUEST_PARAMETERS)
			logger.AMpolicyLog.Errorln(err.Error())
			return nil, "", problemDetail
		} else {
			ue = newUe
		}
	}
	udrUri := getUdrUri(ue)
	if udrUri == "" {
		// Can't find any UDR support this Ue
		pcfSelf.UePool.Delete(ue.Supi)
		problemDetail := util.GetProblemDetail("Ue is not supported in PCF", util.USER_UNKNOWN)
		logger.AMpolicyLog.Errorf("Ue[%s] is not supported in PCF", ue.Supi)
		return nil, "", problemDetail
	}

	reqCopy := models.NewPolicyAssociationRequestWithDefaults()
	if err := util.DeepCopyViaJSON(policyAssociationRequest, reqCopy); err != nil {
		logger.AMpolicyLog.Errorf("failed to copy policy association request: %v", err)
		return nil, "", utils.ProblemDetailsSystemFailure("failed to copy policy association request")
	}
	response.SetRequest(*reqCopy)
	assolId := fmt.Sprintf("%s-%d", ue.Supi, ue.PolAssociationIDGenerator)
	amPolicy := ue.AMPolicyData[assolId]

	if amPolicy == nil || amPolicy.AmPolicyData == nil {
		client := util.GetNudrClient(udrUri)
		var response *http.Response
		apiReadAccessAndMobilityPolicyDataRequest := client.AccessAndMobilityPolicyDataDocumentAPI.ReadAccessAndMobilityPolicyData(context.Background(), ue.Supi)
		amData, response, err := client.AccessAndMobilityPolicyDataDocumentAPI.ReadAccessAndMobilityPolicyDataExecute(apiReadAccessAndMobilityPolicyDataRequest)
		if err != nil || response == nil || response.StatusCode != http.StatusOK {
			problemDetail := util.GetProblemDetail("Can't find UE AM Policy Data in UDR", util.USER_UNKNOWN)
			logger.AMpolicyLog.Errorf("Can't find UE[%s] AM Policy Data in UDR", ue.Supi)
			return nil, "", problemDetail
		}
		defer func() {
			if rspCloseErr := response.Body.Close(); rspCloseErr != nil {
				logger.AMpolicyLog.Errorf("PolicyDataUesUeIdAmDataGet response cannot close: %+v", rspCloseErr)
			}
		}()
		if amPolicy == nil {
			amPolicy = ue.NewUeAMPolicyData(assolId, policyAssociationRequest)
		}
		amPolicy.AmPolicyData = amData
	}

	// TODO: according to PCF Policy to determine ServAreaRes, Rfsp, SuppFeat
	// amPolicy.ServAreaRes =
	// amPolicy.Rfsp =
	var requestSuppFeat pcfContext.SupportedFeature
	if suppFeat, err := pcfContext.NewSupportedFeature(policyAssociationRequest.GetSuppFeat()); err != nil {
		logger.AMpolicyLog.Warnln(err)
	} else {
		requestSuppFeat = *suppFeat
	}
	reqSuppFeat := pcfSelf.PcfSuppFeats[models.SERVICENAME_NPCF_AM_POLICY_CONTROL]
	result, err := (&reqSuppFeat).NegotiateWith(&requestSuppFeat)
	if err != nil {
		problemDetail := util.GetProblemDetail("supported Feature in request is not compatible with PCF", util.ERROR_REQUEST_PARAMETERS)
		logger.AMpolicyLog.Warnf("supported Feature[%s] in request is not compatible with PCF", policyAssociationRequest.GetSuppFeat())
		return nil, "", problemDetail
	}
	amPolicy.SuppFeat = result.String()
	if amPolicy.Rfsp != 0 {
		response.SetRfsp(amPolicy.Rfsp)
	}
	response.SetSuppFeat(amPolicy.SuppFeat)
	// TODO: add Reports
	// rsp.Triggers
	// rsp.Pras
	ue.PolAssociationIDGenerator++
	// Create location header for update, delete, get
	locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_AM_POLICY_CONTROL, assolId)
	logger.AMpolicyLog.Debugf("AMPolicy association Id[%s] Create", assolId)

	// if consumer is AMF then subscribe this AMF Status
	if policyAssociationRequest.HasGuami() {
		// if policyAssociationRequest.Guami has been subscribed, then no need to subscribe again
		needSubscribe := true
		pcfSelf.AMFStatusSubsData.Range(func(key, value any) bool {
			data := value.(pcfContext.AMFStatusSubscriptionData)
			for _, guami := range data.GuamiList {
				if reflect.DeepEqual(guami, policyAssociationRequest.GetGuami()) {
					needSubscribe = false
					break
				}
			}
			// if no need to subscribe => stop iteration
			return needSubscribe
		})

		if needSubscribe {
			logger.AMpolicyLog.Debugf("subscribe AMF status change[GUAMI: %+v]", policyAssociationRequest.GetGuami())
			amfUri := consumer.SendNFInstancesAMF(pcfSelf.NrfUri, policyAssociationRequest.GetGuami(), models.SERVICENAME_NAMF_COMM)
			if amfUri != "" {
				problemDetails, err := consumer.AmfStatusChangeSubscribe(amfUri, []models.Guami{policyAssociationRequest.GetGuami()})
				if err != nil {
					logger.AMpolicyLog.Errorf("subscribe AMF status change error[%+v]", err)
				} else if problemDetails != nil {
					logger.AMpolicyLog.Errorf("subscribe AMF status change failed[%+v]", problemDetails)
				} else {
					*amPolicy.Guami = policyAssociationRequest.GetGuami()
				}
			}
		} else {
			logger.AMpolicyLog.Debugf("AMF status[GUAMI: %+v] has been subscribed", policyAssociationRequest.GetGuami())
		}
	}
	return &response, locationHeader, nil
}

// returns UDR Uri of Ue, caching it on the UeContext after first discovery
func getUdrUri(ue *pcfContext.UeContext) string {
	ue.UdrUriMu.RLock()
	uri := ue.UdrUri
	ue.UdrUriMu.RUnlock()
	if uri != "" {
		return uri
	}
	uri = consumer.SendNFInstancesUDR(pcfContext.PCF_Self().NrfUri, ue.Supi)
	if uri != "" {
		ue.UdrUriMu.Lock()
		if ue.UdrUri == "" {
			ue.UdrUri = uri
		}
		ue.UdrUriMu.Unlock()
	}
	return uri
}
