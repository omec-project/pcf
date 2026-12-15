// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package producer

import (
	"context"
	"fmt"
	"net/http"

	"github.com/google/uuid"
	"github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/utils"
	"github.com/omec-project/pcf/consumer"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/pcf/util"
	"github.com/omec-project/util/httpwrapper"
)

func HandleGetBDTPolicyContextRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.BdtpolicyLog.Infoln("handle GetBDTPolicyContext")
	bdtPolicyID := request.Params["bdtPolicyId"]
	response, problemDetails := getBDTPolicyContextProcedure(bdtPolicyID)
	if response != nil {
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func getBDTPolicyContextProcedure(bdtPolicyID string) (
	response *models.BdtPolicy, problemDetails *models.ProblemDetails,
) {
	logger.BdtpolicyLog.Debugln("handle BDT Policy GET")
	// check bdtPolicyID from pcfUeContext
	if value, ok := pcfContext.PCF_Self().BdtPolicyPool.Load(bdtPolicyID); ok {
		bdtPolicy := value.(*models.BdtPolicy)
		return bdtPolicy, nil
	} else {
		// not found
		problemDetail := utils.ProblemDetailsContextNotFound("Cannot find bdtPolicyID related resource")
		logger.BdtpolicyLog.Warnln(problemDetail.GetDetail())
		return nil, problemDetail
	}
}

// HandleUpdateBDTPolicyContextProcedure Update an Individual BDT policy (choose policy data)
func HandleUpdateBDTPolicyContextProcedure(request *httpwrapper.Request) *httpwrapper.Response {
	logger.BdtpolicyLog.Infoln("handle UpdateBDTPolicyContext")
	requestDataType := request.Body.(models.BdtPolicyDataPatch)
	bdtPolicyID := request.Params["bdtPolicyId"]
	response, problemDetails := updateBDTPolicyContextProcedure(requestDataType, bdtPolicyID)
	if response != nil {
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusOK, nil, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	}
	problemDetails = utils.ProblemDetailsUnspecified()
	return httpwrapper.NewResponse(http.StatusForbidden, nil, problemDetails)
}

func updateBDTPolicyContextProcedure(request models.BdtPolicyDataPatch, bdtPolicyID string) (
	response *models.BdtPolicy, problemDetails *models.ProblemDetails,
) {
	logger.BdtpolicyLog.Infoln("handle BDTPolicyUpdate")
	// check bdtPolicyID from pcfUeContext
	pcfSelf := pcfContext.PCF_Self()

	var bdtPolicy *models.BdtPolicy
	if value, ok := pcfContext.PCF_Self().BdtPolicyPool.Load(bdtPolicyID); ok {
		bdtPolicy = value.(*models.BdtPolicy)
	} else {
		// not found
		problemDetail := utils.ProblemDetailsContextNotFound("Cannot find bdtPolicyID related resource")
		logger.BdtpolicyLog.Warnln(problemDetail.GetDetail())
		return nil, problemDetail
	}

	polData, _ := bdtPolicy.GetBdtPolDataOk()
	for _, policy := range polData.GetTransfPolicies() {
		if policy.GetTransPolicyId() == request.GetSelTransPolicyId() {
			polReq, _ := bdtPolicy.GetBdtReqDataOk()
			polData.SetSelTransPolicyId(request.GetSelTransPolicyId())
			bdtData := models.BdtData{
				AspId:       polReq.GetAspId(),
				TransPolicy: policy,
				BdtRefId:    new(polData.GetBdtRefId()),
			}
			if polReq.HasNwAreaInfo() {
				bdtData.SetNwAreaInfo(polReq.GetNwAreaInfo())
			}
			client := util.GetNudrClient(getDefaultUdrUri(pcfSelf))
			apiCreateIndividualBdtDataRequest := client.IndividualBdtDataDocumentAPI.CreateIndividualBdtData(context.Background(), bdtData.GetBdtRefId())
			apiCreateIndividualBdtDataRequest = apiCreateIndividualBdtDataRequest.BdtData(bdtData)
			_, rsp, err := client.IndividualBdtDataDocumentAPI.CreateIndividualBdtDataExecute(apiCreateIndividualBdtDataRequest)
			if err != nil {
				logger.BdtpolicyLog.Warnf("put BdtData error[%s]", err.Error())
			}
			if rsp != nil && rsp.Body != nil {
				defer func() {
					if rspCloseErr := rsp.Body.Close(); rspCloseErr != nil {
						logger.BdtpolicyLog.Errorf("PolicyDataBdtDataBdtReferenceIdPut response body cannot close: %+v", rspCloseErr)
					}
				}()
			}
			logger.BdtpolicyLog.Debugf("bdtPolicyID[%s] has Updated with SelTransPolicyId[%d]",
				bdtPolicyID, request.GetSelTransPolicyId())
			return bdtPolicy, nil
		}
	}
	problemDetail := utils.ProblemDetailsContextNotFound(
		fmt.Sprintf("Cannot find TransPolicyId[%d] in TransfPolicies with bdtPolicyID[%s]",
			request.GetSelTransPolicyId(), bdtPolicyID))
	logger.BdtpolicyLog.Warnln(problemDetail.GetDetail())
	return nil, problemDetail
}

// HandleCreateBDTPolicyContextRequest Create a new Individual BDT policy
func HandleCreateBDTPolicyContextRequest(request *httpwrapper.Request) *httpwrapper.Response {
	logger.BdtpolicyLog.Infoln("handle CreateBDTPolicyContext")
	requestMsg := request.Body.(models.BdtReqData)
	header, response, problemDetails := createBDTPolicyContextProcedure(&requestMsg)
	if response != nil {
		// status code is based on SPEC, and option headers
		return httpwrapper.NewResponse(http.StatusCreated, header, response)
	} else if problemDetails != nil {
		return httpwrapper.NewResponse(int(problemDetails.GetStatus()), nil, problemDetails)
	} else {
		return httpwrapper.NewResponse(http.StatusNotFound, nil, nil)
	}
}

func createBDTPolicyContextProcedure(request *models.BdtReqData) (
	header http.Header, response *models.BdtPolicy, problemDetails *models.ProblemDetails,
) {
	response = models.NewBdtPolicy()
	logger.BdtpolicyLog.Debugln("handle BDT Policy Create")

	pcfSelf := pcfContext.PCF_Self()
	udrUri := getDefaultUdrUri(pcfSelf)
	if udrUri == "" {
		// Can't find any UDR support this Ue
		problemDetails = utils.ProblemDetailsWithCause("UDR not found", http.StatusServiceUnavailable, "Cannot find any UDR that supports this PCF", utils.CauseUdrNotFound)
		logger.BdtpolicyLog.Warnln(problemDetails.GetDetail())
		return nil, nil, problemDetails
	}
	pcfSelf.SetDefaultUdrURI(udrUri)

	// Query BDT DATA array from UDR
	client := util.GetNudrClient(udrUri)
	apiReadBdtDataRequest := client.BdtDataStoreAPI.ReadBdtData(context.Background())
	bdtDatas, httpResponse, err := client.BdtDataStoreAPI.ReadBdtDataExecute(apiReadBdtDataRequest)
	if err != nil || httpResponse == nil || httpResponse.StatusCode != http.StatusOK {
		var detail string
		if err != nil {
			detail = err.Error()
		} else if httpResponse == nil {
			detail = "Query to UDR failed: no response"
		} else {
			detail = fmt.Sprintf("Query to UDR failed: unexpected status %s", httpResponse.Status)
		}
		problemDetails = utils.ProblemDetailsWithCause("UDR query failed", http.StatusServiceUnavailable, detail, utils.CauseUdrQueryFailed)
		logger.BdtpolicyLog.Warnln("query to UDR failed")
		return nil, nil, problemDetails
	}
	defer func() {
		if rspCloseErr := httpResponse.Body.Close(); rspCloseErr != nil {
			logger.BdtpolicyLog.Errorf("PolicyDataBdtDataGet response body cannot close: %+v", rspCloseErr)
		}
	}()
	// TODO: decide BDT Policy from other bdt policy data
	var reqCopy models.BdtReqData
	if err = util.DeepCopyViaJSON(*request, &reqCopy); err != nil {
		logger.BdtpolicyLog.Errorf("failed to copy BDT request data: %v", err)
		return nil, nil, utils.ProblemDetailsSystemFailure("failed to copy BDT request data")
	}
	response.SetBdtReqData(reqCopy)
	bdtData := models.NewBdtDataWithDefaults()
	var bdtPolicyData models.BdtPolicyData
	for _, data := range bdtDatas {
		// If ASP has exist, use its background data policy
		if request.GetAspId() == data.GetAspId() {
			bdtData = &data
			break
		}
	}
	// Only support one bdt policy, TODO: more policy for decision
	if bdtData != nil {
		// found
		// modify policy according to new request
		transPolicy, _ := bdtData.GetTransPolicyOk()
		transPolicy.SetRecTimeInt(request.GetDesTimeInt())
	} else {
		// use default bdt policy, TODO: decide bdt transfer data policy
		bdtData = models.NewBdtData(request.GetAspId(), getDefaultTransferPolicy(1, request.GetDesTimeInt()))
		bdtData.SetBdtRefId(uuid.New().String())
	}
	if request.HasNwAreaInfo() {
		bdtData.SetNwAreaInfo(request.GetNwAreaInfo())
	}
	transPolicy, _ := bdtData.GetTransPolicyOk()
	bdtPolicyData.SetSelTransPolicyId(transPolicy.GetTransPolicyId())
	// no support feature in subclause 5.8 of TS29554
	bdtPolicyData.SetBdtRefId(bdtData.GetBdtRefId())
	bdtPolicyData.SetTransfPolicies(append(bdtPolicyData.GetTransfPolicies(), bdtData.GetTransPolicy()))
	response.SetBdtPolData(bdtPolicyData)
	bdtPolicyID, err := pcfSelf.AllocBdtPolicyID()
	if err != nil {
		problemDetails = utils.ProblemDetailsWithCause("Allocation failed", http.StatusServiceUnavailable, "Allocate bdtPolicyID failed", utils.CauseAllocBdtPolicyIdFailed)
		logger.BdtpolicyLog.Warnln("allocate bdtPolicyID failed")
		return nil, nil, problemDetails
	}

	pcfSelf.BdtPolicyPool.Store(bdtPolicyID, response)

	var updateRsp *http.Response
	apiCreateIndividualBdtDataRequest := client.IndividualBdtDataDocumentAPI.CreateIndividualBdtData(context.Background(),
		bdtPolicyData.GetBdtRefId())
	apiCreateIndividualBdtDataRequest = apiCreateIndividualBdtDataRequest.BdtData(*bdtData)
	_, rsp, rspErr := client.IndividualBdtDataDocumentAPI.CreateIndividualBdtDataExecute(apiCreateIndividualBdtDataRequest)
	if rspErr != nil {
		logger.BdtpolicyLog.Warnf("UDR put BdtData error[%s]", rspErr.Error())
	} else {
		updateRsp = rsp
	}
	defer func() {
		if updateRsp != nil && updateRsp.Body != nil {
			if rspCloseErr := updateRsp.Body.Close(); rspCloseErr != nil {
				logger.BdtpolicyLog.Errorf("PolicyDataBdtDataBdtReferenceIdPut response body cannot close: %+v", rspCloseErr)
			}
		}
	}()

	locationHeader := util.GetResourceUri(models.SERVICENAME_NPCF_BDTPOLICYCONTROL, bdtPolicyID)
	header = http.Header{
		locationHeaderKey: {locationHeader},
	}
	logger.BdtpolicyLog.Debugf("BDT Policy Id[%s] Create", bdtPolicyID)
	return header, response, problemDetails
}

func getDefaultUdrUri(context *pcfContext.PCFContext) string {
	context.DefaultUdrURILock.RLock()
	defer context.DefaultUdrURILock.RUnlock()
	resp, err := consumer.SendSearchNFInstances(context.NrfUri, models.NFTYPE_UDR, models.NFTYPE_PCF, func(request Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) Nnrf_NFDiscovery.ApiSearchNFInstancesRequest {
		return request.ServiceNames([]models.ServiceName{models.SERVICENAME_NUDR_DR})
	})
	if err != nil {
		return ""
	}
	for _, nfProfile := range resp.GetNfInstances() {
		udruri := util.SearchNFServiceUri(nfProfile, models.SERVICENAME_NUDR_DR, models.NFSERVICESTATUS_REGISTERED)
		if udruri != "" {
			return udruri
		}
	}
	return ""
}

// get default background data transfer policy
func getDefaultTransferPolicy(transferPolicyId int32, timeWindow models.TimeWindow) models.TransferPolicy {
	return models.TransferPolicy{
		TransPolicyId: transferPolicyId,
		RecTimeInt:    timeWindow,
		RatingGroup:   1,
	}
}
