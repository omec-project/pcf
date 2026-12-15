// Copyright (c) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0
//

package consumer

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/omec-project/openapi/v2/Nnrf_NFDiscovery"
	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
)

const testNfInstanceID = "nf-instance"

func TestSendNfDiscoveryToNrf_DoesNotPanicOnNilResponse(t *testing.T) {
	originalStore := StoreApiSearchNFInstances
	defer func() { StoreApiSearchNFInstances = originalStore }()

	StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
		return nil, nil, errors.New("store search failed")
	}

	_, err := SendNfDiscoveryToNrf(context.Background(), "http://nrf", models.NFTYPE_UDR, models.NFTYPE_PCF, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{})
	if err == nil || err.Error() != "store search failed" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestSendNfDiscoveryToNrf_DoesNotStoreSubscriptionOnCreateFailure(t *testing.T) {
	originalStore := StoreApiSearchNFInstances
	originalCreate := CreateSubscription
	defer func() {
		StoreApiSearchNFInstances = originalStore
		CreateSubscription = originalCreate
		pcfContext.PCF_Self().NfStatusSubscriptions.Delete(testNfInstanceID)
	}()

	pcfContext.PCF_Self().NfStatusSubscriptions.Delete(testNfInstanceID)
	StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
		searchResult := models.NewSearchResultWithDefaults()
		searchResult.SetNfInstances([]models.NFProfileDiscovery{{NfInstanceId: testNfInstanceID}})
		return searchResult, nil, nil
	}
	CreateSubscription = func(string, models.SubscriptionData) (*models.SubscriptionData, *models.ProblemDetails, error) {
		return nil, nil, errors.New("create failed")
	}

	result, err := SendNfDiscoveryToNrf(context.Background(), "http://nrf", models.NFTYPE_UDR, models.NFTYPE_PCF, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil || len(result.GetNfInstances()) != 1 || result.GetNfInstances()[0].GetNfInstanceId() != testNfInstanceID {
		t.Fatalf("unexpected result: %+v", result)
	}
	if value, ok := pcfContext.PCF_Self().NfStatusSubscriptions.Load(testNfInstanceID); ok {
		t.Fatalf("expected no stored subscription, got %v", value)
	}
}

func TestSendNfDiscoveryToNrf_IgnoresSubscriptionProblemDetails(t *testing.T) {
	originalStore := StoreApiSearchNFInstances
	originalCreate := CreateSubscription
	defer func() {
		StoreApiSearchNFInstances = originalStore
		CreateSubscription = originalCreate
		pcfContext.PCF_Self().NfStatusSubscriptions.Delete(testNfInstanceID)
	}()

	problem := models.NewProblemDetails()
	problem.SetCause("SERVER_ERROR")
	StoreApiSearchNFInstances = func(*Nnrf_NFDiscovery.NFInstancesStoreAPIService, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest) (*models.SearchResult, *http.Response, error) {
		searchResult := models.NewSearchResultWithDefaults()
		searchResult.SetNfInstances([]models.NFProfileDiscovery{{NfInstanceId: testNfInstanceID}})
		return searchResult, nil, nil
	}
	CreateSubscription = func(string, models.SubscriptionData) (*models.SubscriptionData, *models.ProblemDetails, error) {
		return nil, problem, nil
	}

	result, err := SendNfDiscoveryToNrf(context.Background(), "http://nrf", models.NFTYPE_UDR, models.NFTYPE_PCF, Nnrf_NFDiscovery.ApiSearchNFInstancesRequest{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result == nil || len(result.GetNfInstances()) != 1 || result.GetNfInstances()[0].GetNfInstanceId() != testNfInstanceID {
		t.Fatalf("unexpected result: %+v", result)
	}
}
