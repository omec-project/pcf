// Copyright (C) 2026 Intel Corporation
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/consumer"
	pcfContext "github.com/omec-project/pcf/context"
)

const (
	bdtOriginal = "bdt-original"
	bdtAccepted = "bdt-accepted"
	bdtRefused  = "bdt-refused"
	bdtSessID   = "BdtRefId-" + bdtOriginal
)

// bdtPolicy is the transfer policy the stand-in UDR has for a reference it knows: in its time window.
const bdtPolicy = `{"aspId":"asp-1","transPolicy":{"transPolicyId":1,"ratingGroup":1,` +
	`"recTimeInt":{"startTime":"2000-01-01T00:00:00Z","stopTime":"2999-01-01T00:00:00Z"}}}`

// fakeBdtUdr starts a stand-in UDR, found through NRF discovery, that has the transfer policies of
// bdtOriginal and bdtAccepted, and none for bdtRefused. It answers for bdtRefused only once release is
// closed, and tells arrived (if not nil) when it is asked for it, so that a test can hold a refused request
// in the middle of its UDR lookup.
func fakeBdtUdr(t *testing.T, arrived chan<- struct{}, release <-chan struct{}) {
	t.Helper()
	udr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch ref := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]; ref {
		case bdtOriginal, bdtAccepted:
			w.Header().Set("Content-Type", "application/json")
			if _, err := w.Write([]byte(bdtPolicy)); err != nil {
				t.Errorf("stand-in UDR: %v", err)
			}
		case bdtRefused:
			if arrived != nil {
				arrived <- struct{}{}
			}
			<-release
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(udr.Close)

	prev := consumer.SendSearchNFInstances
	consumer.SendSearchNFInstances = func(string, models.NFType, models.NFType, consumer.SearchNFInstancesRequestConfigurer,
	) (*models.SearchResult, error) {
		service := models.NewNFServiceWithDefaults()
		service.SetServiceName(models.SERVICENAME_NUDR_DR)
		service.SetNfServiceStatus(models.NFSERVICESTATUS_REGISTERED)
		service.SetApiPrefix(udr.URL)
		profile := models.NewNFProfileDiscoveryWithDefaults()
		profile.SetNfServices([]models.NFService{*service})
		result := models.NewSearchResultWithDefaults()
		result.SetNfInstances([]models.NFProfileDiscovery{*profile})
		return result, nil
	}
	t.Cleanup(func() { consumer.SendSearchNFInstances = prev })
}

// newBdtAppSession stores a background data transfer application session for bdtOriginal, which has no SM
// policy, as the create operation stores it.
// bdtRefIDOf returns the background data transfer reference ID of an application session's request data.
func bdtRefIDOf(appSessCtx *models.AppSessionContext) string {
	reqData, _ := appSessCtx.GetAscReqDataOk()
	return reqData.GetBdtRefId()
}

func newBdtAppSession(t *testing.T) *pcfContext.AppSessionData {
	t.Helper()
	reqData := models.NewAppSessionContextReqDataWithDefaults()
	reqData.SetBdtRefId(bdtOriginal)
	respData := models.NewAppSessionContextRespData()
	respData.SetServAuthInfo(models.SERVAUTHINFO_TP_NOT_KNOWN)
	appSessCtx := models.NewAppSessionContextWithDefaults()
	appSessCtx.SetAscReqData(*reqData)
	appSessCtx.SetAscRespData(*respData)
	session := &pcfContext.AppSessionData{AppSessionId: bdtSessID, AppSessionContext: appSessCtx}
	pool := &pcfContext.PCF_Self().AppSessionPool
	pool.Store(bdtSessID, session)
	t.Cleanup(func() { pool.Delete(bdtSessID) })
	return session
}

func bdtUpdate(ref string) models.AppSessionContextUpdateData {
	update := models.NewAppSessionContextUpdateDataWithDefaults()
	update.SetBdtRefId(ref)
	return *update
}

// A refused modification of a background data transfer session leaves it as it was.
func TestModBdtAppSessionRefusedKeepsTheSession(t *testing.T) {
	release := make(chan struct{})
	close(release)
	fakeBdtUdr(t, nil, release)
	session := newBdtAppSession(t)

	if problem, _ := ModAppSessionContextProcedure(bdtSessID, bdtUpdate(bdtRefused)); problem == nil {
		t.Fatal("a reference the UDR does not know was accepted")
	}
	if got := bdtRefIDOf(session.AppSessionContext); got != bdtOriginal {
		t.Errorf("bdtRefId %q after the refused modification, want %q", got, bdtOriginal)
	}
}

// A modification that waits for the UDR and is then refused does not undo one accepted in the meantime: the
// session keeps the accepted reference, with the response data it was accepted with. It used to set the
// reference before asking the UDR, without a lock, and put the original back when the UDR refused it.
func TestModBdtAppSessionRefusedDoesNotUndoAConcurrentOne(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	fakeBdtUdr(t, arrived, release)
	session := newBdtAppSession(t)

	var refused sync.WaitGroup
	refused.Go(func() {
		if problem, _ := ModAppSessionContextProcedure(bdtSessID, bdtUpdate(bdtRefused)); problem == nil {
			t.Error("a reference the UDR does not know was accepted")
		}
	})
	<-arrived // the refused modification is waiting for the UDR
	problem, response := ModAppSessionContextProcedure(bdtSessID, bdtUpdate(bdtAccepted))
	close(release)
	refused.Wait()

	if problem != nil {
		t.Fatalf("the modification the UDR accepts was refused: %+v", problem)
	}
	if got := bdtRefIDOf(response); got != bdtAccepted {
		t.Errorf("answered with bdtRefId %q, want %q", got, bdtAccepted)
	}
	_, stored := GetAppSessionContextProcedure(bdtSessID)
	if got := bdtRefIDOf(stored); got != bdtAccepted {
		t.Errorf("the session has bdtRefId %q after the refused modification, want the accepted %q", got, bdtAccepted)
	}
	respData, _ := stored.GetAscRespDataOk()
	if got := respData.GetServAuthInfo(); got != models.SERVAUTHINFO_TP_NOT_KNOWN {
		t.Errorf("servAuthInfo %q, want the accepted modification's %q", got, models.SERVAUTHINFO_TP_NOT_KNOWN)
	}
	if session.AppSessionContext == stored {
		t.Error("GET answered with the stored context rather than a copy")
	}
}

// A background data transfer session has no SM policy; deleting it removes it, with no SMF to tell.
func TestDeleteBdtAppSession(t *testing.T) {
	newBdtAppSession(t)
	if problem := DeleteAppSessionContextProcedure(bdtSessID, nil); problem != nil {
		t.Fatalf("delete: %+v", problem)
	}
	if _, ok := pcfContext.PCF_Self().AppSessionPool.Load(bdtSessID); ok {
		t.Error("the session is still stored")
	}
}
