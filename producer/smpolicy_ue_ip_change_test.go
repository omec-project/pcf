// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
//
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"fmt"
	"sync"
	"testing"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
)

const (
	testCreateIpv4 = "192.168.139.17"
	testUpfIpv4    = "192.168.100.1"
	testIpv6Prefix = "2001:db8::/64"
)

// newSessionBoundTo builds a UE with one SM policy holding testCreateIpv4, the way the create path
// leaves it, and returns the UE and the policy id the SMF would address an update to.
func newSessionBoundTo(t *testing.T, supi string) (*pcfContext.UeContext, string) {
	t.Helper()
	return newSessionBoundToAddress(t, supi, testCreateIpv4)
}

// newSessionBoundToAddress is newSessionBoundTo with the session holding ipv4 instead.
func newSessionBoundToAddress(t *testing.T, supi, ipv4 string) (*pcfContext.UeContext, string) {
	t.Helper()
	self := pcfContext.PCF_Self()
	ue := &pcfContext.UeContext{
		Supi:         supi,
		SmPolicyData: make(map[string]*pcfContext.UeSmPolicyData),
	}
	self.UePool.Store(supi, ue)
	t.Cleanup(func() { self.UePool.Delete(supi) })

	smPolicyID := supi + "-10"
	ctx := models.SmPolicyContextData{
		Supi:         supi,
		PduSessionId: 10,
		Dnn:          testDnn,
		SliceInfo:    testSnssai,
		Ipv4Address:  new(ipv4),
	}
	policy := ue.NewUeSmPolicyData(smPolicyID, ctx, &models.SmPolicyData{})
	if policy == nil {
		t.Fatal("failed to build the SM policy fixture")
	}
	policy.PolicyDecision = &models.SmPolicyDecision{}
	return ue, smPolicyID
}

func ueIpChangeRequest(newIpv4, relIpv4 string) models.SmPolicyUpdateContextData {
	req := models.SmPolicyUpdateContextData{
		RepPolicyCtrlReqTriggers: []models.PolicyControlRequestTrigger{
			models.POLICYCONTROLREQUESTTRIGGER_UE_IP_CH,
		},
	}
	if newIpv4 != "" {
		req.SetIpv4Address(newIpv4)
	}
	if relIpv4 != "" {
		req.SetRelIpv4Address(relIpv4)
	}
	return req
}

// The point of the trigger: after it, an application function binds on the address the UE actually
// has. Asserted through SMPolicyFindByIdentifiersIpv4 rather than by reading the field back,
// because binding is what the address is for and the finder is what the AF path calls.
func TestUeIpChangeRebindsTheSessionToTheNewAddress(t *testing.T) {
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456700")

	if _, problem := updateSmPolicyContextProcedure(ueIpChangeRequest(testUpfIpv4, testCreateIpv4), smPolicyID); problem != nil {
		t.Fatalf("update refused: %+v", problem)
	}

	if got := ue.SMPolicyFindByIdentifiersIpv4(testUpfIpv4, &testSnssai, testDnn, ""); got == nil {
		t.Errorf("the session cannot be found by the address the UE now has (%s)", testUpfIpv4)
	}
	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &testSnssai, testDnn, ""); got != nil {
		t.Errorf("the session is still bound to the address the SMF gave back (%s)", testCreateIpv4)
	}
}

// A report that only releases an address. Before the comparison was fixed this did nothing at all:
// both sides are *string off a decoded body, so they are never the same pointer, and the session
// stayed bound to an address the SMF had already returned to its pool -- where it can be handed to
// a different subscriber, making the stale key valid for the wrong session.
func TestUeIpChangeReleaseClearsTheStoredAddress(t *testing.T) {
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456701")

	if _, problem := updateSmPolicyContextProcedure(ueIpChangeRequest("", testCreateIpv4), smPolicyID); problem != nil {
		t.Fatalf("update refused: %+v", problem)
	}

	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &testSnssai, testDnn, ""); got != nil {
		t.Errorf("the released address %s still binds to the session", testCreateIpv4)
	}
}

// Releasing an address the session does not hold must not clear the one it does.
func TestUeIpChangeReleaseOfAnotherAddressLeavesTheSessionBound(t *testing.T) {
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456702")

	if _, problem := updateSmPolicyContextProcedure(ueIpChangeRequest("", "10.0.0.9"), smPolicyID); problem != nil {
		t.Fatalf("update refused: %+v", problem)
	}

	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &testSnssai, testDnn, ""); got == nil {
		t.Errorf("releasing an unrelated address unbound the session from %s", testCreateIpv4)
	}
}

// The race the SMF's report makes reachable. An application function binding a session and the SMF
// reporting a new address are two HTTP handlers on two goroutines, and before this change they
// touched PolicyContext.Ipv4Address with no lock in common -- the finders hold SmPolicyDataMu, the
// update handler held no lock the finders take.
//
// The loop matters as much as the goroutines: the finder walks the map and compares, so the read
// has to be reached, not merely scheduled. Run this with -race.
func TestUeIpChangeDoesNotRaceSessionBinding(t *testing.T) {
	const iterations = 200
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456703")

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := range iterations {
			addr := testUpfIpv4
			if i%2 == 0 {
				addr = testCreateIpv4
			}
			if _, problem := updateSmPolicyContextProcedure(ueIpChangeRequest(addr, ""), smPolicyID); problem != nil {
				t.Errorf("update refused: %+v", problem)
				return
			}
		}
	}()

	go func() {
		defer wg.Done()
		for range iterations {
			ue.SMPolicyFindByIdentifiersIpv4(testUpfIpv4, &testSnssai, testDnn, "")
			ue.SMPolicyFindByIpv4(testCreateIpv4)
		}
	}()

	wg.Wait()
}

// The S-NSSAI guard in the finders, pinned on its own because it is a second and independent reason
// session binding failed: the stored slice is an Snssai and the caller's is an *Snssai, and
// reflect.DeepEqual is false for distinct types however they compare. An application function that
// named a slice — which is the ordinary case, TS 29.514 has it identify the session — could never
// bind, whatever address it supplied.
func TestSessionBindingMatchesOnTheSliceTheSessionWasCreatedWith(t *testing.T) {
	ue, _ := newSessionBoundTo(t, "imsi-001010123456704")

	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &testSnssai, testDnn, ""); got == nil {
		t.Error("a request naming the session's own slice did not bind")
	}
	// Still a filter, not a formality: a different slice must not match.
	other := models.Snssai{Sst: 2, Sd: new("040506")}
	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &other, testDnn, ""); got != nil {
		t.Error("a request naming a different slice bound anyway")
	}
	// And the DNN filter still applies alongside it.
	if got := ue.SMPolicyFindByIdentifiersIpv4(testCreateIpv4, &testSnssai, "other-dnn", ""); got != nil {
		t.Error("a request naming a different DNN bound anyway")
	}
}

// The SMF's own SM policy GET copies the whole stored context, which reads the UE address without
// naming it — so it races a UE_IP_CH report that writes it unless both hold PolicyMu. A reader
// that copies the struct is the kind a grep for the field names does not find, which is how this
// one was missed when the other readers were locked. Run with -race.
func TestSmPolicyGetDoesNotRaceUeIpChange(t *testing.T) {
	const iterations = 200
	_, smPolicyID := newSessionBoundTo(t, "imsi-001010123456705")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range iterations {
			addr := testUpfIpv4
			if i%2 == 0 {
				addr = testCreateIpv4
			}
			if _, problem := updateSmPolicyContextProcedure(ueIpChangeRequest(addr, ""), smPolicyID); problem != nil {
				t.Errorf("update refused: %+v", problem)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range iterations {
			if _, problem := getSmPolicyContextProcedure(smPolicyID); problem != nil {
				t.Errorf("get refused: %+v", problem)
				return
			}
		}
	}()
	wg.Wait()
}

// The IPv6 finder carried the same slice comparison as the IPv4 one — the caller's *Snssai against a
// value Snssai — and was fixed with it, but nothing exercised it: the earlier check reverted both
// sites together and watched only the IPv4 tests fail. This pins the IPv6 site on its own.
func TestSessionBindingByIpv6MatchesOnTheSliceTheSessionWasCreatedWith(t *testing.T) {
	ue, _ := newSessionBoundTo(t, "imsi-001010123456706")
	for _, p := range ue.SmPolicyData {
		p.PolicyContext.SetIpv6AddressPrefix(testIpv6Prefix)
	}

	if got := ue.SMPolicyFindByIdentifiersIpv6(testIpv6Prefix, &testSnssai, testDnn); got == nil {
		t.Error("a request naming the session's own slice did not bind by IPv6 prefix")
	}
	other := models.Snssai{Sst: 2, Sd: new("040506")}
	if got := ue.SMPolicyFindByIdentifiersIpv6(testIpv6Prefix, &other, testDnn); got != nil {
		t.Error("a request naming a different slice bound anyway by IPv6 prefix")
	}
}

// The IPv6 half of the UE_IP_CH arm: a new prefix is bound, and releasing it by value clears it.
// The release compared pointers before it compared values, in both families.
func TestUeIpChangeRebindsAndReleasesTheIpv6Prefix(t *testing.T) {
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456707")

	req := ueIpChangeRequest("", "")
	req.SetIpv6AddressPrefix(testIpv6Prefix)
	if _, problem := updateSmPolicyContextProcedure(req, smPolicyID); problem != nil {
		t.Fatalf("update refused: %+v", problem)
	}
	if got := ue.SMPolicyFindByIdentifiersIpv6(testIpv6Prefix, &testSnssai, testDnn); got == nil {
		t.Fatalf("the session cannot be found by the IPv6 prefix it was just given (%s)", testIpv6Prefix)
	}

	release := ueIpChangeRequest("", "")
	release.SetRelIpv6AddressPrefix(testIpv6Prefix)
	if _, problem := updateSmPolicyContextProcedure(release, smPolicyID); problem != nil {
		t.Fatalf("release refused: %+v", problem)
	}
	if got := ue.SMPolicyFindByIdentifiersIpv6(testIpv6Prefix, &testSnssai, testDnn); got != nil {
		t.Errorf("the released IPv6 prefix %s still binds to the session", testIpv6Prefix)
	}
}

// The same GET copy against a trigger that writes a field other than the address. The copy reads
// every field, so locking it for the address alone would leave it racing the access and RAT type an
// AC_TY_CH report writes. Run with -race.
func TestSmPolicyGetDoesNotRaceAccessTypeChange(t *testing.T) {
	const iterations = 200
	_, smPolicyID := newSessionBoundTo(t, "imsi-001010123456708")

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range iterations {
			ratType := models.RATTYPE_NR
			if i%2 == 0 {
				ratType = models.RATTYPE_EUTRA
			}
			req := models.SmPolicyUpdateContextData{
				RepPolicyCtrlReqTriggers: []models.PolicyControlRequestTrigger{
					models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH,
				},
				AccessType: new(models.ACCESSTYPE__3_GPP_ACCESS),
				RatType:    new(ratType),
			}
			if _, problem := updateSmPolicyContextProcedure(req, smPolicyID); problem != nil {
				t.Errorf("update refused: %+v", problem)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range iterations {
			if _, problem := getSmPolicyContextProcedure(smPolicyID); problem != nil {
				t.Errorf("get refused: %+v", problem)
				return
			}
		}
	}()
	wg.Wait()
}

// An application function that names only the UE address makes SessionBinding search every UE.
// The search kept going after a match: each UE it visited overwrote the result, so the answer was
// whichever UE the pool happened to visit last, and with more than one UE attached such a request
// bound to nothing most of the time. Every UE's address is asked for, so visiting the right UE
// last by chance cannot make this pass.
func TestSessionBindingByAddressFindsTheUeAmongSeveral(t *testing.T) {
	const ues = 16
	supiByAddress := make(map[string]string, ues)
	for i := range ues {
		supi := fmt.Sprintf("imsi-0010101234568%02d", i)
		address := fmt.Sprintf("10.45.0.%d", i+1)
		newSessionBoundToAddress(t, supi, address)
		supiByAddress[address] = supi
	}

	for address, supi := range supiByAddress {
		req := &models.AppSessionContextReqData{
			UeIpv4:    new(address),
			Dnn:       new(testDnn),
			SliceInfo: &testSnssai,
		}
		policy, err := pcfContext.PCF_Self().SessionBinding(req)
		if err != nil || policy == nil {
			t.Errorf("%s: no session bound (err %v)", address, err)
			continue
		}
		if got := policy.PolicyContext.GetSupi(); got != supi {
			t.Errorf("%s: bound %s's session, want %s's", address, got, supi)
		}
	}
}

// An application function that names a SUPI binds only to a session of that UE: every parameter
// the request provides has to match (TS 29.513 clause 6.2). The SUPI was looked up as a *string
// in a pool keyed by string, so it never matched, and the request fell through to the search of
// every UE by address, which bound it to whichever UE held that address.
func TestSessionBindingBindsOnlyToTheUeTheSupiNames(t *testing.T) {
	const (
		holder    = "imsi-001010123456850" // holds the address the request names
		named     = "imsi-001010123456851" // the UE the request names, at another address
		unknown   = "imsi-001010123456852" // no UE
		address   = "10.45.1.1"
		elsewhere = "10.45.1.2"
	)
	newSessionBoundToAddress(t, holder, address)
	newSessionBoundToAddress(t, named, elsewhere)
	bind := func(supi, ipv4 string) (*pcfContext.UeSmPolicyData, error) {
		return pcfContext.PCF_Self().SessionBinding(&models.AppSessionContextReqData{
			Supi:      new(supi),
			UeIpv4:    new(ipv4),
			Dnn:       new(testDnn),
			SliceInfo: &testSnssai,
		})
	}

	if policy, err := bind(named, address); err == nil {
		t.Errorf("bound %s's session to a request naming %s", policy.PolicyContext.GetSupi(), named)
	}
	if policy, err := bind(unknown, address); err == nil {
		t.Errorf("bound %s's session to a request naming a SUPI the PCF does not know", policy.PolicyContext.GetSupi())
	}
	policy, err := bind(named, elsewhere)
	if err != nil || policy == nil {
		t.Fatalf("a request naming %s and its address did not bind (err %v)", named, err)
	}
	if got := policy.PolicyContext.GetSupi(); got != named {
		t.Errorf("bound %s's session, want %s's", got, named)
	}
}

// A request whose GPSI is not that of the UE does not bind to that UE's session, whether the UE was
// found by the SUPI the request names or, naming none, by its address: all the parameters provided
// have to match, the UE identity among them (TS 29.513 clause 6.2). A UE whose GPSI the PCF never
// learned is not ruled out by it.
func TestSessionBindingRejectsAConflictingGpsi(t *testing.T) {
	const (
		supi     = "imsi-001010123456854" // a UE whose GPSI the PCF has
		unknown  = "imsi-001010123456855" // a UE whose GPSI it does not have
		gpsi     = "msisdn-15550100"
		other    = "msisdn-15550101"
		address  = "10.45.2.1"
		address2 = "10.45.2.2"
	)
	ue, _ := newSessionBoundToAddress(t, supi, address)
	ue.Gpsi = gpsi
	newSessionBoundToAddress(t, unknown, address2)
	bind := func(supi, gpsi, ipv4 string) (*pcfContext.UeSmPolicyData, error) {
		req := &models.AppSessionContextReqData{UeIpv4: new(ipv4), Dnn: new(testDnn), SliceInfo: &testSnssai}
		if supi != "" {
			req.SetSupi(supi)
		}
		if gpsi != "" {
			req.SetGpsi(gpsi)
		}
		return pcfContext.PCF_Self().SessionBinding(req)
	}

	if policy, err := bind(supi, other, address); err == nil {
		t.Errorf("bound %s's session to a request naming its SUPI and another GPSI", policy.PolicyContext.GetSupi())
	}
	if policy, err := bind("", other, address); err == nil {
		t.Errorf("bound %s's session to a request naming only another GPSI", policy.PolicyContext.GetSupi())
	}
	for _, tc := range []struct{ supi, gpsi, ipv4, want string }{
		{supi, gpsi, address, supi},
		{"", gpsi, address, supi},
		{supi, "", address, supi},
		{unknown, other, address2, unknown},
		{"", other, address2, unknown},
	} {
		policy, err := bind(tc.supi, tc.gpsi, tc.ipv4)
		if err != nil || policy == nil {
			t.Errorf("SUPI %q GPSI %q address %s did not bind (err %v)", tc.supi, tc.gpsi, tc.ipv4, err)
			continue
		}
		if got := policy.PolicyContext.GetSupi(); got != tc.want {
			t.Errorf("SUPI %q GPSI %q address %s bound %s's session, want %s's", tc.supi, tc.gpsi, tc.ipv4, got, tc.want)
		}
	}
}

// The 3GPP PS Data Off status the SMF reports is stored by value, and a PS_DA_OFF report that does
// not carry it is refused and leaves the stored one: it is what the trigger is evaluated against
// later (TS 29.512 clause 4.2.4.8, NOTE 1). The status was compared and copied as a pointer, so such
// a report cleared it.
func TestPsDataOffReportKeepsTheStoredStatus(t *testing.T) {
	ue, smPolicyID := newSessionBoundTo(t, "imsi-001010123456853")
	stored := ue.SmPolicyData[smPolicyID].PolicyContext
	stored.SetVar3gppPsDataOffStatus(true)
	report := func(status *bool) *models.ProblemDetails {
		req := models.SmPolicyUpdateContextData{
			RepPolicyCtrlReqTriggers: []models.PolicyControlRequestTrigger{models.POLICYCONTROLREQUESTTRIGGER_PS_DA_OFF},
		}
		if status != nil {
			req.SetVar3gppPsDataOffStatus(*status)
		}
		_, problem := updateSmPolicyContextProcedure(req, smPolicyID)
		return problem
	}

	if problem := report(nil); problem == nil {
		t.Error("a PS_DA_OFF report without the status was accepted")
	}
	if !stored.HasVar3gppPsDataOffStatus() || !stored.GetVar3gppPsDataOffStatus() {
		t.Fatal("a PS_DA_OFF report without the status cleared the stored one")
	}
	if problem := report(new(false)); problem != nil {
		t.Fatalf("a PS_DA_OFF report was refused: %+v", problem)
	}
	if !stored.HasVar3gppPsDataOffStatus() || stored.GetVar3gppPsDataOffStatus() {
		t.Error("the reported status false was not stored")
	}
}
