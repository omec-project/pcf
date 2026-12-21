// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package polling_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/factory"
	"github.com/omec-project/pcf/polling"
	"github.com/omec-project/pcf/producer"
)

// An edit to one rule of a slice reaches an established session as a change to that rule alone: the
// others arrive under the keys, and referring to the data, the session already has. A rule dropped is
// withdrawn under the key it was given. The policy is built, the session recomputed and the
// notification sent as in production.
func TestARuleEditedInASliceChangesNoOtherRuleOfAnEstablishedSession(t *testing.T) {
	received := make(chan models.SmPolicyDecision, 1)
	smf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var notification models.SmPolicyNotification
		if err := json.NewDecoder(r.Body).Decode(&notification); err != nil {
			t.Errorf("decoding the notification: %v", err)
		}
		received <- notification.GetSmPolicyDecision()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(smf.Close)

	originalConfig, originalRules := factory.PcfConfig, polling.GetImsiSessionRules
	factory.PcfConfig = factory.Config{Configuration: &factory.Configuration{PolicyNotificationRate: 1000}}
	polling.GetImsiSessionRules = func(string, string, *models.Arp) (map[string]*models.SessionRule, error) {
		return nil, errors.New("none configured")
	}
	t.Cleanup(func() {
		polling.UpdatePccPolicy(nil)
		factory.PcfConfig, polling.GetImsiSessionRules = originalConfig, originalRules
	})

	const supi = "imsi-208930100007488"
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(8)
	policyContext := models.NewSmPolicyContextDataWithDefaults()
	policyContext.SetSupi(supi)
	policyContext.SetDnn("internet")
	policyContext.SetSliceInfo(models.Snssai{Sst: 1})
	policyContext.SetNotificationUri(smf.URL)
	policyContext.SetSubsSessAmbr(*models.NewAmbr("50 Mbps", "50 Mbps"))
	policyContext.SetSubsDefQos(*models.NewSubscribedDefaultQos(9, *arp))
	session := &pcfContext.UeSmPolicyData{
		PolicyContext:  policyContext,
		PolicyDecision: models.NewSmPolicyDecision(),
		AppSessions:    map[string]bool{},
	}
	pcfContext.PCF_Self().UePool.Store(supi, &pcfContext.UeContext{
		Supi: supi, SmPolicyData: map[string]*pcfContext.UeSmPolicyData{supi + "-1": session},
	})
	t.Cleanup(func() { pcfContext.PCF_Self().UePool.Delete(supi) })

	rule := func(name string, precedence int32, flow string) nfConfigApi.PccRule {
		return nfConfigApi.PccRule{
			RuleId: name, Precedence: precedence,
			Qos: nfConfigApi.PccQos{FiveQi: 9, Arp: nfConfigApi.Arp{
				PriorityLevel: 8,
				PreemptCap:    nfConfigApi.PREEMPTCAP_NOT_PREEMPT,
				PreemptVuln:   nfConfigApi.PREEMPTVULN_PREEMPTABLE,
			}},
			Flows: []nfConfigApi.PccFlow{{
				Description: flow, Direction: nfConfigApi.DIRECTION_BIDIRECTIONAL, Status: nfConfigApi.STATUS_ENABLED,
			}},
		}
	}
	notifiedOf := func(rules ...nfConfigApi.PccRule) models.SmPolicyDecision {
		t.Helper()
		before := session.PolicyDecisionPointer()
		polling.UpdatePccPolicy([]nfConfigApi.PolicyControl{{Snssai: nfConfigApi.Snssai{Sst: 1}, PccRules: rules}})
		producer.NotifyEstablishedSessions()
		var decision models.SmPolicyDecision
		for deadline, told := time.Now().Add(5*time.Second), false; !told; {
			select {
			case decision = <-received:
				told = true
			case <-time.After(50 * time.Millisecond):
				if time.Now().After(deadline) {
					t.Fatal("the SMF was not notified")
				}
				// Left out if the fan-out before it had not finished, as a change is in production.
				producer.NotifyEstablishedSessions()
			}
		}
		// The decision is stored once the SMF has answered, and the next edit is compared with it.
		for deadline := time.Now().Add(5 * time.Second); session.PolicyDecisionPointer() == before; {
			if time.Now().After(deadline) {
				t.Fatal("the notified decision was not stored")
			}
			time.Sleep(time.Millisecond)
		}
		return decision
	}

	voice := rule("voice", 10, "permit out udp from 10.0.0.1 5060 to assigned")
	web := rule("web", 20, "permit out tcp from 10.0.0.2 80 to assigned")
	before := notifiedOf(voice, web)
	after := notifiedOf(rule("added", 5, "permit out udp from 10.0.0.3 53 to assigned"), voice, web)

	if len(before.GetPccRules()) != 2 || len(after.GetPccRules()) != 3 {
		t.Fatalf("the notifications have %d and %d rules, want 2 and 3",
			len(before.GetPccRules()), len(after.GetPccRules()))
	}
	if len(before.GetQosDecs()) != 2 || len(before.GetTraffContDecs()) != 2 {
		t.Fatalf("the first notification has QoS data for %d rules and traffic-control data for %d, want 2 and 2",
			len(before.GetQosDecs()), len(before.GetTraffContDecs()))
	}
	for key, was := range before.GetPccRules() {
		if key != was.GetPccRuleId() {
			t.Errorf("a rule is keyed %q, want its pccRuleId %q", key, was.GetPccRuleId())
		}
		if is := after.GetPccRules()[key]; !reflect.DeepEqual(was, is) {
			t.Errorf("rule %s changed with the rule added:\nwas %+v\n is %+v", key, was, is)
		}
	}
	for id, was := range before.GetQosDecs() {
		if is := after.GetQosDecs()[id]; !reflect.DeepEqual(was, is) {
			t.Errorf("QoS data %s changed with the rule added:\nwas %+v\n is %+v", id, was, is)
		}
	}
	for id, was := range before.GetTraffContDecs() {
		if is := after.GetTraffContDecs()[id]; !reflect.DeepEqual(was, is) {
			t.Errorf("traffic-control data %s changed with the rule added:\nwas %+v\n is %+v", id, was, is)
		}
	}

	dropped := notifiedOf(rule("added", 5, "permit out udp from 10.0.0.3 53 to assigned"), web)
	for key, was := range after.GetPccRules() {
		is, sent := dropped.GetPccRules()[key]
		if !sent {
			t.Errorf("rule %s is absent from the notification of the rule dropped", key)
		}
		if was.GetPrecedence() != voice.GetPrecedence() {
			if !reflect.DeepEqual(was, is) {
				t.Errorf("rule %s changed with the rule dropped:\nwas %+v\n is %+v", key, was, is)
			}
			continue
		}
		qos, qosSent := dropped.GetQosDecs()[was.GetRefQosData()[0]]
		tc, tcSent := dropped.GetTraffContDecs()[was.GetRefTcData()[0]]
		if is != nil || !qosSent || qos != nil || !tcSent || tc != nil {
			t.Errorf("the dropped rule %s is sent as %+v, QoS data %+v (sent %t), traffic-control data %+v (sent %t), want each NULL",
				key, is, qos, qosSent, tc, tcSent)
		}
	}

	// As when a first rule is configured on a slice that had only the default one: it is left in force.
	everything := rule("default", 255, "permit out ip from any to assigned")
	var id string
	withDefault := notifiedOf(everything)
	for key, r := range withDefault.GetPccRules() {
		if r != nil {
			id = key
		}
	}
	// Nor does a rule added later get its number, which would be a change to the default rule, and to
	// withdraw that rule would then be to withdraw the default one.
	for i, rules := range [][]nfConfigApi.PccRule{{voice}, {voice, web}, {voice}} {
		sent := notifiedOf(rules...)
		if is, was := sent.GetPccRules()[id], withDefault.GetPccRules()[id]; id == "" || !reflect.DeepEqual(is, was) {
			t.Errorf("edit %d: the default rule %q is sent as %+v, want it as it was, %+v", i, id, is, was)
		}
		if is, was := sent.GetQosDecs()[id], withDefault.GetQosDecs()[id]; !reflect.DeepEqual(is, was) {
			t.Errorf("edit %d: the default rule's QoS data is sent as %+v, want it as it was, %+v", i, is, was)
		}
	}
}
