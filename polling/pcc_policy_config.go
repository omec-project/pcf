// SPDX-FileCopyrightText: 2025 Canonical Ltd

// SPDX-License-Identifier: Apache-2.0
//

package polling

import (
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/openapi/v2/nfConfigApi"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/logger"
)

var (
	pccPolicies map[SnssaiKey]*PccPolicy
	// sliceNumbersInUse holds the number each slice's rules and flows have in pccPolicies, so that the
	// next update leaves them as they are.
	sliceNumbersInUse map[SnssaiKey]map[sliceEntry]int64
	configLock        sync.RWMutex
)

type PccPolicy struct {
	// PccRules is keyed by pccRuleId (TS 29.512 clause 4.2.6.2.1), not by the configured name.
	PccRules      map[string]*models.PccRule
	QosDecs       map[string]*models.QosData
	TraffContDecs map[string]*models.TrafficControlData
	// ChgDecs holds the charging data of the rules that carry some, keyed by charging id. It is nil
	// when no rule of the slice has charging data, so a decision built from it carries none.
	ChgDecs map[string]*models.ChargingData
}

// SnssaiKey is used to avoid using models.Snssai as map key directly due to pointer field issue
type SnssaiKey struct {
	Sst int32
	Sd  string
}

// Helper function to convert models.Snssai to SnssaiKey
func SnssaiToKey(s models.Snssai) SnssaiKey {
	return SnssaiKey{
		Sst: s.GetSst(),
		Sd:  s.GetSd(),
	}
}

func GetSlicePccPolicy(snssai models.Snssai) *PccPolicy {
	configLock.RLock()
	defer configLock.RUnlock()
	slicePccPolicyData, ok := pccPolicies[SnssaiToKey(snssai)]
	if ok {
		return slicePccPolicyData
	}
	return nil
}

func updatePccPolicy(policyControlConfig []nfConfigApi.PolicyControl) {
	configLock.Lock()
	defer configLock.Unlock()
	if len(policyControlConfig) == 0 {
		logger.PollConfigLog.Warnln("received empty Policy Control config. Clearing PCC Policy data")
		pccPolicies = make(map[SnssaiKey]*PccPolicy, 0)
		sliceNumbersInUse = nil
		return
	}
	numbers := make(map[SnssaiKey]*sliceNumbers)
	pccPolicies = make(map[SnssaiKey]*PccPolicy)
	for _, pc := range policyControlConfig {
		createPccPolicies(numbers, pc)
	}
	sliceNumbersInUse = make(map[SnssaiKey]map[sliceEntry]int64, len(numbers))
	for slice, given := range numbers {
		given.holdDefaultRules()
		sliceNumbersInUse[slice] = given.current
	}
	logger.PollConfigLog.Debugf("new PCC Policies: %+v", pccPolicies)
}

// createPccPolicies builds the policy of one slice of the configuration. numbers holds the numbering of
// each slice this update has come to.
var createPccPolicies = func(numbers map[SnssaiKey]*sliceNumbers, policyControlConfig nfConfigApi.PolicyControl) {
	if len(policyControlConfig.PccRules) == 0 {
		logger.PollConfigLog.Warnln("no PCC rules provided in PolicyControl config")
		return
	}
	snssai := models.Snssai{
		Sst: policyControlConfig.Snssai.GetSst(),
	}
	if sd, ok := policyControlConfig.Snssai.GetSdOk(); ok {
		snssai.SetSd(*sd)
	}
	slice := SnssaiToKey(snssai)
	if numbers[slice] == nil {
		numbers[slice] = newSliceNumbers(sliceNumbersInUse[slice])
	}
	pccPolicies[slice] = makePccPolicy(numbers[slice], snssai, policyControlConfig.PccRules)
}

func makePccPolicy(numbers *sliceNumbers, snssai models.Snssai, pccRules []nfConfigApi.PccRule) (pccPolicy *PccPolicy) {
	pccPolicy = &PccPolicy{
		TraffContDecs: make(map[string]*models.TrafficControlData),
		QosDecs:       make(map[string]*models.QosData),
		PccRules:      make(map[string]*models.PccRule),
	}
	for _, pccrule := range pccRules {
		id, ok := numbers.forRule(pccrule.GetRuleId())
		if !ok {
			logger.PollConfigLog.Errorf(
				"PCC rule %q in slice %s is left out: no number up to %d is free for it, and the SMF takes the number for the QFI",
				pccrule.GetRuleId(), describeSnssai(snssai), maxRuleNumber)
			continue
		}

		// The rule is known by its number from here on, in this PCF's log and the SMF's.
		logger.PollConfigLog.Infof("PCC rule %q in slice %s has the pccRuleId %d", pccrule.GetRuleId(), describeSnssai(snssai), id)

		flowInfos, traffContDecs := makeFlowInfosAndTrafficContDesc(numbers, pccrule)
		refTcData := make([]string, 0, len(traffContDecs))
		for _, tcData := range traffContDecs {
			refTcData = append(refTcData, tcData.GetTcId())
			pccPolicy.TraffContDecs[tcData.GetTcId()] = &tcData
		}

		warnIfGuaranteedRateIsUnenforceable(snssai, pccrule.GetRuleId(), pccrule.GetQos())
		qos := makeQosDesc(id, pccrule.GetQos())
		if hasDefaultQosFlow(flowInfos) {
			qos.SetDefQosFlowIndication(true)
		}
		pccPolicy.QosDecs[qos.GetQosId()] = &qos

		rule := models.NewPccRule(strconv.FormatInt(id, 10))
		if pccrule.GetPrecedence() != 0 {
			rule.SetPrecedence(pccrule.GetPrecedence())
		}
		rule.SetFlowInfos(flowInfos)
		rule.SetRefTcData(refTcData)
		rule.SetRefQosData([]string{qos.GetQosId()})
		if chg := makeChargingData(id, snssai, pccrule); chg != nil {
			if pccPolicy.ChgDecs == nil {
				pccPolicy.ChgDecs = make(map[string]*models.ChargingData)
			}
			pccPolicy.ChgDecs[chg.GetChgId()] = chg
			rule.SetRefChgData([]string{chg.GetChgId()})
		}
		pccPolicy.PccRules[rule.GetPccRuleId()] = rule
	}
	return pccPolicy
}

func hasDefaultQosFlow(flows []models.FlowInformation) bool {
	for _, flow := range flows {
		if isDefaultFlow(flow.GetFlowDescription()) {
			return true
		}
	}
	return false
}

// isDefaultFlow reports whether a flow of this description makes its rule carry the default flow.
func isDefaultFlow(description string) bool {
	return strings.HasSuffix(strings.TrimSpace(description), "any to assigned")
}

// warnIfGuaranteedRateIsUnenforceable reports a guaranteed rate configured against a standardised
// Non-GBR 5QI, which is a misconfiguration the operator gets no other signal about: the rate is
// carried, the session is established, and nothing guarantees anything.
//
// Warned rather than dropped. Refusing the rate would discard configuration on the strength of a
// 5QI the operator may be about to correct, and the SMF decides whether to put a GBR IE on the QER
// by whether the rates are present, so dropping it here would quietly change what the user plane
// is programmed with rather than only what is logged.
//
// Only the standardised Non-GBR values are worth warning about. A value outside table 5.7.4-1 is
// dynamically assigned and carries its own QoS characteristics, which is how a guarantee has to be
// expressed over a link that no standardised GBR 5QI fits.
//
// It takes the rule id rather than the generated QoS id because the point is to name the rule the
// operator wrote, in the identifier they wrote it under — and the slice with it, because a rule id
// is only unique within one, so two slices can each hold a "rule1" and only one of them be wrong.
func warnIfGuaranteedRateIsUnenforceable(snssai models.Snssai, ruleID string, pccQos nfConfigApi.PccQos) {
	if !pcfContext.IsStandardisedNonGbr5QI(pccQos.GetFiveQi()) {
		return
	}
	gbrUl, gbrDl := pccQos.GetGbrUl(), pccQos.GetGbrDl()
	if gbrUl == "" && gbrDl == "" {
		return
	}
	logger.PollConfigLog.Warnf(
		"PCC rule %q in slice %s configures a guaranteed bit rate (UL %q, DL %q) against 5QI %d, which TS 23.501 table 5.7.4-1 gives a Non-GBR resource type; the rate is carried as configured but nothing will guarantee it",
		ruleID, describeSnssai(snssai), gbrUl, gbrDl, pccQos.GetFiveQi())
}

// describeSnssai names a slice the way an operator configured it. The SD is optional in an
// S-NSSAI, so it is omitted rather than rendered empty when there is none.
func describeSnssai(snssai models.Snssai) string {
	if sd := snssai.GetSd(); sd != "" {
		return fmt.Sprintf("SST %d SD %s", snssai.GetSst(), sd)
	}
	return fmt.Sprintf("SST %d", snssai.GetSst())
}

func makeQosDesc(id int64, pccQos nfConfigApi.PccQos) models.QosData {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(pccQos.Arp.GetPriorityLevel())
	qos := models.NewQosData(strconv.FormatInt(id, 10))
	qos.SetArp(*arp)
	if pccQos.GetFiveQi() != 0 {
		qos.SetVar5qi(pccQos.GetFiveQi())
	}
	if MaxbrUl, ok := pccQos.GetMaxBrUlOk(); ok {
		qos.SetMaxbrUl(*MaxbrUl)
	}
	if MaxbrDl, ok := pccQos.GetMaxBrDlOk(); ok {
		qos.SetMaxbrDl(*MaxbrDl)
	}
	if GbrUl, ok := pccQos.GetGbrUlOk(); ok {
		qos.SetGbrUl(*GbrUl)
	}
	if GbrDl, ok := pccQos.GetGbrDlOk(); ok {
		qos.SetGbrDl(*GbrDl)
	}
	qosArp, _ := qos.GetArpOk()
	switch pccQos.Arp.GetPreemptCap() {
	case nfConfigApi.PREEMPTCAP_NOT_PREEMPT:
		qosArp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	case nfConfigApi.PREEMPTCAP_MAY_PREEMPT:
		qosArp.SetPreemptCap(models.PREEMPTIONCAPABILITY_MAY_PREEMPT)
	}
	switch pccQos.Arp.GetPreemptVuln() {
	case nfConfigApi.PREEMPTVULN_NOT_PREEMPTABLE:
		qosArp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_NOT_PREEMPTABLE)
	case nfConfigApi.PREEMPTVULN_PREEMPTABLE:
		qosArp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	}
	return *qos
}

// makeChargingData builds the charging data a PCC rule references, under the rule's own id as its
// QoS data is, or returns nil when the rule has none or has some that cannot be served.
//
// A flag left unset stays absent. TS 29.512 Table 5.6.2.11-1 NOTE 1 gives the absence of both
// flags its own meaning, that the PDU session's default charging method applies, so an unset flag
// must not become false.
//
// Two cases are not served, and the rule is installed without charging data, so the SMF charges
// its traffic as it charges traffic no rule names. WebConsole refuses both when a slice is posted;
// the PCF checks them as well because it must never send them:
//   - no rating group, or one that is not positive. The same table says ratingGroup "shall be
//     included when the ChargingData policy decision is initially provisioned".
//   - online and offline present with the same value, which NOTE 1 forbids.
func makeChargingData(id int64, snssai models.Snssai, pccRule nfConfigApi.PccRule) *models.ChargingData {
	cfg, ok := pccRule.GetChargingDataOk()
	if !ok {
		return nil
	}
	if cfg.GetRatingGroup() <= 0 {
		logger.PollConfigLog.Warnf(
			"PCC rule %q in slice %s has charging data without a positive rating group; the rule is installed without charging data",
			pccRule.GetRuleId(), describeSnssai(snssai))
		return nil
	}
	online, hasOnline := cfg.GetOnlineOk()
	offline, hasOffline := cfg.GetOfflineOk()
	if hasOnline && hasOffline && *online == *offline {
		logger.PollConfigLog.Warnf(
			"PCC rule %q in slice %s sets online and offline charging both to %t, which TS 29.512 forbids; the rule is installed without charging data",
			pccRule.GetRuleId(), describeSnssai(snssai), *online)
		return nil
	}

	chg := models.NewChargingData(strconv.FormatInt(id, 10))
	chg.SetRatingGroup(cfg.GetRatingGroup())
	if serviceID, ok := cfg.GetServiceIdOk(); ok {
		chg.SetServiceId(*serviceID)
	}
	if hasOnline {
		chg.SetOnline(*online)
	}
	if hasOffline {
		chg.SetOffline(*offline)
	}
	// The two enums list the same four values of TS 29.512 MeteringMethod, and the configuration's
	// decoder refuses any other.
	if method, ok := cfg.GetMeteringMethodOk(); ok {
		chg.SetMeteringMethod(models.MeteringMethod(*method))
	}
	return chg
}

func makeFlowInfosAndTrafficContDesc(numbers *sliceNumbers, pccRule nfConfigApi.PccRule) ([]models.FlowInformation, []models.TrafficControlData) {
	pccFlows := pccRule.GetFlows()
	parsedFlows := make([]models.FlowInformation, 0, len(pccFlows))
	parsedTrafficControl := make([]models.TrafficControlData, 0, len(pccFlows))

	// equalFlows counts the flows so far of each description and direction.
	type descriptionAndDirection struct {
		description string
		direction   models.FlowDirectionRm
	}
	equalFlows := make(map[descriptionAndDirection]int)

	for _, pccFlow := range pccFlows {
		var direction models.FlowDirectionRm
		switch pccFlow.GetDirection() {
		case nfConfigApi.DIRECTION_DOWNLINK:
			direction = models.FLOWDIRECTIONRM_DOWNLINK
		case nfConfigApi.DIRECTION_UPLINK:
			direction = models.FLOWDIRECTIONRM_UPLINK
		case nfConfigApi.DIRECTION_BIDIRECTIONAL:
			direction = models.FLOWDIRECTIONRM_BIDIRECTIONAL
		case nfConfigApi.DIRECTION_UNSPECIFIED:
			direction = models.FLOWDIRECTIONRM_UNSPECIFIED
		default:
			direction = models.FLOWDIRECTIONRM_UNSPECIFIED
		}

		same := descriptionAndDirection{pccFlow.GetDescription(), direction}
		equalFlows[same]++
		id := numbers.forFlow(pccRule.GetRuleId(), same.description, same.direction, equalFlows[same])

		flow := models.NewFlowInformation()
		flow.SetPackFiltId(strconv.FormatInt(id, 10))
		flow.SetFlowDescription(pccFlow.GetDescription())
		flow.SetFlowDirection(direction)
		parsedFlows = append(parsedFlows, *flow)

		var status models.FlowStatus
		switch pccFlow.GetStatus() {
		case nfConfigApi.STATUS_ENABLED:
			status = models.FLOWSTATUS_ENABLED
		case nfConfigApi.STATUS_DISABLED:
			status = models.FLOWSTATUS_DISABLED
		case nfConfigApi.STATUS_ENABLED_UPLINK:
			status = models.FLOWSTATUS_ENABLED_UPLINK
		case nfConfigApi.STATUS_ENABLED_DOWNLINK:
			status = models.FLOWSTATUS_ENABLED_DOWNLINK
		case nfConfigApi.STATUS_REMOVED:
			status = models.FLOWSTATUS_REMOVED
		}

		// traffic control info set based on flow at present
		tcData := models.NewTrafficControlData(strconv.FormatInt(id, 10))
		tcData.SetFlowStatus(status)
		parsedTrafficControl = append(parsedTrafficControl, *tcData)
	}
	return parsedFlows, parsedTrafficControl
}

func (p PccPolicy) String() string {
	var builder strings.Builder

	builder.WriteString("PccRules:\n")
	for name, rule := range p.PccRules {
		fmt.Fprintf(&builder, "  PccRule[%v]: RuleId: %v, Precedence: %v\n", name, rule.GetPccRuleId(), rule.GetPrecedence())
		for i, refQos := range rule.GetRefQosData() {
			fmt.Fprintf(&builder, "    RefQosData[%v]: %s\n", i, refQos)
		}
		for i, refTc := range rule.GetRefTcData() {
			fmt.Fprintf(&builder, "    RefTcData[%v]: %s\n", i, refTc)
		}
		for i, refChg := range rule.GetRefChgData() {
			fmt.Fprintf(&builder, "    RefChgData[%v]: %s\n", i, refChg)
		}
		for i, flow := range rule.GetFlowInfos() {
			fmt.Fprintf(&builder, "    FlowInfo[%v]: FlowDesc: %v, TrafficClass: %v, FlowDir: %v\n", i, flow.GetFlowDescription(), flow.GetTosTrafficClass(), flow.GetFlowDirection())
		}
	}

	builder.WriteString("QosDecs:\n")
	for name, qos := range p.QosDecs {
		fmt.Fprintf(&builder, "  QosDec[%v]: QosId: %v, 5Qi: %v, MaxbrUl: %v, MaxbrDl: %v, GbrDl: %v, GbrUl: %v, PriorityLevel: %v\n",
			name, qos.GetQosId(), qos.GetVar5qi(), qos.GetMaxbrUl(), qos.GetMaxbrDl(), qos.GetGbrDl(), qos.GetGbrUl(), qos.GetPriorityLevel())
		if arp, ok := qos.GetArpOk(); ok {
			fmt.Fprintf(&builder, "    Arp: PL: %v, PC: %v, PV: %v\n", arp.GetPriorityLevel(), arp.GetPreemptCap(), arp.GetPreemptVuln())
		}
	}

	builder.WriteString("TrafficControlDecs:\n")
	for name, tr := range p.TraffContDecs {
		fmt.Fprintf(&builder, "  TrafficDec[%v]: TcId: %v, FlowStatus: %v\n", name, tr.GetTcId(), tr.GetFlowStatus())
	}

	builder.WriteString("ChargingDecs:\n")
	for name, chg := range p.ChgDecs {
		fmt.Fprintf(&builder, "  ChargingDec[%v]: ChgId: %v, RatingGroup: %v, ServiceId: %v, Online: %v, Offline: %v, MeteringMethod: %v\n",
			name, chg.GetChgId(), chg.GetRatingGroup(), chg.GetServiceId(), formatOptionalBool(chg.GetOnlineOk()),
			formatOptionalBool(chg.GetOfflineOk()), chg.GetMeteringMethod())
	}

	return builder.String()
}

// formatOptionalBool shows an unset flag as unset rather than as false, which is a different
// charging decision.
func formatOptionalBool(v *bool, ok bool) string {
	if !ok {
		return "unset"
	}
	return strconv.FormatBool(*v)
}
