// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package util

import (
	"fmt"
	"maps"
	"slices"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/logger"
)

var MediaTypeTo5qiMap = map[models.MediaType]int32{
	models.MEDIATYPE_AUDIO:       1,
	models.MEDIATYPE_VIDEO:       2,
	models.MEDIATYPE_APPLICATION: 2,
	models.MEDIATYPE_DATA:        9,
	models.MEDIATYPE_CONTROL:     9,
	models.MEDIATYPE_TEXT:        9,
	models.MEDIATYPE_MESSAGE:     9,
	models.MEDIATYPE_OTHER:       9,
}

// getPccRuleId returns the PCC Rule ID as a plain numeric string.
func getPccRuleId(id int32) string {
	return fmt.Sprintf("%d", id)
}

// getQosId returns the QoS ID as a plain numeric string.
func getQosId(id int32) string {
	return fmt.Sprintf("%d", id)
}

// getTcId returns the Traffic Control ID as a plain numeric string.
func getTcId(id int32) string {
	return fmt.Sprintf("%d", id)
}

// GetChgId returns the charging ID in the format "ChgId-<id>".
func GetChgId(id int32) string {
	return fmt.Sprintf("ChgId-%d", id)
}

// GetUmId returns the Usage Monitoring ID for sponsored connectivity.
// Format: "umId-<aspId>-<sponId>".
func GetUmId(aspId, sponId string) string {
	return fmt.Sprintf("umId-%s-%s", aspId, sponId)
}

// GetPackFiltId returns the Packet filter Id as a plain numeric string.
func GetPackFiltId(id int32) string {
	return fmt.Sprintf("%d", id)
}

// CreatePccRule creates a PCC rule with the supplied ID, precedence, flow information, and application ID.
func CreatePccRule(id, precedence int32, flowInfo []models.FlowInformation, appID string) *models.PccRule {
	rule := models.NewPccRule(getPccRuleId(id))
	rule.SetAppId(appID)
	rule.SetFlowInfos(flowInfo)
	rule.SetPrecedence(precedence)
	return rule
}

// DefaultArp returns the ARP the PCF applies when neither the subscription nor an existing
// session rule gives one: the lowest priority level, which may not pre-empt and may be
// pre-empted. TS 29.513 clause 7.3.3 leaves the ARP to operator policy, and table 7.3.3-2
// NOTE 1 reserves priority levels 1-8 for services authorized to receive prioritized treatment.
func DefaultArp() *models.Arp {
	arp := models.NewArpWithDefaults()
	arp.SetPriorityLevel(maxArpPriorityLevel)
	arp.SetPreemptCap(models.PREEMPTIONCAPABILITY_NOT_PREEMPT)
	arp.SetPreemptVuln(models.PREEMPTIONVULNERABILITY_PREEMPTABLE)
	return arp
}

// Bounds of ArpPriorityLevel, "within the range 1 to 15" (TS 29.571 clause 5.5.2).
const (
	minArpPriorityLevel = 1
	maxArpPriorityLevel = 15
)

// CopyArp returns a copy of arp that shares no memory with it, or nil when arp is nil. Every
// attribute of an ARP is mandatory (TS 29.571 clause 5.5.4.1), so one that is absent or not valid,
// such as a priority level outside 1 to 15 (TS 29.571 clause 5.5.2), is replaced by the one of
// DefaultArp and the copy can be sent.
func CopyArp(arp *models.Arp) *models.Arp {
	if arp == nil {
		return nil
	}
	cp := DefaultArp()
	if priority, ok := arp.GetPriorityLevelOk(); ok && priority != nil &&
		*priority >= minArpPriorityLevel && *priority <= maxArpPriorityLevel {
		cp.SetPriorityLevel(*priority)
	} else {
		logger.UtilLog.Warnf("ARP priority level absent or outside %d-%d, using %d",
			minArpPriorityLevel, maxArpPriorityLevel, cp.GetPriorityLevel())
	}
	if preemptCap := arp.GetPreemptCap(); preemptCap.IsValid() {
		cp.SetPreemptCap(preemptCap)
	} else {
		logger.UtilLog.Warnf("ARP pre-emption capability %q not valid, using %q", preemptCap, cp.GetPreemptCap())
	}
	if preemptVuln := arp.GetPreemptVuln(); preemptVuln.IsValid() {
		cp.SetPreemptVuln(preemptVuln)
	} else {
		logger.UtilLog.Warnf("ARP pre-emption vulnerability %q not valid, using %q", preemptVuln, cp.GetPreemptVuln())
	}
	return cp
}

// ArpWithPriority returns a copy of arp with its priority level replaced and its pre-emption
// capability and vulnerability kept, or nil when arp is nil. A priority outside 1 to 15
// (TS 29.571 clause 5.5.2) is not a priority level, and the copy keeps the one of arp.
func ArpWithPriority(arp *models.Arp, priority int32) *models.Arp {
	cp := CopyArp(arp)
	if cp == nil {
		return nil
	}
	if priority >= minArpPriorityLevel && priority <= maxArpPriorityLevel {
		cp.SetPriorityLevel(priority)
	} else {
		logger.UtilLog.Warnf("ARP priority level %d outside %d-%d, keeping %d",
			priority, minArpPriorityLevel, maxArpPriorityLevel, cp.GetPriorityLevel())
	}
	return cp
}

// CreateQosData creates the QoS data decision of a PCC rule with the given 5QI and a copy of arp,
// or DefaultArp when arp is nil.
func CreateQosData(id, var5qi int32, arp *models.Arp) models.QosData {
	if arp == nil {
		arp = DefaultArp()
	}
	qosData := models.NewQosData(getQosId(id))
	qosData.SetVar5qi(var5qi)
	qosData.SetArp(*CopyArp(arp))
	return *qosData
}

func CreateTcData(id int32, fullID string, flowStatus models.FlowStatus) *models.TrafficControlData {
	if flowStatus == "" {
		flowStatus = models.FLOWSTATUS_ENABLED
	}
	if fullID == "" {
		fullID = getTcId(id)
	}
	trafficControlData := models.NewTrafficControlData(fullID)
	trafficControlData.SetFlowStatus(flowStatus)
	return trafficControlData
}

func CreateUmData(umId string, thresh models.UsageThreshold) models.UsageMonitoringData {
	usageMonitoringData := models.NewUsageMonitoringData(umId)
	if thresh.HasTotalVolume() {
		usageMonitoringData.SetVolumeThreshold(thresh.GetTotalVolume())
	}
	if thresh.HasUplinkVolume() {
		usageMonitoringData.SetVolumeThresholdUplink(thresh.GetUplinkVolume())
	}
	if thresh.HasDownlinkVolume() {
		usageMonitoringData.SetVolumeThresholdDownlink(thresh.GetDownlinkVolume())
	}
	if thresh.HasDuration() {
		usageMonitoringData.SetTimeThreshold(thresh.GetDuration())
	}
	return *usageMonitoringData
}

// Convert Packet Filter information list to Flow Information List(Packet Filter Usage always true),
// EthDescription is Not Supported
func ConvertPacketInfoToFlowInformation(infos []models.PacketFilterInfo) (flowInfos []models.FlowInformation) {
	for _, info := range infos {
		flowDirection, err := models.NewFlowDirectionRmFromValue(string(info.GetFlowDirection()))
		if err != nil {
			logger.UtilLog.Warnf("unsupported flow direction %q, defaulting to UNSPECIFIED", info.GetFlowDirection())
			flowDirection = models.FLOWDIRECTIONRM_UNSPECIFIED.Ptr()
		}

		flowInfo := models.NewFlowInformation()
		flowInfo.SetFlowDescription(info.GetPackFiltCont())
		flowInfo.SetPackFiltId(info.GetPackFiltId())
		flowInfo.SetPacketFilterUsage(true)
		flowInfo.SetTosTrafficClass(info.GetTosTrafficClass())
		flowInfo.SetSpi(info.GetSpi())
		flowInfo.SetFlowLabel(info.GetFlowLabel())
		flowInfo.SetFlowDirection(*flowDirection)

		flowInfos = append(flowInfos, *flowInfo)
	}
	return flowInfos
}

func GetPccRuleByAfAppId(pccRules map[string]*models.PccRule, afAppId string) (string, *models.PccRule, bool) {
	for key, pccRule := range pccRules {
		if pccRule.GetAppId() == afAppId {
			return key, pccRule, true
		}
	}
	return "", nil, false
}

// GetPccRuleByFlowInfos finds the rule that carries exactly the flows given, by their packet filters (see
// packetFilterOf): media with the very same flows share a rule. A rule that carries only some of them, or more, is
// not theirs -- sharing it would leave the flows only one holder asked for installed after that holder lets go of
// the rule. Nor is a rule without flows, one installed for an application.
func GetPccRuleByFlowInfos(pccRules map[string]*models.PccRule, flowInfos []models.FlowInformation) (string, *models.PccRule, bool) {
	want := make(map[packetFilter]bool, len(flowInfos))
	for _, flowInfo := range flowInfos {
		want[packetFilterOf(&flowInfo)] = true
	}
	for _, key := range slices.Sorted(maps.Keys(pccRules)) {
		pccRule := pccRules[key]
		if len(pccRule.GetFlowInfos()) == 0 {
			continue
		}
		has := make(map[packetFilter]bool, len(pccRule.GetFlowInfos()))
		for _, flowInfo := range pccRule.GetFlowInfos() {
			has[packetFilterOf(&flowInfo)] = true
		}
		if maps.Equal(has, want) {
			return key, pccRule, true
		}
	}
	return "", nil, false
}

// packetFilter is what a flow of a PCC rule matches traffic by (TS 29.512, clause 5.6.2.14): its flow description,
// the direction the description applies in, and the IPv4 ToS or IPv6 traffic class, the IPSec SPI and the IPv6
// flow label it carries, if any. The flow description alone does not tell an uplink flow from the downlink one:
// on N7 both are written "permit out", their direction given apart (see flowDescFromN5toN7 in the producer).
type packetFilter struct {
	description, direction, tosTrafficClass, spi, flowLabel string
}

func packetFilterOf(flowInfo *models.FlowInformation) packetFilter {
	return packetFilter{
		description:     flowInfo.GetFlowDescription(),
		direction:       string(flowInfo.GetFlowDirection()),
		tosTrafficClass: flowInfo.GetTosTrafficClass(),
		spi:             flowInfo.GetSpi(),
		flowLabel:       flowInfo.GetFlowLabel(),
	}
}

func SetPccRuleRelatedData(decicion *models.SmPolicyDecision, pccRule *models.PccRule,
	tcData *models.TrafficControlData, qosData *models.QosData, chgData *models.ChargingData,
	umData *models.UsageMonitoringData,
) {
	if tcData != nil {
		if !decicion.HasTraffContDecs() {
			decicion.SetTraffContDecs(make(map[string]*models.TrafficControlData))
		}
		decicion.GetTraffContDecs()[tcData.GetTcId()] = tcData
		pccRule.SetRefTcData([]string{tcData.GetTcId()})
	}
	if qosData != nil {
		if !decicion.HasQosDecs() {
			decicion.SetQosDecs(make(map[string]*models.QosData))
		}
		decicion.GetQosDecs()[qosData.GetQosId()] = qosData
		pccRule.SetRefQosData([]string{qosData.GetQosId()})
	}
	if chgData != nil {
		if !decicion.HasChgDecs() {
			decicion.SetChgDecs(make(map[string]*models.ChargingData))
		}
		decicion.GetChgDecs()[chgData.GetChgId()] = chgData
		pccRule.SetRefChgData([]string{chgData.GetChgId()})
	}
	if umData != nil {
		if !decicion.HasUmDecs() {
			decicion.SetUmDecs(make(map[string]*models.UsageMonitoringData))
		}
		decicion.GetUmDecs()[umData.GetUmId()] = umData
		pccRule.SetRefUmData([]string{umData.GetUmId()})
	}
	if pccRule != nil {
		if !decicion.HasPccRules() {
			decicion.SetPccRules(make(map[string]*models.PccRule))
		}
		decicion.GetPccRules()[pccRule.GetPccRuleId()] = pccRule
	}
}
