// Copyright 2019 free5GC.org
//
// SPDX-License-Identifier: Apache-2.0
//

package context

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/util/idgenerator"
)

// key is supi
type UeContext struct {
	// Udr Ref
	UdrUri   string
	UdrUriMu sync.RWMutex

	// SmPolicyDataMu guards the SmPolicyData map's shape, and on each entry the UE address that
	// session binding matches against — PolicyContext.Ipv4Address and Ipv6AddressPrefix. Nothing
	// else in an entry's contents.
	//
	// Iterating a Go map while another goroutine inserts into or deletes from it is a fatal runtime
	// error, not merely a race, and the configuration poll loop iterates it periodically while
	// session create and delete mutate it from request handlers.
	//
	// The addresses belong here rather than with the rest of an entry's state because finding a
	// session by address is one operation, not two: the four finders below walk the map and compare
	// the addresses in the same critical section, and an SMF reporting UE_IP_CH writes an address
	// into an entry the finders may be walking. Splitting the two across different locks would
	// leave the walk and the comparison protected by different things, which is no protection.
	//
	// It is taken after an entry's PolicyMu and never the other way round: the UE_IP_CH arm of the
	// SM policy update writes the addresses while holding PolicyMu, and every critical section on
	// this lock is a leaf that takes no other lock. Because the addresses are written holding both
	// locks, a reader may hold either: the finders hold this one, and the SM policy GET copies the
	// whole context under PolicyMu.
	SmPolicyDataMu sync.RWMutex
	// SMPolicy
	SmPolicyData map[string]*UeSmPolicyData // use smPolicyId(ue.Supi-pduSessionId) as key
	// App Session Related
	// AppSessionIDGenerator uint64
	AppSessionIDGenerator *idgenerator.IDGenerator
	// PolicyAuth
	AfRoutReq *models.AfRoutingRequirement
	AspId     string
	// Policy Decision
	AppSessionIdStore           *AppSessionIdStore
	PolicyDataSubscriptionStore *models.PolicyDataSubscription
	PolicyDataChangeStore       *models.PolicyDataChangeNotification

	// Ue Context
	Supi                      string
	Gpsi                      string
	Pei                       string
	AMPolicyData              map[string]*UeAMPolicyData // use PolAssoId(ue.Supi-numPolId) as key
	GroupIds                  []string
	PolAssociationIDGenerator uint32
}

type UeAMPolicyData struct {
	PolAssoId         string
	AccessType        models.AccessType
	NotificationUri   string
	ServingPlmn       models.PlmnIdNid
	AltNotifIpv4Addrs []string
	AltNotifIpv6Addrs []string
	// TODO: AMF Status Change
	AmfStatusUri string
	Guami        *models.Guami
	ServiveName  string
	// TraceReq *TraceData
	// about AF request
	Pras map[string]models.PresenceInfo
	// related to UDR Subscription Data
	AmPolicyData *models.AmPolicyData // Svbscription Data
	// Corresponding UE
	PcfUe *UeContext
	// Policy Association
	ServAreaRes *models.ServiceAreaRestriction
	UserLoc     *models.UserLocation
	TimeZone    string
	SuppFeat    string
	Triggers    []models.RequestTrigger
	Rfsp        int32
}

type UeSmPolicyData struct {
	// PduSessionId    int32
	// DNN             string
	// NotificationUri string
	// Snssai                 models.Snssai
	// PduSessionType         models.PduSessionType
	// IPAddress              models.IpAddress
	// IPDomain               string
	// Var3gppPsDataOffStatus bool
	// SmfId                  string
	// TraceReq *TraceData
	// RecoveryTime     *time.Time
	// FlowMapsToPackFiltIds  map[string][]string // use Flow Description(in TS 29214) as key map to pcc rule ids
	PackFiltMapToPccRuleId map[string]string // use PackFiltId as Key
	// Related to GBR
	RemainGbrUL *float64
	RemainGbrDL *float64
	// gbrDebits is what was actually taken from the aggregate budget, keyed by QoS data id, so the
	// credit can be the exact mirror of the debit rather than a reading of whatever rates the
	// stored QoS data happens to carry.
	//
	// The two are not the same thing. The budget is debited only for rates an application function
	// asks for, but the QoS data of a rule the slice policy supplied carries guaranteed rates too,
	// and that rule reaches RemovePccRule by the ordinary routes -- a delete operation, or a failed
	// installation reported by the SMF. Crediting from the stored rates would then give back rates
	// no one ever took, lifting the budget above the aggregate it started from.
	//
	// It is guarded by PolicyMu, with RemainGbrUL and RemainGbrDL. A budget transaction -- credit,
	// debit and the ledger write that records it -- has to be one critical section, not one per map
	// access: locked access by access, the sequence in ReplaceGbrDebit is interleavable, and another
	// handler could claim the same QoS id while no entry existed, so a debit would be recorded for a
	// rule already released. Every transaction runs inside its caller's PolicyMu region, which gives
	// it exactly that.
	gbrDebits map[string]gbrDebit
	// baseArps is the ARP each QoS data of an application function's PCC rules has before the
	// pre-emption its holders suggest is applied, keyed by QoS data id: what the rule falls back to
	// when the holder that suggested other values lets go of it. It is guarded by PolicyMu, restored
	// by SnapshotForRollback and dropped with the QoS data by RemovePccRule.
	baseArps map[string]models.Arp
	// dynamicPccRules are the PCC rules the PCF made itself, for an application function or at the UE's
	// request, by identifier: the others are the slice policy's, which these take precedence over. pccRuleOutcomes
	// are the outcomes of PCC rules the SMF has yet to report, oldest first (see TrackPccRuleChanges). Both are
	// guarded by PolicyMu, restored by SnapshotForRollback and dropped with the rule by RemovePccRule.
	// refusedData is the data that PCC rules share of which the SMF refused a modification for some of them, and
	// acceptedData the newest version of it the SMF accepted for one while the outcome for another is open (see
	// settleRefusedData), guarded and restored alike. versions counts the versions recorded, which orders them.
	dynamicPccRules map[string]bool
	pccRuleOutcomes map[string][]*pccRuleOutcome
	refusedData     map[sharedData]refusedData
	acceptedData    map[sharedData]*pccRuleVersion
	versions        uint64
	// lastNotification is closed once the latest notification queued for the SMF is delivered or has failed, and
	// nil before the first (see QueueNotification). It is guarded by PolicyMu.
	lastNotification chan struct{}
	// related to UDR Subscription Data
	SmPolicyData *models.SmPolicyData // Svbscription Data
	// related to Policy
	//
	// PolicyMu guards PolicyDecision — the pointer and everything reachable through it — together
	// with PackFiltMapToPccRuleId, the remaining GBR budget and its debit ledger, and the three
	// identifier generators. All of it is session policy state written by the application-function
	// handlers on their own HTTP goroutines and, since the configuration poll loop began bringing
	// established sessions onto a changed policy, read and replaced by that loop as well.
	//
	// The contents matter as much as the pointer. The poll loop compares a session's stored
	// decision against a recomputed one with reflect.DeepEqual, which walks into SessRules,
	// PccRules, QosDecs, TraffContDecs and ChgDecs — and walks them furthest for a session whose policy did
	// *not* change, because the comparison only stops early where it finds a difference. So one
	// slice's configuration edit reads every other session's maps to the end, while the
	// application-function handlers write into those same maps. A Go map read concurrent with a
	// map write is a fatal runtime throw, not a value that comes back stale.
	//
	// Two rules keep it deadlock-free, both of which cost nothing to follow and are expensive to
	// rediscover:
	//
	//   - RemovePccRule, ArrangeExistEventSubscription and the GBR budget's operations --
	//     IncreaseRemainGBR, DecreaseRemainGBR, ReplaceGbrDebit, DebitForAuthorizedQos and
	//     RemainingGbrKbps -- BaseArp, SetBaseArp, SnapshotForRollback and the operations of
	//     pcc_rule_version.go do NOT take PolicyMu;
	//     their callers hold it. All of them are reached
	//     from inside a handler's locked region, and a sync.RWMutex is not reentrant, so acquiring
	//     it there would wedge the session for good.
	//   - SnapshotPolicyDecision, PolicyDecisionPointer, StorePolicyDecisionIfUntouched and
	//     SeedRemainGbr do take it, so they are for callers that hold nothing. Code already inside
	//     a locked region clones with CloneSmPolicyDecisionContainers directly instead of asking
	//     for a snapshot.
	//   - Where both are needed, PolicyMu is taken before AppSessionsMu and never the other way
	//     round. The poll loop holds only one of the two at a time, so there is no cycle to close.
	//
	// The SM policy update also holds it across every write it makes to PolicyContext, so the SM
	// policy GET copies the context under it and the application-function handlers read the
	// serving network, access and RAT type inside their locked regions. The configuration poll
	// loop still reads the context's subscribed QoS and AMBR without it.
	//
	// An application session's event subscription -- its Events and EventUri -- is read and
	// written under this lock too, by the subscription PUT and DELETE, the PATCH and the SM policy
	// update that fans an SMF report out to the subscribers. The fan-out copies what it reads and
	// releases the lock before it sends.
	//
	// A lock held across the notification send would be worse than none of this: the dispatcher
	// calls its handler synchronously, so the AF path's SM policy update is a blocking HTTP POST to
	// the SMF. Every locked region below ends before its dispatch, after it has given the notification its
	// place in the order they are delivered in: see QueueNotification.
	PolicyMu       sync.RWMutex
	PolicyContext  *models.SmPolicyContextData
	PolicyDecision *models.SmPolicyDecision
	// related to AppSession
	//
	// AppSessionsMu guards the map itself. The application-function handlers insert and delete
	// entries while the configuration poll loop reads the map to decide whether a session is
	// AF-managed, and a Go map read concurrent with a map write is a fatal runtime throw that
	// takes the process down rather than a race that merely corrupts a value.
	AppSessionsMu sync.RWMutex
	AppSessions   map[string]bool // related appSessionId
	// Corresponding UE
	PcfUe               *UeContext
	PackFiltIdGenarator int32
	PccRuleIdGenarator  int32
	ChargingIdGenarator int32
}

// NewUeAMPolicyData returns created UeAMPolicyData data and insert this data to Ue.AMPolicyData with assolId as key
func (ue *UeContext) NewUeAMPolicyData(assolId string, req models.PolicyAssociationRequest) *UeAMPolicyData {
	ue.Gpsi = req.GetGpsi()
	ue.Pei = req.GetPei()
	ue.GroupIds = req.GetGroupIds()
	servAreaRes, _ := req.GetServAreaResOk()
	guami, _ := req.GetGuamiOk()
	userLoc, _ := req.GetUserLocOk()
	ue.AMPolicyData[assolId] = &UeAMPolicyData{
		PolAssoId:         assolId,
		ServAreaRes:       servAreaRes,
		AltNotifIpv4Addrs: req.GetAltNotifIpv4Addrs(),
		AltNotifIpv6Addrs: req.GetAltNotifIpv6Addrs(),
		AccessType:        req.GetAccessType(),
		NotificationUri:   req.GetNotificationUri(),
		ServingPlmn:       req.GetServingPlmn(),
		TimeZone:          req.GetTimeZone(),
		Rfsp:              req.GetRfsp(),
		Guami:             guami,
		UserLoc:           userLoc,
		ServiveName:       string(req.GetServiveName()),
		PcfUe:             ue,
	}
	ue.AMPolicyData[assolId].Pras = make(map[string]models.PresenceInfo)
	return ue.AMPolicyData[assolId]
}

// gbrDebit is one QoS data entry's contribution to the aggregate budget, in the units the
// bit-rate strings carry, recorded when it is taken.
type gbrDebit struct {
	ul string
	dl string
}

// returns UeSmPolicyData and insert related info to Ue with smPolId
func (ue *UeContext) NewUeSmPolicyData(
	key string, request models.SmPolicyContextData, smData *models.SmPolicyData,
) *UeSmPolicyData {
	if smData == nil {
		return nil
	}
	data := UeSmPolicyData{}
	data.PolicyContext = &request
	// data.DNN = request.Dnn
	// data.Snssai = *request.SliceInfo
	// data.PduSessionId = request.PduSessionId
	// data.PduSessionType = request.PduSessionType
	// switch request.PduSessionType {
	// case models.PduSessionType_IPV4:
	// 	data.IPAddress.Ipv4Addr = request.Ipv4Address
	// 	data.IPDomain = request.IpDomain
	// case models.PduSessionType_IPV6:
	// 	data.IPAddress.Ipv6Prefix = request.Ipv6AddressPrefix
	// case models.PduSessionType_IPV4_V6:
	// 	data.IPAddress.Ipv4Addr = request.Ipv4Address
	// 	data.IPAddress.Ipv6Prefix = request.Ipv6AddressPrefix
	// 	data.IPDomain = request.IpDomain
	// }
	// data.NotificationUri = request.NotificationUri
	// data.SmfId = request.SmfId
	// data.Var3gppPsDataOffStatus = request.Var3gppPsDataOffStatus
	data.SmPolicyData = smData
	data.PackFiltIdGenarator = 1
	data.PackFiltMapToPccRuleId = make(map[string]string)
	data.gbrDebits = make(map[string]gbrDebit)
	data.AppSessions = make(map[string]bool)
	// data.RefToAmPolicy = amData
	data.PccRuleIdGenarator = 1
	data.ChargingIdGenarator = 1
	data.PcfUe = ue
	ue.SmPolicyDataMu.Lock()
	ue.SmPolicyData[key] = &data
	ue.SmPolicyDataMu.Unlock()
	return &data
}

// CloneSmPolicyDecisionContainers returns d with every map and slice it holds replaced by a clone,
// so the result shares no mutable container with the decision it came from.
//
// It exists because a decision gets *published* — marshalled into a notification and POSTed to the
// SMF — while the application-function handlers write into the stored one. Sending the stored
// decision by reference means marshalling a map another goroutine may be writing, which takes the
// process down rather than sending a stale value. Both the AF path and the configuration poll loop
// publish, so both snapshot through here.
//
// The maps' entries are cloned too, one struct deep. Most of the decision's maps hold pointers, and
// the handlers change a rule by writing through the stored pointer — fetching it, then calling its
// setters — so a clone that copied only the map would still hand the publisher the very structs
// being written. A copied entry has fields of its own: a setter on the stored entry replaces the
// stored entry's field and leaves the copy's alone.
//
// One field goes a level further. A session rule's AuthDefQos is a pointer, and the DEF_QOS_CH
// handler writes through it with setters rather than replacing it, so it is copied too. Below that
// the copies share: every other write to an entry's fields assigns a whole pointer or slice rather
// than writing through one, so a field the stored entry is given later is not the copy's.
//
// TestCloneSmPolicyDecisionContainersCoversEveryContainer fails if the model gains a container this
// does not clone, or an entry it does not copy, which would silently reintroduce the sharing.
func CloneSmPolicyDecisionContainers(d models.SmPolicyDecision) models.SmPolicyDecision {
	sessRules, _ := d.GetSessRulesOk()
	d.SessRules = clonePointedEntries(sessRules)
	// These are the clone's own entries, so replacing their field touches nothing stored.
	for _, rule := range d.GetSessRules() {
		if authDefQos, ok := rule.GetAuthDefQosOk(); ok {
			rule.SetAuthDefQos(*authDefQos)
		}
	}
	d.SetPccRules(cloneEntries(d.GetPccRules()))
	qosDecs, _ := d.GetQosDecsOk()
	d.QosDecs = clonePointedEntries(qosDecs)
	traffContDecs, _ := d.GetTraffContDecsOk()
	d.TraffContDecs = clonePointedEntries(traffContDecs)
	d.SetChgDecs(cloneEntries(d.GetChgDecs()))
	d.SetUmDecs(cloneEntries(d.GetUmDecs()))
	qosChars, _ := d.GetQosCharsOk()
	d.QosChars = clonePointedMap(qosChars)
	d.SetQosMonDecs(cloneEntries(d.GetQosMonDecs()))
	d.SetConds(cloneEntries(d.GetConds()))
	d.SetPraInfos(cloneEntries(d.GetPraInfos()))
	d.SetPolicyCtrlReqTriggers(slices.Clone(d.GetPolicyCtrlReqTriggers()))
	d.SetLastReqRuleData(slices.Clone(d.GetLastReqRuleData()))
	d.SetTsnPortManContNwtts(slices.Clone(d.GetTsnPortManContNwtts()))
	d.SetVplmnOffloadInfos(slices.Clone(d.GetVplmnOffloadInfos()))

	return d
}

// clonePointedMap clones a map held behind a pointer, which is how the generated models express an
// optional map. A nil pointer stays nil: the field is absent, and an empty map would put a
// "qosChars": {} on the wire that the decision never had.
func clonePointedMap[K comparable, V any](src *map[K]V) *map[K]V {
	if src == nil {
		return nil
	}
	cloned := maps.Clone(*src)

	return &cloned
}

// cloneEntries clones a map whose entries are pointers, copying each entry so the clone shares no
// struct with the source. A nil map stays nil, and so does a nil entry.
func cloneEntries[K comparable, V any](src map[K]*V) map[K]*V {
	if src == nil {
		return nil
	}
	cloned := make(map[K]*V, len(src))
	for key, entry := range src {
		if entry != nil {
			copied := *entry
			entry = &copied
		}
		cloned[key] = entry
	}

	return cloned
}

// clonePointedEntries is cloneEntries for a map held behind a pointer; see clonePointedMap.
func clonePointedEntries[K comparable, V any](src *map[K]*V) *map[K]*V {
	if src == nil {
		return nil
	}
	cloned := cloneEntries(*src)

	return &cloned
}

// PccRule returns a copy of a stored PCC rule and whether it was there, taking PolicyMu itself.
//
// For a caller that holds nothing and wants one rule: reading the map directly from another
// goroutine is what makes an application-function write into it fatal.
func (policy *UeSmPolicyData) PccRule(pccRuleID string) (models.PccRule, bool) {
	policy.PolicyMu.RLock()
	defer policy.PolicyMu.RUnlock()

	if policy.PolicyDecision == nil {
		return models.PccRule{}, false
	}
	rule, ok := policy.PolicyDecision.GetPccRules()[pccRuleID]
	if !ok || rule == nil {
		return models.PccRule{}, false
	}

	return *rule, true
}

// StorePolicyDecision installs a session's first decision, at policy create.
func (policy *UeSmPolicyData) StorePolicyDecision(decision *models.SmPolicyDecision) {
	policy.PolicyMu.Lock()
	defer policy.PolicyMu.Unlock()

	policy.PolicyDecision = decision
}

// SnapshotPolicyDecision returns a copy of the stored decision that shares no container with it,
// for a caller that is about to publish it. Returns nil if there is nothing stored.
//
// Taking the snapshot under the lock and sending *that* is what keeps the notification off the
// stored decision while the send is in flight — the dispatcher calls its handler synchronously, so
// the send is a blocking POST and holding the lock across it would stall every other request for
// this session behind the SMF.
func (policy *UeSmPolicyData) SnapshotPolicyDecision() *models.SmPolicyDecision {
	policy.PolicyMu.RLock()
	defer policy.PolicyMu.RUnlock()

	if policy.PolicyDecision == nil {
		return nil
	}
	snapshot := CloneSmPolicyDecisionContainers(*policy.PolicyDecision)

	return &snapshot
}

// StorePolicyDecisionIfUntouched replaces the stored policy decision, but only while the session
// is still the one the caller computed against and no application function has claimed it, and
// reports whether it did.
//
// The poll loop computes a session's new decision, sends it, and only then records it. The SMF
// round trip sits in between, so an application function can claim the session inside that window
// and write its own PCC rules into the decision this would replace — and the slice-derived merge
// swaps the rule, QoS and charging maps wholesale, so those entries would go with them.
//
// Both questions have to be answered here, in this one critical section, and the pointer alone
// cannot answer either of them. An application function claims a session by writing *into* the
// stored decision, which leaves the pointer exactly where it was, so a pointer compare sees
// nothing; and an app-session check made by the caller before calling this is a separate step that
// a claim can land between. Holding PolicyMu across the claim check and the store is what makes
// them indivisible — the AF handlers take PolicyMu before they touch either, so a claim in flight
// either completes before this runs and is seen, or waits until after the store and overwrites
// nothing.
//
// PolicyMu before AppSessionsMu, which is the order every other caller uses; see the PolicyMu
// field's comment.
func (policy *UeSmPolicyData) StorePolicyDecisionIfUntouched(basedOn, decision *models.SmPolicyDecision) bool {
	policy.PolicyMu.Lock()
	defer policy.PolicyMu.Unlock()

	if policy.PolicyDecision != basedOn {
		return false
	}

	policy.AppSessionsMu.RLock()
	claimed := len(policy.AppSessions) > 0
	policy.AppSessionsMu.RUnlock()

	if claimed {
		return false
	}
	policy.PolicyDecision = decision
	// No application session holds a rule of the new decision, and its QoS data may have other ARPs
	// than those recorded for the old one, so none of them is a base to come back to (see baseArps).
	policy.baseArps = nil
	// Nor is any of its rules one the PCF made itself, or one with a version to go back to.
	policy.dynamicPccRules = nil
	policy.pccRuleOutcomes = nil
	policy.refusedData = nil
	policy.acceptedData = nil

	return true
}

// PolicyDecisionPointer returns the stored decision for identity comparison only.
//
// The value behind it is guarded state, so a caller that means to read the decision's contents
// holds PolicyMu itself for as long as it reads. This exists for the one question that can be
// answered by the pointer alone: whether the decision is still the one some earlier step saw.
func (policy *UeSmPolicyData) PolicyDecisionPointer() *models.SmPolicyDecision {
	policy.PolicyMu.RLock()
	defer policy.PolicyMu.RUnlock()

	return policy.PolicyDecision
}

// Remove Pcc rule which PccRuleId in the policy
//
// A decision the rule refers to -- QoS, condition, charging, traffic control or usage monitoring data -- goes
// with it only if no other rule of the policy refers to it as well: sponsored connectivity gives the rules of
// every media of an application session the same charging and usage monitoring data, which the media that
// stay still need. QoS data gives back its guaranteed rate only when it goes.
//
// When deletedSmPolicyDec is given, what the removal takes out of the decision is recorded in it as the SMF is
// to be told of it: a NULL entry under the identifier of the PCC rule and of each decision that goes with it
// (TS 29.512, clause 4.2.6.2.1). A notification of the decision is incremental, so the SMF keeps whatever it
// is not told to remove.
//
// The caller holds PolicyMu and this does not take it: a handler's locked region reaches here, and
// a sync.RWMutex is not reentrant. See the PolicyMu field's comment.
func (policy *UeSmPolicyData) RemovePccRule(pccRuleId string, deletedSmPolicyDec *models.SmPolicyDecision) error {
	decision := policy.PolicyDecision
	if decision == nil {
		return fmt.Errorf("can not find the Policy Decision")
	}
	rule, exist := decision.GetPccRules()[pccRuleId]
	if !exist {
		return fmt.Errorf("can not find the pccRuleId[%s] in Session[%d]", pccRuleId, policy.PolicyContext.GetPduSessionId())
	}
	// Out of the decision first, so that what it refers to is counted only among the rules that stay.
	delete(decision.GetPccRules(), pccRuleId)
	delete(policy.dynamicPccRules, pccRuleId)
	delete(policy.pccRuleOutcomes, pccRuleId)
	deleted := deletedSmPolicyDec != nil
	if deleted {
		if !deletedSmPolicyDec.HasPccRules() {
			deletedSmPolicyDec.SetPccRules(make(map[string]*models.PccRule))
		}
		deletedSmPolicyDec.GetPccRules()[pccRuleId] = nil
	}
	for _, info := range rule.GetFlowInfos() {
		delete(policy.PackFiltMapToPccRuleId, info.GetPackFiltId())
	}
	for _, id := range rule.GetRefQosData() {
		if !decision.HasQosDecs() {
			break
		}
		if referencedByARule(decision, id, (*models.PccRule).GetRefQosData) {
			continue
		}
		policy.IncreaseRemainGBR(id)
		delete(policy.baseArps, id)
		delete(decision.GetQosDecs(), id)
		if len(decision.GetQosDecs()) == 0 {
			decision.QosDecs = nil
		}
		if deleted {
			if !deletedSmPolicyDec.HasQosDecs() {
				deletedSmPolicyDec.SetQosDecs(make(map[string]*models.QosData))
			}
			deletedSmPolicyDec.GetQosDecs()[id] = nil
		}
	}
	if id := rule.GetRefCondData(); id != "" && decision.HasConds() &&
		!referencedByARule(decision, id, func(r *models.PccRule) []string { return []string{r.GetRefCondData()} }) {
		delete(decision.GetConds(), id)
		if len(decision.GetConds()) == 0 {
			decision.SetConds(nil)
		}
		if deleted {
			if !deletedSmPolicyDec.HasConds() {
				deletedSmPolicyDec.SetConds(make(map[string]*models.ConditionData))
			}
			deletedSmPolicyDec.GetConds()[id] = nil
		}
	}
	for _, id := range rule.GetRefChgData() {
		if !decision.HasChgDecs() {
			break
		}
		if referencedByARule(decision, id, (*models.PccRule).GetRefChgData) {
			continue
		}
		delete(decision.GetChgDecs(), id)
		if len(decision.GetChgDecs()) == 0 {
			decision.SetChgDecs(nil)
		}
		if deleted {
			if !deletedSmPolicyDec.HasChgDecs() {
				deletedSmPolicyDec.SetChgDecs(make(map[string]*models.ChargingData))
			}
			deletedSmPolicyDec.GetChgDecs()[id] = nil
		}
	}
	for _, id := range rule.GetRefTcData() {
		if !decision.HasTraffContDecs() {
			break
		}
		if referencedByARule(decision, id, (*models.PccRule).GetRefTcData) {
			continue
		}
		delete(decision.GetTraffContDecs(), id)
		if len(decision.GetTraffContDecs()) == 0 {
			decision.TraffContDecs = nil
		}
		if deleted {
			if !deletedSmPolicyDec.HasTraffContDecs() {
				deletedSmPolicyDec.SetTraffContDecs(make(map[string]*models.TrafficControlData))
			}
			deletedSmPolicyDec.GetTraffContDecs()[id] = nil
		}
	}
	for _, id := range rule.GetRefUmData() {
		if !decision.HasUmDecs() {
			break
		}
		if referencedByARule(decision, id, (*models.PccRule).GetRefUmData) {
			continue
		}
		delete(decision.GetUmDecs(), id)
		if len(decision.GetUmDecs()) == 0 {
			decision.SetUmDecs(nil)
		}
		if deleted {
			if !deletedSmPolicyDec.HasUmDecs() {
				deletedSmPolicyDec.SetUmDecs(make(map[string]*models.UsageMonitoringData))
			}
			deletedSmPolicyDec.GetUmDecs()[id] = nil
		}
	}
	// The rule may have been the last one that kept shared data the SMF refused for the others.
	policy.settleRefusedData()
	return nil
}

// referencedByARule tells whether a rule of the decision refers to the decision id, by the references refs
// gives of a rule.
func referencedByARule(decision *models.SmPolicyDecision, id string, refs func(*models.PccRule) []string) bool {
	for _, rule := range decision.GetPccRules() {
		if rule != nil && slices.Contains(refs(rule), id) {
			return true
		}
	}
	return false
}

// AddAppSession records that an application function now manages this session.
func (policy *UeSmPolicyData) AddAppSession(appSessionId string) {
	policy.AppSessionsMu.Lock()
	defer policy.AppSessionsMu.Unlock()
	policy.AppSessions[appSessionId] = true
}

// RemoveAppSession drops an application session that has been released.
func (policy *UeSmPolicyData) RemoveAppSession(appSessionId string) {
	policy.AppSessionsMu.Lock()
	defer policy.AppSessionsMu.Unlock()
	delete(policy.AppSessions, appSessionId)
}

// HasAppSessions reports whether an application function is managing this session.
func (policy *UeSmPolicyData) HasAppSessions() bool {
	policy.AppSessionsMu.RLock()
	defer policy.AppSessionsMu.RUnlock()
	return len(policy.AppSessions) > 0
}

// AppSessionIds returns the application session ids as a snapshot.
//
// Callers walk the ids to send terminations and notifications, which must not happen under the
// lock: the far end can be slow, and the handlers that insert and delete entries would block
// behind it.
func (policy *UeSmPolicyData) AppSessionIds() []string {
	policy.AppSessionsMu.RLock()
	defer policy.AppSessionsMu.RUnlock()
	ids := make([]string, 0, len(policy.AppSessions))
	for appSessionId := range policy.AppSessions {
		ids = append(ids, appSessionId)
	}
	return ids
}

// Check if the afEvent exists in smPolicy
func (policy *UeSmPolicyData) CheckRelatedAfEvent(event models.AfEventPcf) (found bool) {
	for _, appSessionId := range policy.AppSessionIds() {
		if val, ok := PCF_Self().AppSessionPool.Load(appSessionId); ok {
			appSession := val.(*AppSessionData)
			for afEvent := range appSession.Events {
				if afEvent == event {
					return true
				}
			}
		}
	}
	return false
}

// BaselinePolicyCtrlReqTriggers are the policy control request triggers every SM policy is
// created with (TS 29.512 clause 5.6.3.6), whether or not any application function subscribes to
// an event. Some of them -- PLMN_CH, AC_TY_CH, QOS_NOTIF and SUCC_RES_ALLO -- share a trigger with
// an AF event, but the SMF reports them because the PCF asked for them at establishment, not because
// an AF did, so withdrawing an AF subscription must not withdraw them.
//
// With SUCC_RES_ALLO the SMF reports only the PCC rules a decision asks about (TS 29.512 clause
// 4.2.6.5.5), which the PCF does for those it modifies: see TrackPccRuleChanges.
var BaselinePolicyCtrlReqTriggers = []models.PolicyControlRequestTrigger{
	models.POLICYCONTROLREQUESTTRIGGER_PLMN_CH,
	models.POLICYCONTROLREQUESTTRIGGER_RES_MO_RE,
	models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH,
	models.POLICYCONTROLREQUESTTRIGGER_UE_IP_CH,
	models.POLICYCONTROLREQUESTTRIGGER_PS_DA_OFF,
	models.POLICYCONTROLREQUESTTRIGGER_DEF_QOS_CH,
	models.POLICYCONTROLREQUESTTRIGGER_SE_AMBR_CH,
	models.POLICYCONTROLREQUESTTRIGGER_QOS_NOTIF,
	models.POLICYCONTROLREQUESTTRIGGER_RAT_TY_CH,
	models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO,
}

// Arrange Exist Event policy Sm policy about afevents and return if it changes or not and
// drops the triggers that only an AF subscription asked for and no AF subscription needs any more.
// The baseline triggers are never dropped.
//
// The caller holds PolicyMu and this does not take it: a handler's locked region reaches here, and
// a sync.RWMutex is not reentrant. See the PolicyMu field's comment.
func (policy *UeSmPolicyData) ArrangeExistEventSubscription() (changed bool) {
	triggers := []models.PolicyControlRequestTrigger{}
	for _, trigger := range policy.PolicyDecision.GetPolicyCtrlReqTriggers() {
		var afEvent models.AfEventPcf
		switch trigger {
		case models.POLICYCONTROLREQUESTTRIGGER_PLMN_CH: // PLMN Change
			afEvent = models.AFEVENTPCF_PLMN_CHG
		case models.POLICYCONTROLREQUESTTRIGGER_QOS_NOTIF:
			// SMF notify PCF when receiving from RAN that QoS can/can't be guaranteed (subsclause 4.2.4.20 in TS29512) (always)
			afEvent = models.AFEVENTPCF_QOS_NOTIF
		case models.POLICYCONTROLREQUESTTRIGGER_SUCC_RES_ALLO:
			// Successful resource allocation (subsclause 4.2.6.5.5, 4.2.4.14 in TS29512)
			afEvent = models.AFEVENTPCF_SUCCESSFUL_RESOURCES_ALLOCATION
		case models.POLICYCONTROLREQUESTTRIGGER_AC_TY_CH: // Change of RatType
			afEvent = models.AFEVENTPCF_ACCESS_TYPE_CHANGE
		case models.POLICYCONTROLREQUESTTRIGGER_US_RE: // UMC
			afEvent = models.AFEVENTPCF_USAGE_REPORT
		}
		if afEvent != "" && !slices.Contains(BaselinePolicyCtrlReqTriggers, trigger) &&
			!policy.CheckRelatedAfEvent(afEvent) {
			changed = true
		} else {
			triggers = append(triggers, trigger)
		}
	}
	policy.PolicyDecision.SetPolicyCtrlReqTriggers(triggers)
	return
}

// Increase remain GBR of this policy and returns original UL DL GBR for resume case
//
// The caller holds PolicyMu and this does not take it: a handler's locked region reaches here, and
// a sync.RWMutex is not reentrant. See the PolicyMu field's comment.
func (policy *UeSmPolicyData) IncreaseRemainGBR(qosId string) (origUl, origDl *float64) {
	// Credited from what was debited, not from the stored QoS data -- see gbrDebits. A rule whose
	// rates never went through DecreaseRemainGBR has no entry here and is given back nothing, which
	// is the whole point: it took nothing.
	//
	// It reads only the ledger, not the policy decision or its QosDecs map: gated on the decision,
	// a debit that was genuinely taken would go uncredited whenever the decision entry had already
	// gone. Its caller, RemovePccRule, still skips it once QosDecs is nil, which it sets after
	// deleting the last entry, so a ledger entry whose QoS data has already left the decision is
	// not credited.
	if debit, exist := policy.takeGbrDebit(qosId); exist {
		origUl = IncreaseRamainBitRate(policy.RemainGbrUL, debit.ul)
		origDl = IncreaseRamainBitRate(policy.RemainGbrDL, debit.dl)
	}
	return
}

// takeGbrDebit claims a QoS data id's recorded debit and removes it. The caller holds PolicyMu, so
// two releases of the same rule cannot both read the entry before either removes it and credit the
// budget twice for a debit taken once.
func (policy *UeSmPolicyData) takeGbrDebit(qosId string) (gbrDebit, bool) {
	debit, exist := policy.gbrDebits[qosId]
	delete(policy.gbrDebits, qosId)
	return debit, exist
}

// ReplaceGbrDebit swaps what one QoS data id holds of the aggregate budget for what a new request
// asks, and puts back exactly what it took if the new request does not fit.
//
// The call site used to do this in the open: credit the old debit, take the new one, and on failure
// restore the budget from the snapshot the credit returned. That left two things wrong, both of
// which are invisible until the failure happens. The ledger entry was already deleted by the credit
// and was never re-recorded, so a later release found nothing to give back and the aggregate shrank
// for good. And the restore assigned the snapshot *pointers* onto the session, which replaces the
// budget rather than rewriting it -- and installs nil, read downstream as no limit at all, whenever
// there was nothing to credit.
//
// Doing the whole exchange here removes the caller's opportunity to get either wrong.
//
// The caller holds PolicyMu across the whole exchange. A lock taken per map access would let another
// handler claim this QoS id in the window between the credit and the record, and the debit written
// afterwards would belong to a rule that had already been released.
func (policy *UeSmPolicyData) ReplaceGbrDebit(qosId string, req *models.RequestedQos) (gbrDl, gbrUl string, err error) {
	prior, hadPrior := policy.takeGbrDebit(qosId)
	origUl := IncreaseRamainBitRate(policy.RemainGbrUL, prior.ul)
	origDl := IncreaseRamainBitRate(policy.RemainGbrDL, prior.dl)

	gbrDl, gbrUl, err = policy.debitRequestedGbr(req)
	if err != nil {
		// Written through the pointers the session already holds, so nothing that captured them
		// earlier is left looking at a different budget.
		if origUl != nil && policy.RemainGbrUL != nil {
			*policy.RemainGbrUL = *origUl
		}
		if origDl != nil && policy.RemainGbrDL != nil {
			*policy.RemainGbrDL = *origDl
		}
		if hadPrior {
			policy.recordGbrDebit(qosId, prior.ul, prior.dl)
		}
		return "", "", err
	}

	policy.recordGbrDebit(qosId, gbrUl, gbrDl)
	return gbrDl, gbrUl, nil
}

// mergeGbrDebit updates only the directions it is given, leaving the other as already
// recorded. A nil argument means "this direction was not part of this operation". The caller holds
// PolicyMu.
//
// Replacing both directions from the QoS data is wrong for a caller that debited only one of them.
// The rates sitting on a stored QosData are not a record of what was taken: two of the paths that
// reach here read an existing entry out of the policy decision, where the rates may have come from
// the slice policy and been debited by nobody, or from an earlier operation that debited only the
// other direction. Recording them wholesale would credit an aggregate that was never charged --
// which is the defect the ledger exists to prevent, arriving through the write instead of the read.
func (policy *UeSmPolicyData) mergeGbrDebit(qosId string, gbrUl, gbrDl *string) {
	if gbrUl == nil && gbrDl == nil {
		return
	}
	debit := policy.gbrDebits[qosId]
	if gbrUl != nil {
		debit.ul = *gbrUl
	}
	if gbrDl != nil {
		debit.dl = *gbrDl
	}
	if debit.ul == "" && debit.dl == "" {
		delete(policy.gbrDebits, qosId)
		return
	}
	if policy.gbrDebits == nil {
		policy.gbrDebits = make(map[string]gbrDebit)
	}
	policy.gbrDebits[qosId] = debit
}

// DebitForAuthorizedQos takes what an application function's authorized QoS needs from the
// aggregate budget and records what it took, as one transaction. The caller holds PolicyMu across it.
//
// This was producer's modifyRemainBitRate, which changed RemainGbrUL and RemainGbrDL through the
// package-level helpers and only then merged the ledger in a separate step. Between the two, a
// concurrent release could claim and credit the rule's entry, and the merge would then record a
// debit for a rule already removed -- the aggregate short for good.
//
// The semantics are modifyRemainBitRate's, unchanged: with no guaranteed rate requested the maximum
// rate is budgeted instead, falling back to whatever remains when even that does not fit; a
// guaranteed rate that does not fit is refused, and a refusal in either direction leaves the budget
// as it was before the call. It returns an error rather than a ProblemDetails because util, which
// builds those, imports this package.
func (policy *UeSmPolicyData) DebitForAuthorizedQos(qosData *models.QosData, ulExist, dlExist bool) error {
	restore := policy.snapshotRemainGbr()
	if ulExist {
		if qosData.GetGbrUl() == "" {
			if err := DecreaseRamainBitRate(policy.RemainGbrUL, qosData.GetMaxbrUl()); err != nil {
				qosData.SetGbrUl(DecreaseRamainBitRateToZero(policy.RemainGbrUL))
			} else {
				qosData.SetGbrUl(qosData.GetMaxbrUl())
			}
		} else if err := DecreaseRamainBitRate(policy.RemainGbrUL, qosData.GetGbrUl()); err != nil {
			restore()
			return err
		}
	}
	if dlExist {
		if qosData.GetGbrDl() == "" {
			if err := DecreaseRamainBitRate(policy.RemainGbrDL, qosData.GetMaxbrDl()); err != nil {
				qosData.SetGbrDl(DecreaseRamainBitRateToZero(policy.RemainGbrDL))
			} else {
				qosData.SetGbrDl(qosData.GetMaxbrDl())
			}
		} else if err := DecreaseRamainBitRate(policy.RemainGbrDL, qosData.GetGbrDl()); err != nil {
			restore()
			return err
		}
	}

	// Only the directions this call debited, and for those the rate on qosData is exactly what was
	// taken. The other direction is left as recorded -- the rates on a stored QosData are not a
	// record of what was charged.
	var ulDebit, dlDebit *string
	if ulExist {
		taken := qosData.GetGbrUl()
		ulDebit = &taken
	}
	if dlExist {
		taken := qosData.GetGbrDl()
		dlDebit = &taken
	}
	policy.mergeGbrDebit(qosData.GetQosId(), ulDebit, dlDebit)
	return nil
}

// SharedGuarantee is what the holders of a PCC rule that several media share ask to be guaranteed in one
// direction. Explicit is the largest guaranteed rate any of them asks for, in Kbps, which is granted in full or
// refused. Implicit is the largest maximum rate any asks for without asking for a guaranteed rate, which
// DebitForAuthorizedQos guarantees as far as the budget goes: so it is here, but never below Explicit.
type SharedGuarantee struct {
	Asked    bool
	Explicit float64
	Implicit float64
}

// ReauthorizeSharedQos sets the guaranteed rates of qosData, the QoS data of a rule several media share, to
// what its holders ask (see SharedGuarantee), and replaces what the QoS data id holds of the aggregate budget
// with them: the previous debit is given back first, so a rule whose rates change is charged for the new rates
// once rather than for both. If they cannot be granted, the budget and the ledger are left as they were and
// qosData is not to be stored. The caller holds PolicyMu.
func (policy *UeSmPolicyData) ReauthorizeSharedQos(qosData *models.QosData, ul, dl SharedGuarantee) error {
	restore := policy.snapshotRemainGbr()
	prior, hadPrior := policy.takeGbrDebit(qosData.GetQosId())
	IncreaseRamainBitRate(policy.RemainGbrUL, prior.ul)
	IncreaseRamainBitRate(policy.RemainGbrDL, prior.dl)
	grantedUl, errUl := grantGuarantee(policy.RemainGbrUL, ul)
	grantedDl, errDl := grantGuarantee(policy.RemainGbrDL, dl)
	if err := errors.Join(errUl, errDl); err != nil {
		restore()
		if hadPrior {
			policy.recordGbrDebit(qosData.GetQosId(), prior.ul, prior.dl)
		}
		return err
	}
	var ulDebit, dlDebit *string
	qosData.UnsetGbrUl()
	qosData.UnsetGbrDl()
	if ul.Asked {
		rate := ConvertBitRateToString(grantedUl)
		qosData.SetGbrUl(rate)
		ulDebit = &rate
	}
	if dl.Asked {
		rate := ConvertBitRateToString(grantedDl)
		qosData.SetGbrDl(rate)
		dlDebit = &rate
	}
	policy.mergeGbrDebit(qosData.GetQosId(), ulDebit, dlDebit)
	return nil
}

// grantGuarantee takes from remain, the budget of one direction (nil when there is none), what g asks to be
// guaranteed, and returns what it took.
func grantGuarantee(remain *float64, g SharedGuarantee) (float64, error) {
	if !g.Asked {
		return 0, nil
	}
	want := max(g.Explicit, g.Implicit)
	if remain == nil {
		return want, nil
	}
	available := availableKbps(*remain)
	switch {
	case want <= available:
		*remain -= want
		return want, nil
	case g.Implicit > g.Explicit && available >= g.Explicit:
		// an implicit guarantee is cut down to what is left, as DebitForAuthorizedQos cuts it
		*remain -= available
		return available, nil
	default:
		return 0, fmt.Errorf("request BitRate exceed Dnn Aggregate BitRate of UE")
	}
}

// snapshotRemainGbr returns a function that puts both directions of the aggregate budget back
// to what they are now, for a debit that fails part-way. Restoring the values is exact, where
// crediting back the rate taken would go through its string form again: the rest of a budget taken
// to zero is recorded with ConvertBitRateToString's six decimals, not as the value subtracted. The
// caller holds PolicyMu across the snapshot and the restore.
func (policy *UeSmPolicyData) snapshotRemainGbr() (restore func()) {
	var ul, dl *float64
	if policy.RemainGbrUL != nil {
		v := *policy.RemainGbrUL
		ul = &v
	}
	if policy.RemainGbrDL != nil {
		v := *policy.RemainGbrDL
		dl = &v
	}
	return func() {
		if ul != nil {
			*policy.RemainGbrUL = *ul
		}
		if dl != nil {
			*policy.RemainGbrDL = *dl
		}
	}
}

// SnapshotForRollback returns a function that puts the session's policy state back to what it is now:
// the policy decision, the packet filter map, the aggregate budget with its debit ledger, and the
// identifier generators. It is for a request that changes several of them and has to leave none changed
// when it is refused part-way, such as an application session PATCH whose second media component does
// not fit the budget after its first was already replaced.
//
// The decision is restored into the struct the session already holds, so that whoever holds the pointer
// sees the restored decision, and its containers are cloned as CloneSmPolicyDecisionContainers clones them,
// which is as deep as the handlers write. The caller holds PolicyMu across the snapshot and the restore;
// see PolicyMu.
func (policy *UeSmPolicyData) SnapshotForRollback() (restore func()) {
	var decision *models.SmPolicyDecision
	if policy.PolicyDecision != nil {
		cloned := CloneSmPolicyDecisionContainers(*policy.PolicyDecision)
		decision = &cloned
	}
	packFilts := maps.Clone(policy.PackFiltMapToPccRuleId)
	debits := maps.Clone(policy.gbrDebits)
	baseArps := maps.Clone(policy.baseArps)
	dynamicRules := maps.Clone(policy.dynamicPccRules)
	outcomes := maps.Clone(policy.pccRuleOutcomes)
	refused := maps.Clone(policy.refusedData)
	accepted := maps.Clone(policy.acceptedData)
	restoreGbr := policy.snapshotRemainGbr()
	packFiltGen, pccRuleGen, chargingGen := policy.PackFiltIdGenarator, policy.PccRuleIdGenarator, policy.ChargingIdGenarator
	return func() {
		if decision != nil && policy.PolicyDecision != nil {
			// a clone again, so that the restore function can be used more than once
			*policy.PolicyDecision = CloneSmPolicyDecisionContainers(*decision)
		}
		policy.PackFiltMapToPccRuleId = maps.Clone(packFilts)
		policy.gbrDebits = maps.Clone(debits)
		policy.baseArps = maps.Clone(baseArps)
		policy.dynamicPccRules = maps.Clone(dynamicRules)
		policy.pccRuleOutcomes = maps.Clone(outcomes)
		policy.refusedData = maps.Clone(refused)
		policy.acceptedData = maps.Clone(accepted)
		restoreGbr()
		policy.PackFiltIdGenarator, policy.PccRuleIdGenarator, policy.ChargingIdGenarator = packFiltGen, pccRuleGen, chargingGen
	}
}

// BaseArp returns the ARP qosId had before the pre-emption its holders suggest was applied, as
// SetBaseArp recorded it. The caller holds PolicyMu.
func (policy *UeSmPolicyData) BaseArp(qosId string) (models.Arp, bool) {
	arp, ok := policy.baseArps[qosId]
	return arp, ok
}

// SetBaseArp records arp as the ARP qosId has before the pre-emption its holders suggest is
// applied. arp is kept as given, so the caller passes a copy that nothing else changes. The caller
// holds PolicyMu.
func (policy *UeSmPolicyData) SetBaseArp(qosId string, arp models.Arp) {
	if policy.baseArps == nil {
		policy.baseArps = make(map[string]models.Arp)
	}
	policy.baseArps[qosId] = arp
}

// RemainingGbrKbps renders what is left of each direction of the aggregate budget, for logging.
//
// The caller holds PolicyMu, which every writer of the budget holds. And nil is rendered rather than
// dereferenced: a session with no aggregate GBR has a nil budget, which
// DecreaseRamainBitRate treats as unlimited -- it accepts the request and returns the rate -- so the
// log line that followed it used to panic on exactly the requests it had just allowed.
func (policy *UeSmPolicyData) RemainingGbrKbps() (ul, dl string) {
	render := func(remain *float64) string {
		if remain == nil {
			return "unlimited"
		}
		return fmt.Sprintf("%.2f Kbps", *remain)
	}
	return render(policy.RemainGbrUL), render(policy.RemainGbrDL)
}

// recordGbrDebit records what was taken for qosId, so IncreaseRemainGBR can give back exactly
// that. The caller holds PolicyMu.
func (policy *UeSmPolicyData) recordGbrDebit(qosId, gbrUl, gbrDl string) {
	if gbrUl == "" && gbrDl == "" {
		return
	}
	if policy.gbrDebits == nil {
		policy.gbrDebits = make(map[string]gbrDebit)
	}
	policy.gbrDebits[qosId] = gbrDebit{ul: gbrUl, dl: gbrDl}
}

// Increase remain Bit Rate and returns original Bit Rate
func IncreaseRamainBitRate(remainBitRate *float64, reqBitRate string) (orig *float64) {
	if remainBitRate != nil && reqBitRate != "" {
		bitRate, err := ConvertBitRateToKbps(reqBitRate)
		if err == nil {
			orig = new(float64)
			*orig = *remainBitRate
			*remainBitRate += bitRate
		}
	}
	return
}

// DecreaseRemainGBR takes the guaranteed rates req asks for from the aggregate budget, records what
// it took against qosId so IncreaseRemainGBR can give back exactly that, and returns the rates. The
// debit and the record are one transaction inside the caller's PolicyMu region: recorded separately,
// a release of the same id between the two would find nothing to credit, and the record written
// afterwards would hold a debit for a rule already gone.
//
// The caller holds PolicyMu and this does not take it: a handler's locked region reaches here, and
// a sync.RWMutex is not reentrant. See the PolicyMu field's comment.
func (policy *UeSmPolicyData) DecreaseRemainGBR(qosId string, req *models.RequestedQos) (gbrDl, gbrUl string, err error) {
	gbrDl, gbrUl, err = policy.debitRequestedGbr(req)
	if err == nil {
		policy.recordGbrDebit(qosId, gbrUl, gbrDl)
	}
	return gbrDl, gbrUl, err
}

// SeedRemainGbr sets the aggregate budget a session starts with, nil for a direction that has none.
// Both directions are set under PolicyMu in one step: the session is already published when it is
// seeded, so a handler can reach it in between, and an unlocked write would race the locked reads
// and could show it one direction seeded and the other not.
func (policy *UeSmPolicyData) SeedRemainGbr(ul, dl *float64) {
	policy.PolicyMu.Lock()
	defer policy.PolicyMu.Unlock()
	policy.RemainGbrUL = ul
	policy.RemainGbrDL = dl
}

// debitRequestedGbr is DecreaseRemainGBR without the ledger write; the caller records what it took.
func (policy *UeSmPolicyData) debitRequestedGbr(req *models.RequestedQos) (gbrDl, gbrUl string, err error) {
	if req == nil {
		return "", "", nil
	}
	// A guaranteed rate is budgeted for a GBR flow, which the standardised set settles. The 5QI is
	// the one the SMF supplied in the UE's resource request.
	if IsStandardisedGbr5QI(req.GetVar5qi()) {
		err = DecreaseRamainBitRate(policy.RemainGbrDL, req.GetGbrDl())
		if err != nil {
			return
		}
		gbrDl = req.GetGbrDl()
		err = DecreaseRamainBitRate(policy.RemainGbrUL, req.GetGbrUl())
		if err != nil {
			// Both directions or neither. The downlink has already been taken at this point, and a
			// caller that gives up here without putting it back leaves the budget permanently short
			// by that much -- the create arm in producer/smpolicy.go is exactly such a caller.
			// Undoing it here makes the operation atomic for every caller rather than for each one
			// that remembers.
			IncreaseRamainBitRate(policy.RemainGbrDL, gbrDl)
			gbrDl = ""
			return
		}
		gbrUl = req.GetGbrUl()
	}
	return
}

// availableKbps is what a budget has to grant: nothing when it is below zero, as a rule restored after the SMF
// refused its modification can leave it (see restoreGbrDebit).
func availableKbps(remain float64) float64 {
	return max(remain, 0)
}

// Decrease remain Bit Rate
func DecreaseRamainBitRate(remainBitRate *float64, reqBitRate string) error {
	if reqBitRate != "" {
		bitRate, err := ConvertBitRateToKbps(reqBitRate)
		if err != nil {
			return err
		}
		if remainBitRate != nil {
			if availableKbps(*remainBitRate) < bitRate {
				return fmt.Errorf("request BitRate exceed Dnn Aggregate BitRate of UE")
			}
			*remainBitRate -= bitRate
		}
	}
	return nil
}

// DecreaseRamainBitRateToZero takes what the budget has to grant and returns it. A budget below zero grants a
// zero rate and stays as it is: what it is short of is still owed.
func DecreaseRamainBitRateToZero(remainBitRate *float64) string {
	if remainBitRate != nil {
		granted := availableKbps(*remainBitRate)
		*remainBitRate -= granted
		return ConvertBitRateToString(granted)
	}
	return ""
}

// returns AM Policy which AccessType and plmnId match
func (ue *UeContext) FindAMPolicy(anType models.AccessType, plmnId *models.PlmnIdNid) *UeAMPolicyData {
	if ue == nil || plmnId == nil {
		return nil
	}
	for _, amPolicy := range ue.AMPolicyData {
		if amPolicy.AccessType == anType && reflect.DeepEqual(amPolicy.ServingPlmn, *plmnId) {
			return amPolicy
		}
	}
	return nil
}

// Return App Session Id with format "ue.Supi-%d" which be allocated
func (ue *UeContext) AllocUeAppSessionId(context *PCFContext) string {
	var allocID int64
	var err error
	if allocID, err = ue.AppSessionIDGenerator.Allocate(); err != nil {
		logger.CtxLog.Warnf("allocate AppSessionId error: %+v", err)
		return ""
	}
	appSessionID := fmt.Sprintf("%s-%d", ue.Supi, allocID)
	return appSessionID
}

// returns SM Policy by IPv4
func (ue *UeContext) SMPolicyFindByIpv4(v4 string) *UeSmPolicyData {
	ue.SmPolicyDataMu.RLock()
	defer ue.SmPolicyDataMu.RUnlock()

	for _, smPolicy := range ue.SmPolicyData {
		if smPolicy.PolicyContext.GetIpv4Address() == v4 {
			return smPolicy
		}
	}
	return nil
}

// returns SM Policy by IPv6
func (ue *UeContext) SMPolicyFindByIpv6(v6 string) *UeSmPolicyData {
	ue.SmPolicyDataMu.RLock()
	defer ue.SmPolicyDataMu.RUnlock()

	for _, smPolicy := range ue.SmPolicyData {
		if smPolicy.PolicyContext.GetIpv6AddressPrefix() == v6 {
			return smPolicy
		}
	}
	return nil
}

// returns SM Policy by IPv4
func (ue *UeContext) SMPolicyFindByIdentifiersIpv4(
	v4 string, sNssai *models.Snssai, dnn string, ipDomain string,
) *UeSmPolicyData {
	ue.SmPolicyDataMu.RLock()
	defer ue.SmPolicyDataMu.RUnlock()
	for id, smPolicy := range ue.SmPolicyData {
		policyContext := smPolicy.PolicyContext
		if policyContext.GetIpv4Address() != v4 {
			continue
		}
		if dnn != "" && policyContext.GetDnn() != dnn {
			continue
		}
		if ipDomain != "" && policyContext.GetIpDomain() != "" && policyContext.GetIpDomain() != ipDomain {
			continue
		}
		// Dereferenced before the comparison. SmPolicyContextData.SliceInfo is an Snssai and the
		// caller's is an *Snssai, and reflect.DeepEqual is false for values of distinct types
		// whatever they hold — so this guard used to discard every session, and an application
		// function that named a slice could never bind to one.
		if sNssai != nil && !reflect.DeepEqual(*sNssai, policyContext.GetSliceInfo()) {
			continue
		}

		logger.CtxLog.Debugf("smPolicy[%s] matched for IPv4: %s", id, v4)
		return smPolicy
	}

	logger.CtxLog.Debugf(
		"no matching SMPolicy found for IPv4: %s, DNN: %s, IPDomain: %s, S-NSSAI: %+v",
		v4, dnn, ipDomain, sNssai)
	return nil
}

// returns SM Policy by IPv6
func (ue *UeContext) SMPolicyFindByIdentifiersIpv6(v6 string, sNssai *models.Snssai, dnn string) *UeSmPolicyData {
	ue.SmPolicyDataMu.RLock()
	defer ue.SmPolicyDataMu.RUnlock()

	for _, smPolicy := range ue.SmPolicyData {
		policyContext := smPolicy.PolicyContext
		if policyContext.GetIpv6AddressPrefix() == v6 {
			if dnn != "" && policyContext.GetDnn() != dnn {
				continue
			}
			// Dereferenced before the comparison. SmPolicyContextData.SliceInfo is an Snssai and the
			// caller's is an *Snssai, and reflect.DeepEqual is false for values of distinct types
			// whatever they hold — so this guard used to discard every session, and an application
			// function that named a slice could never bind to one.
			if sNssai != nil && !reflect.DeepEqual(*sNssai, policyContext.GetSliceInfo()) {
				continue
			}
			return smPolicy
		}
	}
	return nil
}

// AppSessionIdStore -
type AppSessionIdStore struct {
	AppSessionContext models.AppSessionContext
	AppSessionId      string
}

var AppSessionContextStore []AppSessionIdStore

// BdtPolicyData_store -
var (
	BdtPolicyData_store    []models.BdtPolicyData
	CreateFailBdtDateStore []models.BdtData
)

// Convert bitRate string to float64 with uint Kbps
func ConvertBitRateToKbps(bitRate string) (kBitRate float64, err error) {
	list := strings.Split(bitRate, " ")
	if len(list) != 2 {
		err = fmt.Errorf("bitRate format error")
		return 0, err
	}
	// parse exponential value with 2 as base
	exp := 0.0
	switch list[1] {
	case "Tbps":
		exp = 30.0
	case "Gbps":
		exp = 20.0
	case "Mbps":
		exp = 10.0
	case "Kbps":
		exp = 0.0
	case "bps":
		exp = -10.0
	default:
		err = fmt.Errorf("bitRate format error")
		return 0, err
	}
	// parse value from string to float64
	kBitRate, err = strconv.ParseFloat(list[0], 64)
	if err == nil {
		kBitRate = kBitRate * math.Pow(2, exp)
	} else {
		kBitRate = 0.0
	}
	return kBitRate, err
}

// Convert bitRate from float64 to String
func ConvertBitRateToString(kBitRate float64) (bitRate string) {
	return fmt.Sprintf("%f Kbps", kBitRate)
}
