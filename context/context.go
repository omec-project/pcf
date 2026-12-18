// SPDX-FileCopyrightText: 2021 Open Networking Foundation <info@opennetworking.org>
// Copyright 2019 free5GC.org
// SPDX-FileCopyrightText: 2024 Canonical Ltd.
// SPDX-License-Identifier: Apache-2.0
//

package context

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/omec-project/openapi/v2/models"
	"github.com/omec-project/pcf/factory"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/util/idgenerator"
)

var pcfCtx *PCFContext

func init() {
	pcfCtx = new(PCFContext)
	pcfCtx.Name = "pcf"
	pcfCtx.UriScheme = models.URISCHEME_HTTPS
	pcfCtx.TimeFormat = "2006-01-02 15:04:05"
	pcfCtx.DefaultBdtRefId = "BdtPolicyId-"
	pcfCtx.NfService = make(map[models.ServiceName]models.NFService)
	pcfCtx.PcfServiceUris = make(map[models.ServiceName]string)
	pcfCtx.PcfSuppFeats = make(map[models.ServiceName]SupportedFeature)
	pcfCtx.BdtPolicyIDGenerator = idgenerator.NewGenerator(1, math.MaxInt64)
}

type PCFContext struct {
	NfId            string
	Name            string
	UriScheme       models.UriScheme
	BindingIPv4     string
	RegisterIPv4    string
	Key             string
	PEM             string
	TimeFormat      string
	DefaultBdtRefId string
	NfService       map[models.ServiceName]models.NFService
	PcfServiceUris  map[models.ServiceName]string
	PcfSuppFeats    map[models.ServiceName]SupportedFeature
	NrfUri          string
	DefaultUdrURI   string
	// UePool          map[string]*UeContext
	UePool sync.Map
	// Bdt Policy related
	BdtPolicyPool        sync.Map
	BdtPolicyIDGenerator *idgenerator.IDGenerator
	// App Session related
	AppSessionPool sync.Map
	// AMF Status Change Subscription related
	AMFStatusSubsData     sync.Map // map[string]AMFStatusSubscriptionData; subscriptionID as key
	NfStatusSubscriptions sync.Map // map[NfInstanceID]models.NrfSubscriptionData.SubscriptionId

	SBIPort int
	// lock
	DefaultUdrURILock        sync.RWMutex
	EnableNrfCaching         bool
	NrfCacheEvictionInterval time.Duration
}

type AMFStatusSubscriptionData struct {
	AmfUri       string
	AmfStatusUri string
	GuamiList    []models.Guami
}

type AppSessionData struct {
	AppSessionContext *models.AppSessionContext
	// (compN/compN-subCompN/appId-%s) map to PccRule
	RelatedPccRuleIds    map[string]string
	PccRuleIdMapToCompId map[string]string
	// related Session
	SmPolicyData *UeSmPolicyData
	// EventSubscription
	Events   map[models.AfEventPcf]models.AfNotifMethod
	EventUri string
	// UsageMonitoringId identifies the usage monitoring data of the sponsored connectivity the session has its
	// PCC rules monitored for, empty if it has none. It is guarded by the SM policy's PolicyMu.
	UsageMonitoringId string

	AppSessionId string

	// unboundMu guards the AppSessionContext of a session that has no SM policy, a background data transfer
	// session; see StateLock.
	unboundMu sync.Mutex
}

// StateLock returns the lock that guards the session's AppSessionContext and event subscription. A session
// bound to an SM policy is guarded by the policy's PolicyMu, which its handlers already hold while they
// change both the policy and the session. A background data transfer session has no SM policy and is guarded
// by a lock of its own, so that concurrent modifications of it are serialized too.
//
// The lock is not held across a request to another NF: a handler works out what it needs from such a request
// first, and then publishes the result under the lock.
func (s *AppSessionData) StateLock() sync.Locker {
	if s.SmPolicyData != nil {
		return &s.SmPolicyData.PolicyMu
	}
	return &s.unboundMu
}

// PCF_Self Create new PCF context
func PCF_Self() *PCFContext {
	return pcfCtx
}

func GetUri(name models.ServiceName) string {
	return pcfCtx.PcfServiceUris[name]
}

var (
	PolicyAuthorizationUri = "/npcf-policyauthorization/v1/app-sessions/"
	SmUri                  = "/npcf-smpolicycontrol/v1"
	CheckNotifiUri         = "/npcf-callback/v1/nudr-notify/"
)

// DefaultBdtRefId BdtPolicy default value
const DefaultBdtRefId = "BdtPolicyId-"

func (c *PCFContext) GetIPv4Uri() string {
	return fmt.Sprintf("%s://%s:%d", c.UriScheme, c.RegisterIPv4, c.SBIPort)
}

// InitNFService Init NfService with supported service list and version of services
func (c *PCFContext) InitNFService(serviceList []factory.Service, version string) {
	tmpVersion := strings.Split(version, ".")
	versionUri := "v" + tmpVersion[0]
	for index, service := range serviceList {
		name := models.ServiceName(service.ServiceName)
		ipEndPoints := models.NewIpEndPoint()
		ipEndPoints.SetIpv4Address(c.RegisterIPv4)
		ipEndPoints.SetTransport(models.TRANSPORTPROTOCOL_TCP)
		ipEndPoints.SetPort(int32(c.SBIPort))
		c.NfService[name] = models.NFService{
			ServiceInstanceId: strconv.Itoa(index),
			ServiceName:       name,
			Versions: []models.NFServiceVersion{
				{
					ApiFullVersion:  version,
					ApiVersionInUri: versionUri,
				},
			},
			Scheme:            c.UriScheme,
			NfServiceStatus:   models.NFSERVICESTATUS_REGISTERED,
			ApiPrefix:         new(c.GetIPv4Uri()),
			IpEndPoints:       []models.IpEndPoint{*ipEndPoints},
			SupportedFeatures: new(service.SuppFeat),
		}
	}
}

// NewPCFUe Allocate PCF Ue with supi and add to pcf Context and returns allocated ue
func (c *PCFContext) NewPCFUe(Supi string) (*UeContext, error) {
	if strings.HasPrefix(Supi, "imsi-") {
		newUeContext := &UeContext{}
		newUeContext.SmPolicyData = make(map[string]*UeSmPolicyData)
		newUeContext.AMPolicyData = make(map[string]*UeAMPolicyData)
		newUeContext.PolAssociationIDGenerator = 1
		newUeContext.AppSessionIDGenerator = idgenerator.NewGenerator(1, math.MaxInt64)
		newUeContext.Supi = Supi
		c.UePool.Store(Supi, newUeContext)
		return newUeContext, nil
	} else {
		return nil, fmt.Errorf(" add Ue context fail ")
	}
}

// AllocBdtPolicyID Return Bdt Policy ID with format "BdtPolicyId-%d" which be allocated
func (c *PCFContext) AllocBdtPolicyID() (bdtPolicyID string, err error) {
	var allocID int64
	if allocID, err = c.BdtPolicyIDGenerator.Allocate(); err != nil {
		logger.CtxLog.Warnf("allocate pathID error: %+v", err)
		return "", err
	}

	bdtPolicyID = fmt.Sprintf("BdtPolicyId-%d", allocID)
	return bdtPolicyID, nil
}

// PCFUeFindByPolicyId Find PcfUe which the policyId belongs to
func (c *PCFContext) PCFUeFindByPolicyId(PolicyId string) *UeContext {
	before, _, ok := strings.CutLast(PolicyId, "-")
	if !ok {
		return nil
	}
	supi := before
	if supi != "" {
		if value, ok := c.UePool.Load(supi); ok {
			ueContext := value.(*UeContext)
			return ueContext
		}
	}
	return nil
}

// PCFUeFindByAppSessionId Find PcfUe which the AppSessionId belongs to
func (c *PCFContext) PCFUeFindByAppSessionId(appSessionId string) *UeContext {
	before, _, ok := strings.CutLast(appSessionId, "-")
	if !ok {
		return nil
	}
	supi := before
	if supi != "" {
		if value, ok := c.UePool.Load(supi); ok {
			ueContext := value.(*UeContext)
			return ueContext
		}
	}
	return nil
}

// PcfUeFindByIPv4 Find PcfUe which Ipv4 belongs to
func (c *PCFContext) PcfUeFindByIPv4(v4 string) *UeContext {
	var ue *UeContext
	c.UePool.Range(func(key, value any) bool {
		ue = value.(*UeContext)
		if ue.SMPolicyFindByIpv4(v4) != nil {
			return false
		} else {
			return true
		}
	})

	return ue
}

// PcfUeFindByIPv6 Find PcfUe which Ipv6 belongs to
func (c *PCFContext) PcfUeFindByIPv6(v6 string) *UeContext {
	var ue *UeContext
	c.UePool.Range(func(key, value any) bool {
		ue = value.(*UeContext)
		if ue.SMPolicyFindByIpv6(v6) != nil {
			return false
		} else {
			return true
		}
	})

	return ue
}

// Find SMPolicy with AppSessionContext
func ueSMPolicyFindByAppSessionContext(ue *UeContext, req *models.AppSessionContextReqData) (*UeSmPolicyData, error) {
	var policy *UeSmPolicyData
	var err error

	sliceInfo, _ := req.GetSliceInfoOk()
	if req.GetUeIpv4() != "" {
		policy = ue.SMPolicyFindByIdentifiersIpv4(req.GetUeIpv4(), sliceInfo, req.GetDnn(), req.GetIpDomain())
		if policy == nil {
			err = fmt.Errorf("can't find Ue with Ipv4[%s]", req.GetUeIpv4())
		}
	} else if req.GetUeIpv6() != "" {
		policy = ue.SMPolicyFindByIdentifiersIpv6(req.GetUeIpv6(), sliceInfo, req.GetDnn())
		if policy == nil {
			err = fmt.Errorf("can't find Ue with Ipv6 prefix[%s]", req.GetUeIpv6())
		}
	} else {
		// TODO: find by MAC address
		err = fmt.Errorf("ue finding by MAC address does not support")
	}
	return policy, err
}

// SessionBinding from application request to get corresponding Sm policy
func (c *PCFContext) SessionBinding(req *models.AppSessionContextReqData) (*UeSmPolicyData, error) {
	var selectedUE *UeContext
	var policy *UeSmPolicyData
	var err error

	// Every parameter the request provides has to match the PDU session, the UE identity among them
	// (TS 29.513 clause 6.2), so a request that names a SUPI binds only to a session of that UE, and
	// to none if the PCF has no UE with it.
	if supi := req.GetSupi(); supi != "" {
		val, exist := c.UePool.Load(supi)
		if !exist {
			return nil, fmt.Errorf("no UE with the SUPI the request names")
		}
		selectedUE = val.(*UeContext)
		if !gpsiMatches(selectedUE, req.GetGpsi()) {
			return nil, fmt.Errorf("the GPSI the request names is not that of the UE its SUPI names")
		}
	}

	if req.GetGpsi() != "" && selectedUE == nil {
		c.UePool.Range(func(key, value any) bool {
			ue := value.(*UeContext)
			if ue.Gpsi == req.GetGpsi() {
				selectedUE = ue
				return false
			}
			return true
		})
	}

	if selectedUE != nil {
		policy, err = ueSMPolicyFindByAppSessionContext(selectedUE, req)
	} else {
		// Stop at the first UE holding a matching session. Carrying on would let every UE visited
		// after it overwrite the result, leaving whichever UE the pool visits last. A UE whose GPSI
		// is not the one the request names is no candidate.
		c.UePool.Range(func(key, value any) bool {
			ue := value.(*UeContext)
			if !gpsiMatches(ue, req.GetGpsi()) {
				return true
			}
			policy, err = ueSMPolicyFindByAppSessionContext(ue, req)
			return policy == nil
		})
	}
	if policy == nil && err == nil {
		err = fmt.Errorf("no SM policy found")
	}
	return policy, err
}

// gpsiMatches reports whether a GPSI an AF request names can be that of ue. The UE identity is
// compared only if available (TS 29.513 clause 6.2), so a request that names none, or a UE whose
// GPSI the PCF never learned, does not conflict.
func gpsiMatches(ue *UeContext, gpsi string) bool {
	return gpsi == "" || ue.Gpsi == "" || ue.Gpsi == gpsi
}

// SetDefaultUdrURI ... function to set DefaultUdrURI
func (c *PCFContext) SetDefaultUdrURI(uri string) {
	c.DefaultUdrURILock.Lock()
	defer c.DefaultUdrURILock.Unlock()
	c.DefaultUdrURI = uri
}

func (c *PCFContext) NewAmfStatusSubscription(subscriptionID string, subscriptionData AMFStatusSubscriptionData) {
	c.AMFStatusSubsData.Store(subscriptionID, subscriptionData)
}
