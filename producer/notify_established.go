// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package producer

import (
	"errors"
	"maps"
	"reflect"
	"sort"
	"sync/atomic"
	"time"

	"github.com/omec-project/openapi/v2/models"
	pcfContext "github.com/omec-project/pcf/context"
	"github.com/omec-project/pcf/factory"
	"github.com/omec-project/pcf/internal/notifyevent"
	"github.com/omec-project/pcf/logger"
	"github.com/omec-project/pcf/metrics"
	"github.com/omec-project/pcf/polling"
	"github.com/omec-project/pcf/util"
)

// defaultPolicyNotificationRate bounds the notification fan-out when nothing is configured.
//
// Sized from the air interface rather than from this element: each notification ends in a radio
// reconfiguration for one subscriber, and on a satellite link the round trip alone is most of a
// second. Ten per second spreads a slice-wide change over a period the radio can absorb while
// still applying it in a time an operator would call immediate. A deployment should set this
// from its own link budget; measurement sizes the default, it does not decide whether the bound
// exists.
const defaultPolicyNotificationRate = 10

// maxConsecutiveNotifyFailures bounds how long a fan-out keeps trying against an SMF that is not
// answering. Each failed send can cost the HTTP client's full timeout, so a large slice-wide
// change would otherwise spend minutes discovering the same thing repeatedly.
const maxConsecutiveNotifyFailures = 3

// slowNotifyFailure is how long a send the SMF did answer must have taken to fail for it to count
// toward giving up. The bound caps the time spent on an SMF that cannot act, and the status does not
// say which case a failure is: the SD-Core SMF answers 503 at once for a session being released or
// one its user plane refuses, and only after its PFCP retries have run out, about nine seconds, when
// the user plane does not answer at all. Half the client timeout separates the two with room on both
// sides; that timeout is sendSMPolicyUpdateNotifyTimeout in notifyevent, 10 seconds, and the two
// move together. A variable so that tests can shorten it.
var slowNotifyFailure = 5 * time.Second

// sendNotification is a seam: the tests need to observe what was sent and to make sending fail,
// and the real one performs a synchronous HTTP request.
var sendNotification = notifyevent.SendSMPolicyUpdateNotification

func init() {
	// Registered here rather than wired from service: the polling package cannot import this one.
	polling.OnPolicyControlChanged = NotifyEstablishedSessions
}

// inFlight guards against a second fan-out starting while one is still running. A policy that
// changes twice in quick succession must not put two paced streams on the air interface at once,
// and the later one would be working from the same recomputed state anyway.
var inFlight atomic.Bool

// pendingNotification is one session that needs telling about a new policy.
type pendingNotification struct {
	notifyURI    string
	notification models.SmPolicyNotification
	// smPolicy and decision are held so the recomputed decision can be recorded once the SMF has
	// actually received it, and not before. See dispatchPaced.
	smPolicy *pcfContext.UeSmPolicyData
	decision *models.SmPolicyDecision
	// basedOn is the decision the merge was computed from, kept so the dispatcher can tell whether
	// anything replaced it while this notification waited its turn.
	basedOn     *models.SmPolicyDecision
	arpPriority int32
	smPolicyID  string
}

// NotifyEstablishedSessions brings sessions that are already running onto a policy that has just
// changed, instead of leaving them on the one they were given until they next re-establish.
//
// It reaches slice-level policy only. The hook fires from the policy-control poll, so a change to
// a network slice's PCC rules is seen, and a change to a **subscriber's** QoS is not: per-IMSI
// session rules come from a different endpoint (`/nfconfig/qos/{dnn}/{imsi}`), fetched per session
// on demand rather than polled, so nothing here notices when one changes. An operator editing a
// device group's 5QI, ARP or session AMBR therefore still waits for the subscriber to re-establish.
//
// Closing that is not a matter of removing the gate: there is no cached per-IMSI QoS to compare
// against, so detecting a change would mean fetching every established subscriber's rules on every
// poll — one HTTP request per session every five seconds. The recompute below already costs one
// such request per session, which is why it runs off the poll goroutine; doing it unconditionally
// would put that cost on every poll instead of on every policy change.
//
// Only sessions whose decision actually differs are notified. A configuration change that leaves
// a session's authorized parameters alone costs nothing to skip and a radio reconfiguration to
// send.
func NotifyEstablishedSessions() {
	// The guard is taken before recomputing, not after.
	//
	// Recomputing writes each changed session's new decision into the context. Doing that and
	// then finding the guard already held would leave the sessions holding decisions the SMF was
	// never told about, and the next comparison would match — so the change would be invisible
	// from then on, and the reassurance that it "will be picked up by the next change" would be
	// exactly wrong.
	if !inFlight.CompareAndSwap(false, true) {
		logger.SMpolicyLog.Warnf("a policy notification fan-out is already running; this change will be recomputed when it finishes")
		return
	}

	// Everything below runs off the caller's goroutine, recompute included.
	//
	// The caller is the configuration poll loop, a single serial goroutine, and both halves of
	// this are slow for the same reason: they are per-session network work. Recomputing a
	// session's decision calls polling.GetImsiSessionRules, which is an HTTP GET to the webconsole
	// with a five second timeout — one per established session — and the paced dispatch that
	// follows takes minutes by design. Doing either inline would stop the PCF seeing any
	// configuration change for as long as it ran, and a degraded webconsole would both cause that
	// and be the thing the PCF could no longer poll.
	go func() {
		defer inFlight.Store(false)

		pending := recomputeChangedSessions()
		if len(pending) == 0 {
			logger.SMpolicyLog.Debugln("policy changed but no established session's decision moved")
			return
		}

		// Highest allocation and retention priority first. TS 23.501 clause 5.7.2.2: the ARP
		// priority range is 1 to 15 with 1 as the highest, so this is ascending. If sessions must
		// wait, the ones being promoted are not the ones at the back of the queue.
		sortByPriority(pending)

		dispatchPaced(pending)
	}()
}

// sortByPriority orders the fan-out so the most important sessions are notified first.
//
// TS 23.501 clause 5.7.2.2: the ARP priority range is 1 to 15 with 1 as the highest, so this is
// ascending. Stable, so sessions at equal priority are not reshuffled between polls.
func sortByPriority(pending []pendingNotification) {
	sort.SliceStable(pending, func(i, j int) bool {
		return pending[i].arpPriority < pending[j].arpPriority
	})
}

// recomputeChangedSessions rebuilds the slice-derived part of each established session's decision
// against the new policy and returns the sessions whose decision moved.
//
// Only the five fields the slice policy contributes are replaced. Everything else in a stored
// decision is per-session and cannot be rebuilt from configuration: SuppFeat was negotiated with
// the SMF that created the session, PolicyCtrlReqTriggers tells that SMF what to report on, and
// Online, Offline and the IP indices came from the subscriber's UDR record. Rebuilding a whole
// decision from the slice policy would silently drop all of it, and would also make every session
// differ from its stored decision on every edit — so the comparison below would stop meaning
// anything and every session would be notified with a downgraded policy.
//
// This is why the merge starts from a copy of what is stored rather than listing what to carry
// over: a field nobody here knows about is preserved by construction.
//
// The stored policy context is the input, which is what makes a Session-AMBR change invisible
// here: it arrived from the SMF at policy-create time, sourced from subscription data, and is not
// part of the polled configuration. Only what the slice policy contributes can change.
func recomputeChangedSessions() []pendingNotification {
	var pending []pendingNotification

	pcfContext.PCF_Self().UePool.Range(func(_, value any) bool {
		ue, ok := value.(*pcfContext.UeContext)
		if !ok {
			return true
		}

		// Snapshot the map under its lock, then work outside it. Iterating while a session is
		// created or released elsewhere is a fatal runtime error, and the work below is long
		// enough — recomputing a decision per session — that holding the lock across it would
		// stall session setup for every subscriber on this UE.
		ue.SmPolicyDataMu.RLock()
		sessions := make(map[string]*pcfContext.UeSmPolicyData, len(ue.SmPolicyData))
		maps.Copy(sessions, ue.SmPolicyData)
		ue.SmPolicyDataMu.RUnlock()

		for smPolicyID, smPolicy := range sessions {
			if smPolicy == nil || smPolicy.PolicyContext == nil {
				continue
			}
			// Through the accessor: the poll loop's own store writes this pointer, so even
			// reading it to test for nil is a read that needs the lock.
			if smPolicy.PolicyDecisionPointer() == nil {
				continue
			}

			// A session an application function is managing is left alone. The AF installs its own
			// PCC rules, QoS data and charging data into this same decision, and nothing in the data model records
			// which entries came from the AF and which from the slice policy — so replacing the
			// slice-derived part would take the AF's rules with it, stranding the app-session that
			// still references them and never crediting its GBR back. Reaching these sessions needs
			// provenance the decision does not yet carry.
			if smPolicy.HasAppSessions() {
				logger.SMpolicyLog.Infof("session %s is managed by an application function; leaving its policy alone",
					smPolicyID)
				continue
			}

			ctx := smPolicy.PolicyContext
			sliceInfo := ctx.GetSliceInfo()

			// A session with nowhere to send a notification is not recomputed at all. Updating what
			// is stored and then finding there is no URI would leave the session holding a decision
			// it was never told about, and the next comparison would match, so the discrepancy would
			// never be visible again.
			notifyURI := ctx.GetNotificationUri()
			if notifyURI == "" {
				logger.SMpolicyLog.Warnf("session %s has no notification URI; it cannot be told about a policy change",
					smPolicyID)
				continue
			}

			subsSessAmbr, _ := ctx.GetSubsSessAmbrOk()
			subsDefQos, _ := ctx.GetSubsDefQosOk()
			recomputed, problem := buildSmPolicyDecision(
				ue.Supi, sliceInfo, ctx.GetDnn(), subsSessAmbr, subsDefQos)
			if problem != nil || recomputed == nil {
				logger.SMpolicyLog.Warnf("could not recompute policy for session %s: %v",
					smPolicyID, problem)
				continue
			}

			// Compared under the session's policy lock, and only from here: the recompute above
			// can reach the webconsole, and a read lock held across that would stall every
			// application-function request for this session behind a network call.
			//
			// DeepEqual walks the stored decision's SessRules, PccRules, QosDecs, TraffContDecs
			// and ChgDecs, and walks them *furthest* for a session whose policy did not change,
			// because it only stops early where it finds a difference. So one slice's
			// configuration edit reads every other session's maps to the end while the AF
			// handlers write into those same maps, and a Go map read concurrent with a map write
			// takes the process down.
			smPolicy.PolicyMu.RLock()
			merged := mergeSliceDerived(smPolicy.PolicyDecision, recomputed)
			unchanged := reflect.DeepEqual(*smPolicy.PolicyDecision, merged)
			basedOn := smPolicy.PolicyDecision
			var notified models.SmPolicyDecision
			if !unchanged {
				// Cloned here and not in the merge, so an unchanged session — which is most of
				// them on any one configuration edit — costs a comparison and nothing else.
				//
				// It has to happen before the lock is released: the merge carries the stored
				// decision's other containers over by reference, and this is what gets
				// marshalled during the send, with no lock held, while the AF handlers write
				// into them. `PolicyDecision.ChgDecs[chgID] = chgData` in the
				// sponsored-connectivity path is one such write.
				//
				// Cloned rather than deep-copied through JSON, which is the other option and is
				// used on these model types elsewhere in this package. A round trip that is not
				// perfectly faithful would make every later comparison differ for a reason that
				// never goes away, and a notification storm once per configuration change is a
				// worse failure than the sharing it fixes.
				merged = pcfContext.CloneSmPolicyDecisionContainers(merged)

				// What the SMF is sent withdraws what the slice policy dropped: a notification
				// is incremental, and the SMF removes an entry of a decision's maps only when it
				// is NULL (TS 29.512, clause 4.2.6.1). A rule dropped from the slice policy was
				// otherwise left in force at the SMF. The NULLs go in a copy of their own: the
				// merged decision is what is stored once the SMF has answered, and the next
				// comparison is against it. Read from the stored decision under this lock, as the
				// comparison above is.
				notified = pcfContext.CloneSmPolicyDecisionContainers(merged)
				withRemovals(&notified, droppedFromSlicePolicy(basedOn, &notified))
			}
			smPolicy.PolicyMu.RUnlock()

			if unchanged {
				continue
			}

			// Deliberately not stored here. The stored decision is what the next recompute
			// compares against, so writing it now and then failing to deliver would make the
			// change invisible from then on — the difference that would trigger a retry is the
			// one that has just been erased. It is recorded in dispatchPaced, once the SMF has
			// answered.
			decision := merged
			pending = append(pending, pendingNotification{
				notifyURI:   notifyURI,
				smPolicyID:  smPolicyID,
				smPolicy:    smPolicy,
				decision:    &decision,
				basedOn:     basedOn,
				arpPriority: defaultQosArpPriority(&decision),
				notification: models.SmPolicyNotification{
					ResourceUri: new(util.GetResourceUri(
						models.SERVICENAME_NPCF_SMPOLICYCONTROL, smPolicyID)),
					SmPolicyDecision: &notified,
				},
			})
		}
		return true
	})

	return pending
}

// droppedFromSlicePolicy is what a recompute of the slice policy withdraws from the stored decision:
// the PCC rules the recomputed decision no longer has, and the QoS, traffic-control and charging data
// that only those rules referred to.
//
// Rules and data keep their identifiers for as long as they are configured, so a key the recomputed
// decision lacks is a rule that was dropped. Its data is withdrawn with it unless a rule that stays
// referred to it as well (TS 29.512 clause 4.2.6.1).
//
// A dropped rule that carries the default flow is not among them: mergeSliceDerived keeps it in the
// recomputed decision. The caller holds the session's policy lock.
func droppedFromSlicePolicy(stored, recomputed *models.SmPolicyDecision) *models.SmPolicyDecision {
	dropped := models.NewSmPolicyDecisionWithDefaults()
	stays := func(id string) bool {
		_, kept := recomputed.GetPccRules()[id]
		return kept
	}
	keptQos, keptTc, keptChg := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for id, rule := range stored.GetPccRules() {
		if rule == nil || !stays(id) {
			continue
		}
		for _, ref := range rule.GetRefQosData() {
			keptQos[ref] = true
		}
		for _, ref := range rule.GetRefTcData() {
			keptTc[ref] = true
		}
		for _, ref := range rule.GetRefChgData() {
			keptChg[ref] = true
		}
	}
	pccRules := map[string]*models.PccRule{}
	qosDecs := map[string]*models.QosData{}
	traffContDecs := map[string]*models.TrafficControlData{}
	chgDecs := map[string]*models.ChargingData{}
	for id, rule := range stored.GetPccRules() {
		if rule == nil || stays(id) {
			continue
		}
		pccRules[id] = rule
		for _, ref := range rule.GetRefQosData() {
			if qos := stored.GetQosDecs()[ref]; qos != nil && !keptQos[ref] {
				qosDecs[ref] = qos
			}
		}
		for _, ref := range rule.GetRefTcData() {
			if tc := stored.GetTraffContDecs()[ref]; tc != nil && !keptTc[ref] {
				traffContDecs[ref] = tc
			}
		}
		for _, ref := range rule.GetRefChgData() {
			if chg := stored.GetChgDecs()[ref]; chg != nil && !keptChg[ref] {
				chgDecs[ref] = chg
			}
		}
	}
	dropped.SetPccRules(pccRules)
	dropped.SetQosDecs(qosDecs)
	dropped.SetTraffContDecs(traffContDecs)
	dropped.SetChgDecs(chgDecs)
	return dropped
}

// mergeSliceDerived returns the stored decision with only the slice-policy-derived fields taken
// from the recomputed one. See recomputeChangedSessions for why it copies rather than enumerates.
func mergeSliceDerived(stored, recomputed *models.SmPolicyDecision) models.SmPolicyDecision {
	keepDefaultFlowRule(stored, recomputed)
	merged := *stored
	merged.SessRules, _ = recomputed.GetSessRulesOk()
	merged.SetPccRules(recomputed.GetPccRules())
	merged.QosDecs, _ = recomputed.GetQosDecsOk()
	merged.TraffContDecs, _ = recomputed.GetTraffContDecsOk()
	// The PCC rules reference their charging data by an id the rule keeps for as long as it is
	// configured, so an edit to a rule's charging data alone leaves the PCC rules as they were.
	// Without this, such an edit would never reach an established session.
	merged.SetChgDecs(recomputed.GetChgDecs())

	// Only those five. Everything else is carried over from the stored decision by reference, so
	// what this returns is not safe to publish as it stands — see the clone at the call site.
	return merged
}

// keepDefaultFlowRule keeps in the recomputed decision the stored rule that carries the default flow when
// the slice policy no longer has it, with the data it refers to. Its QoS rule is the UE's default QoS rule,
// and a UE releases the PDU session when that is deleted (TS 24.501 clause 6.3.2.4, semantic errors in QoS
// operations, case 4), so the rule stays in force and the decision has to say so. For the same reason QoS
// data that has the default flow keeps it when the policy has that data without. The recomputed decision
// is a copy of the slice policy made for this session.
func keepDefaultFlowRule(stored, recomputed *models.SmPolicyDecision) {
	for id, rule := range stored.GetPccRules() {
		for _, ref := range rule.GetRefQosData() {
			if !stored.GetQosDecs()[ref].GetDefQosFlowIndication() {
				continue
			}
			if _, configured := recomputed.GetPccRules()[id]; !configured {
				recomputed.SetPccRules(withStored(recomputed.GetPccRules(), stored.GetPccRules(), id))
				recomputed.SetQosDecs(withStored(recomputed.GetQosDecs(), stored.GetQosDecs(), rule.GetRefQosData()...))
				recomputed.SetTraffContDecs(withStored(recomputed.GetTraffContDecs(), stored.GetTraffContDecs(), rule.GetRefTcData()...))
				recomputed.SetChgDecs(withStored(recomputed.GetChgDecs(), stored.GetChgDecs(), rule.GetRefChgData()...))
			} else if qos := recomputed.GetQosDecs()[ref]; qos != nil {
				qos.SetDefQosFlowIndication(true)
			}
		}
	}
}

// withStored adds to decs the stored entries of ids that it does not have.
func withStored[T any](decs, stored map[string]*T, ids ...string) map[string]*T {
	for _, id := range ids {
		if entry := stored[id]; entry != nil && decs[id] == nil {
			if decs == nil {
				decs = make(map[string]*T)
			}
			decs[id] = entry
		}
	}
	return decs
}

// dispatchPaced sends the notifications within the configured rate bound, and records each
// session's new decision only once the SMF has acknowledged it.
//
// The ordering is the whole point. The stored decision is what the next recompute compares
// against, so storing before delivery and then failing to deliver would leave the session holding
// a policy the SMF never received — and the difference that would have triggered a retry is the
// one that has just been erased. Storing after delivery costs a re-notification if the PCF
// restarts mid-fan-out, which is harmless, and buys a retry on the next policy change for every
// session that was not reached.
//
// This is where the poll-driven trigger differs from the application function path, which stores
// before it sends. There, the rules the SMF did not get go out with the session's next decision
// (see QueueNotification), and the application function can post its app-session again; nothing
// re-posts a configuration change.
func dispatchPaced(pending []pendingNotification) {
	rate := defaultPolicyNotificationRate
	if factory.PcfConfig.Configuration != nil && factory.PcfConfig.Configuration.PolicyNotificationRate > 0 {
		rate = factory.PcfConfig.Configuration.PolicyNotificationRate
	}
	interval := time.Second / time.Duration(rate)

	logger.SMpolicyLog.Infof("notifying %d established sessions of a policy change at %d/s",
		len(pending), rate)

	var delivered, failed, skipped, consecutiveFailures int

	for i, p := range pending {
		// Re-checked here, not only at recompute. Pacing means a session can wait minutes in this
		// queue, and what was true when it was queued need not still be true. An application
		// function that claims the session meanwhile installs its PCC rules into the very decision
		// this notification carries a replacement for, and the SMF would be told to drop them.
		//
		// Queued in the same hold of the lock, so that a notification of an application function that claims
		// the session from here on comes after this one.
		var deliver func(send func() error)
		p.smPolicy.PolicyMu.Lock()
		if p.smPolicy.PolicyDecision == p.basedOn && !p.smPolicy.HasAppSessions() {
			deliver = p.smPolicy.QueueNotification(nil)
		}
		p.smPolicy.PolicyMu.Unlock()
		if deliver == nil {
			logger.SMpolicyLog.Infof("session %s changed while it was queued; leaving it to the next policy change",
				p.smPolicyID)
			skipped++
			continue
		}

		notification := p.notification
		var sent time.Time
		var err error
		deliver(func() error {
			sent = time.Now()
			err = sendNotification(p.notifyURI, &notification)
			return err
		})
		if err != nil {
			failed++
			logger.SMpolicyLog.Warnf("session %s was not told about the policy change: %v",
				p.smPolicyID, err)

			// A failure counts toward giving up when it cost what the bound is there to cap: the
			// SMF did not answer, or took slowNotifyFailure or longer to fail. One answered at once
			// is about this session -- a session the SMF no longer holds gets 500 straight away --
			// and counting those would let a few stale sessions abandon the fan-out and strand the
			// healthy ones behind them.
			if errors.Is(err, notifyevent.ErrNoAnswer) || time.Since(sent) >= slowNotifyFailure {
				consecutiveFailures++
			} else {
				consecutiveFailures = 0
			}

			// A run of those means the far end cannot act, not that these particular sessions were
			// unlucky. Continuing would spend that time again per session, and every one of them
			// would fail the same way.
			if consecutiveFailures >= maxConsecutiveNotifyFailures {
				notAttempted := len(pending) - i - 1
				logger.SMpolicyLog.Errorf("giving up after %d consecutive failures: %d of %d sessions keep their previous policy until it changes again",
					consecutiveFailures, failed+skipped+notAttempted, len(pending))
				metrics.AddPcfPolicyNotifyStats("failed", failed)
				metrics.AddPcfPolicyNotifyStats("abandoned", notAttempted)
				metrics.AddPcfPolicyNotifyStats("skipped", skipped)
				metrics.AddPcfPolicyNotifyStats("delivered", delivered)
				return
			}

			// Paced like a delivered send. A refusal costs the SMF the same work, and a run of fast
			// ones would otherwise arrive back to back.
			if i < len(pending)-1 {
				time.Sleep(interval)
			}
			continue
		}

		consecutiveFailures = 0
		delivered++

		// Checked once more, after the send and not only before it. The round trip above takes
		// milliseconds, and an application function that claims the session inside that window has
		// already written its PCC rules into the decision this store would replace:
		// mergeSliceDerived swaps the rule, QoS and charging maps wholesale, so the AF's entries would go
		// with them and its app-session would be left referencing rules the PCF no longer holds.
		// Not storing costs a re-notification on the next policy change, which is the same price
		// every other session that could not be reached pays.
		//
		// Asking whether the session was claimed and replacing its decision cannot be two steps
		// here: a claim landing between them is written into the decision the second step then
		// overwrites. Nor can the claim be inferred from the decision pointer — an application
		// function writes *into* the stored decision and leaves the pointer alone. So both
		// questions are answered inside StorePolicyDecisionIfUntouched, under the one lock the AF
		// handlers take before they touch either.
		//
		// Recorded only now, either way. Until the SMF has it, this session's stored decision has
		// to keep saying what the SMF believes, or the next recompute finds nothing to send.
		if !p.smPolicy.StorePolicyDecisionIfUntouched(p.basedOn, p.decision) {
			logger.SMpolicyLog.Infof("session %s was claimed while it was being notified; leaving its stored policy alone",
				p.smPolicyID)
		}

		if i < len(pending)-1 {
			time.Sleep(interval)
		}
	}

	if failed > 0 || skipped > 0 {
		logger.SMpolicyLog.Warnf("policy change reached %d of %d established sessions (%d failed, %d changed while queued); the rest are retried on the next change",
			delivered, len(pending), failed, skipped)
	} else {
		// A fan-out takes minutes by design, so an operator watching a slice-wide change needs a
		// line saying it finished, not only the one saying it started.
		logger.SMpolicyLog.Infof("policy change reached all %d established sessions", delivered)
	}
	metrics.AddPcfPolicyNotifyStats("delivered", delivered)
	metrics.AddPcfPolicyNotifyStats("failed", failed)
	metrics.AddPcfPolicyNotifyStats("skipped", skipped)
}

// defaultQosArpPriority reports the ARP priority a session should be paced by, taking the most
// important flow it has. An absent ARP sorts last, since nothing says it is urgent.
func defaultQosArpPriority(decision *models.SmPolicyDecision) int32 {
	best := int32(16) // one beyond the lowest real priority
	for _, qos := range decision.GetQosDecs() {
		arp, ok := qos.GetArpOk()
		if !ok {
			continue
		}
		if level := arp.GetPriorityLevel(); level > 0 && level < best {
			best = level
		}
	}
	return best
}
