// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package polling

import (
	"math"

	"github.com/omec-project/openapi/v2/models"
)

const (
	// maxRuleNumber is the last number a PCC rule can have. A rule's number is also the identifier of
	// its QoS data, which the SMF takes for the QFI of the rule's flow, and a QFI goes to 63 (TS 24.501
	// clause 9.11.4.12).
	maxRuleNumber = 63
	// firstFlowNumber is the first number a flow can have. A flow's number is not a QFI, so flows are
	// numbered above the rules and take none of the numbers a rule can have. The SMF sends the UE the low
	// four bits as the packet filter identifier, and 0 is the value a UE sets in its own requests (TS
	// 24.501 clause 9.11.4.13): from 65, not 64, a slice's first fifteen flows get 1 to 15.
	firstFlowNumber = 65
)

// sliceEntry identifies what a slice's configuration has a number for: a PCC rule by its configured
// name, or one of its flows. A flow has no name, so its description and direction stand for one, and
// occurrence, from 1, tells equal flows of one rule apart. It is 0 for the rule itself.
type sliceEntry struct {
	rule        string
	description string
	direction   models.FlowDirectionRm
	occurrence  int
}

// sliceNumbers numbers one slice's rules and flows for one update of the configuration. The numbers
// are the identifiers established sessions know the rules by, so an entry the configuration already
// had keeps its number, wherever it is listed now.
type sliceNumbers struct {
	// previous holds the numbers from the update before, and current those given in this one.
	previous, current map[sliceEntry]int64
	// taken holds every number in either. A number this update frees is therefore not given out
	// before the next: given out in the same one, the drop and the add could not be told apart from a
	// change to one rule.
	taken map[int64]bool
}

func newSliceNumbers(previous map[sliceEntry]int64) *sliceNumbers {
	numbers := &sliceNumbers{
		previous: previous,
		current:  make(map[sliceEntry]int64),
		taken:    make(map[int64]bool),
	}
	for _, number := range previous {
		numbers.taken[number] = true
	}
	return numbers
}

// forRule returns the number of the rule configured under name, or false when a new rule finds none
// free up to maxRuleNumber.
func (n *sliceNumbers) forRule(name string) (int64, bool) {
	return n.number(sliceEntry{rule: name}, 1, maxRuleNumber)
}

// forFlow returns the number of a flow of the rule configured under name: the occurrence-th, from 1,
// of that rule's flows with this description and direction.
func (n *sliceNumbers) forFlow(name, description string, direction models.FlowDirectionRm, occurrence int) int64 {
	number, _ := n.number(sliceEntry{
		rule: name, description: description, direction: direction, occurrence: occurrence,
	}, firstFlowNumber, math.MaxInt64)
	return number
}

// holdDefaultRules keeps the numbers of a rule that carried the default flow and has left the
// configuration. Established sessions keep that rule in force, so its numbers go to no other rule or flow,
// and it has them again if it is configured again.
func (n *sliceNumbers) holdDefaultRules() {
	for entry := range n.previous {
		if _, configured := n.current[sliceEntry{rule: entry.rule}]; configured || !isDefaultFlow(entry.description) {
			continue
		}
		for held, number := range n.previous {
			if held.rule == entry.rule {
				n.current[held] = number
			}
		}
	}
}

// number returns the number entry has, or for a new entry the lowest free one from first to last.
func (n *sliceNumbers) number(entry sliceEntry, first, last int64) (int64, bool) {
	if number, ok := n.current[entry]; ok {
		return number, true
	}
	number, ok := n.previous[entry]
	if !ok {
		for number = first; n.taken[number]; number++ {
		}
		if number > last {
			return 0, false
		}
		n.taken[number] = true
	}
	n.current[entry] = number
	return number, true
}
