package raft

import (
	"errors"
	"testing"
)

// TestValidateConfStateRejectsInconsistentSets verifies malformed peer-supplied
// configurations are rejected before they can become a snapshot base. |
// TestValidateConfStateRejectsInconsistentSets 验证畸形的对端配置在成为快照基点前
// 被拒绝。
func TestValidateConfStateRejectsInconsistentSets(t *testing.T) {
	cases := []struct {
		name string
		cs   ConfState
	}{
		{"no voters", ConfState{}},
		{"duplicate voter", ConfState{Voters: []NodeID{1, 1}}},
		{"voter and learner", ConfState{Voters: []NodeID{1}, Learners: []NodeID{1}}},
		{"outgoing learners without voters", ConfState{Voters: []NodeID{1}, LearnersOutgoing: []NodeID{2}}},
		{"duplicate outgoing voter", ConfState{Voters: []NodeID{1}, VotersOutgoing: []NodeID{1, 1}}},
		{"zero node", ConfState{Voters: []NodeID{0}}},
		{"address for non-member", ConfState{Voters: []NodeID{1}, Addresses: []Peer{{ID: 2, Addr: "a"}}}},
		{"duplicate address", ConfState{Voters: []NodeID{1}, Addresses: []Peer{{ID: 1, Addr: "a"}, {ID: 1, Addr: "b"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateConfState(tc.cs); err == nil {
				t.Fatalf("validateConfState(%+v) accepted", tc.cs)
			}
		})
	}
	valid := ConfState{
		Voters:    []NodeID{1, 2},
		Learners:  []NodeID{3},
		Addresses: []Peer{{ID: 1, Addr: "a"}, {ID: 2, Addr: ""}, {ID: 3, Addr: "c"}},
	}
	if err := validateConfState(valid); err != nil {
		t.Fatalf("valid configuration rejected: %v", err)
	}
	// A node may move between voter and learner across the joint halves. |
	// 节点可以在联合配置的两半之间改变投票身份。
	joint := ConfState{
		Voters:           []NodeID{1, 2},
		VotersOutgoing:   []NodeID{1, 3},
		LearnersOutgoing: []NodeID{2},
	}
	if err := validateConfState(joint); err != nil {
		t.Fatalf("valid joint configuration rejected: %v", err)
	}
	if !errors.Is(validateConfState(ConfState{}), ErrCorrupt) {
		t.Fatal("empty configuration must report ErrCorrupt")
	}
}
