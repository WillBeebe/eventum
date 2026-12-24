package accordwatch

import (
	"strings"
	"testing"
)

func TestReduce_IncapableVoterImmediateEscalationAndLatch(t *testing.T) {
	// Reproduces Stall #4 (gate-prereg-freeze): remote Comlink Direct-Response
	// voter lacks Accord capability. Must NEVER emit probe_voter, must escalate
	// immediately with reason=accord_voter_incapable, then dead_letter_latch.
	base := Input{
		SwarmID:          "swm-stall4",
		GateID:           "gate-prereg-freeze",
		Phase:            PhaseVotingOpen,
		Generation:       1,
		Epoch:            3,
		PhaseOpenedUnix:  1000,
		LastActivityUnix: 1000,
		QuorumRequired:   3,
		BallotsCast:      2,
		Voters: []VoterSnapshot{
			{MemberID: "v-local-ok", IsRemote: false, AccordCapable: true, HasVoted: false},
			{MemberID: "v-remote-z", IsRemote: true, AccordCapable: false, HasVoted: false},
			{MemberID: "v-local-a", IsRemote: false, AccordCapable: false, HasVoted: false},
		},
	}

	var st State

	// Tick 1: elapsed=0 — immediate escalation, zero probes.
	in1 := base
	in1.NowUnix = 1000
	d1 := Reduce(st, in1)
	if d1.Action != ActionEscalateAttention || d1.Reason != ReasonAccordVoterIncapable {
		t.Fatalf("tick 1: got (%s, %s), want (escalate_attention, accord_voter_incapable)", d1.Action, d1.Reason)
	}
	if d1.TargetVoterID != "" {
		t.Fatalf("tick 1: must not set probe TargetVoterID on escalate, got %q", d1.TargetVoterID)
	}
	if len(d1.IncapableVoters) != 2 || d1.IncapableVoters[0] != "v-local-a" || d1.IncapableVoters[1] != "v-remote-z" {
		t.Fatalf("tick 1: expected sorted incapable voters [v-local-a v-remote-z], got %v", d1.IncapableVoters)
	}
	if d1.EffectKey == "" || !strings.HasPrefix(d1.EffectKey, "aw_") {
		t.Fatalf("tick 1: expected deterministic aw_ EffectKey, got %q", d1.EffectKey)
	}
	if d1.CASGeneration != 1 || d1.CASEpoch != 3 {
		t.Fatalf("tick 1: CAS mismatch (%d, %d)", d1.CASGeneration, d1.CASEpoch)
	}
	if d1.NextActionUnix != 1600 {
		t.Fatalf("tick 1: expected 600s escalation cooldown (1600), got %d", d1.NextActionUnix)
	}
	st = d1.NextState

	// Tick 2: within cooldown (t=1599) -> noop(cooldown_active).
	in2 := base
	in2.NowUnix = 1599
	d2 := Reduce(st, in2)
	if d2.Action != ActionNoop || d2.Reason != ReasonCooldownActive || d2.EffectKey != "" {
		t.Fatalf("tick 2: got (%s, %s, key=%q), want noop(cooldown_active)", d2.Action, d2.Reason, d2.EffectKey)
	}
	st = d2.NextState

	// Tick 3: cooldown expired (t=1600) -> dead_letter_latch.
	in3 := base
	in3.NowUnix = 1600
	d3 := Reduce(st, in3)
	if d3.Action != ActionDeadLetterLatch || d3.Reason != ReasonAccordVoterIncapable {
		t.Fatalf("tick 3: got (%s, %s), want (dead_letter_latch, accord_voter_incapable)", d3.Action, d3.Reason)
	}
	if !d3.NextState.Latched || d3.EffectKey == "" || d3.EffectKey == d1.EffectKey {
		t.Fatalf("tick 3: invalid latch state or effect key: %+v", d3)
	}
	st = d3.NextState

	// Tick 4: latched -> noop forever, never loops.
	in4 := base
	in4.NowUnix = 9999
	d4 := Reduce(st, in4)
	if d4.Action != ActionNoop || d4.Reason != ReasonDeadLetterLatched || d4.EffectKey != "" {
		t.Fatalf("tick 4: got (%s, %s), want noop(dead_letter_latched)", d4.Action, d4.Reason)
	}
}

func TestReduce_ProposalOpenLifecycle(t *testing.T) {
	base := Input{
		SwarmID:          "swm-prop",
		GateID:           "gate-prop-1",
		Phase:            PhaseProposalOpen,
		Generation:       2,
		Epoch:            1,
		PhaseOpenedUnix:  1000,
		LastActivityUnix: 1000,
		Voters: []VoterSnapshot{
			{MemberID: "w-beta", IsRemote: false, AccordCapable: true, HasProposed: false},
			{MemberID: "w-alpha", IsRemote: false, AccordCapable: true, HasProposed: false},
			{MemberID: "w-done", IsRemote: false, AccordCapable: true, HasProposed: true},
		},
	}

	var st State

	// Boundary: exactly 180s is within window.
	in := base
	in.NowUnix = 1180
	d := Reduce(st, in)
	if d.Action != ActionNoop || d.Reason != ReasonWithinWindow {
		t.Fatalf("t=180s: got (%s, %s), want noop(within_window)", d.Action, d.Reason)
	}
	st = d.NextState

	// t=181s -> probe #1 targeting lexicographically first local voter "w-alpha", cooldown 60s.
	in.NowUnix = 1181
	d1 := Reduce(st, in)
	if d1.Action != ActionProbeVoter || d1.TargetVoterID != "w-alpha" || d1.ProbeNumber != 1 || d1.AttemptNumber != 1 {
		t.Fatalf("probe #1 mismatch: %+v", d1)
	}
	if d1.NextActionUnix != 1241 {
		t.Fatalf("probe #1 cooldown = %d, want 1241", d1.NextActionUnix)
	}
	st = d1.NextState

	// t=1240 -> cooldown_active.
	in.NowUnix = 1240
	dCool := Reduce(st, in)
	if dCool.Action != ActionNoop || dCool.Reason != ReasonCooldownActive {
		t.Fatalf("cooldown check failed: %+v", dCool)
	}
	st = dCool.NextState

	// t=1241 -> probe #2, cooldown 180s -> 1421.
	in.NowUnix = 1241
	d2 := Reduce(st, in)
	if d2.Action != ActionProbeVoter || d2.TargetVoterID != "w-alpha" || d2.ProbeNumber != 2 || d2.AttemptNumber != 2 {
		t.Fatalf("probe #2 mismatch: %+v", d2)
	}
	if d2.NextActionUnix != 1421 {
		t.Fatalf("probe #2 cooldown = %d, want 1421", d2.NextActionUnix)
	}
	if d2.EffectKey == d1.EffectKey {
		t.Fatalf("probe #1 and #2 must have distinct EffectKeys")
	}
	st = d2.NextState

	// t=1421 -> probes exhausted (2/2) -> escalate_attention (attempt #3), cooldown 600s -> 2021.
	in.NowUnix = 1421
	d3 := Reduce(st, in)
	if d3.Action != ActionEscalateAttention || d3.Reason != ReasonAccordQuorumStalled || d3.AttemptNumber != 3 {
		t.Fatalf("escalate mismatch: %+v", d3)
	}
	if d3.NextActionUnix != 2021 {
		t.Fatalf("escalate cooldown = %d, want 2021", d3.NextActionUnix)
	}
	st = d3.NextState

	// t=2021 -> dead_letter_latch.
	in.NowUnix = 2021
	d4 := Reduce(st, in)
	if d4.Action != ActionDeadLetterLatch || d4.Reason != ReasonAccordQuorumStalled || !d4.NextState.Latched {
		t.Fatalf("dead_letter_latch mismatch: %+v", d4)
	}
	st = d4.NextState

	// t=5000 -> dead_letter_latched noop.
	in.NowUnix = 5000
	d5 := Reduce(st, in)
	if d5.Action != ActionNoop || d5.Reason != ReasonDeadLetterLatched {
		t.Fatalf("post-latch mismatch: %+v", d5)
	}
}

func TestReduce_VotingOpenBoundaryAndRemoteNeverProbed(t *testing.T) {
	base := Input{
		SwarmID:          "swm-vote",
		GateID:           "gate-vote-1",
		Phase:            PhaseVotingOpen,
		Generation:       1,
		Epoch:            5,
		PhaseOpenedUnix:  2000,
		LastActivityUnix: 2000,
		QuorumRequired:   2,
		BallotsCast:      1,
		Voters: []VoterSnapshot{
			{MemberID: "v-local-voted", IsRemote: false, AccordCapable: true, HasVoted: true},
			{MemberID: "v-remote-pending", IsRemote: true, AccordCapable: true, HasVoted: false},
		},
	}

	var st State

	// Boundary: exactly 300s is within window.
	in := base
	in.NowUnix = 2300
	d0 := Reduce(st, in)
	if d0.Action != ActionNoop || d0.Reason != ReasonWithinWindow {
		t.Fatalf("t=300s: got (%s, %s), want noop(within_window)", d0.Action, d0.Reason)
	}
	st = d0.NextState

	// t=301s: only pending voter is remote -> MUST NOT probe, escalate directly.
	in.NowUnix = 2301
	d1 := Reduce(st, in)
	if d1.Action != ActionEscalateAttention || d1.Reason != ReasonAccordQuorumStalled {
		t.Fatalf("remote-only pending voter must escalate without probing, got: %+v", d1)
	}
	if d1.NextState.ProbeCount != 0 || d1.TargetVoterID != "" {
		t.Fatalf("expected 0 probes for remote-only voter, got probeCount=%d target=%q", d1.NextState.ProbeCount, d1.TargetVoterID)
	}
	st = d1.NextState

	// t=2901s -> dead_letter_latch.
	in.NowUnix = 2901
	d2 := Reduce(st, in)
	if d2.Action != ActionDeadLetterLatch || d2.Reason != ReasonAccordQuorumStalled || !d2.NextState.Latched {
		t.Fatalf("expected dead_letter_latch after remote escalate cooldown, got: %+v", d2)
	}
}

func TestReduce_ReadyToResolveThreshold(t *testing.T) {
	base := Input{
		SwarmID:          "swm-ready",
		GateID:           "gate-ready-1",
		Phase:            PhaseReadyToResolve,
		Generation:       1,
		Epoch:            7,
		PhaseOpenedUnix:  3000,
		LastActivityUnix: 3000,
		QuorumRequired:   2,
		BallotsCast:      2,
		Voters: []VoterSnapshot{
			{MemberID: "v-1", IsRemote: false, AccordCapable: true, HasVoted: true},
			{MemberID: "v-2", IsRemote: false, AccordCapable: true, HasVoted: true},
		},
	}

	var st State

	// Boundary: exactly 60s -> within window.
	in := base
	in.NowUnix = 3060
	d0 := Reduce(st, in)
	if d0.Action != ActionNoop || d0.Reason != ReasonWithinWindow {
		t.Fatalf("t=60s: got (%s, %s), want noop(within_window)", d0.Action, d0.Reason)
	}
	st = d0.NextState

	// t=61s -> quorum met but unresolved >60s -> escalate directly (no voter probe).
	in.NowUnix = 3061
	d1 := Reduce(st, in)
	if d1.Action != ActionEscalateAttention || d1.Reason != ReasonAccordQuorumStalled {
		t.Fatalf("t=61s: expected escalate_attention(accord_quorum_stalled), got %+v", d1)
	}
	if d1.NextState.ProbeCount != 0 {
		t.Fatalf("ready_to_resolve must never probe voters, got ProbeCount=%d", d1.NextState.ProbeCount)
	}
}

func TestReduce_CASFencingPhaseAdvanceAndTerminal(t *testing.T) {
	st := State{
		SwarmID:        "swm-cas",
		GateID:         "gate-cas",
		Phase:          PhaseVotingOpen,
		Generation:     2,
		Epoch:          4,
		ProbeCount:     2,
		AttemptCount:   3,
		Escalated:      true,
		Latched:        true,
		NextActionUnix: 5000,
	}

	// Stale generation (1 < 2).
	dStaleGen := Reduce(st, Input{
		SwarmID: "swm-cas", GateID: "gate-cas", Phase: PhaseVotingOpen,
		Generation: 1, Epoch: 99, NowUnix: 6000, LastActivityUnix: 1000,
	})
	if dStaleGen.Action != ActionNoop || dStaleGen.Reason != ReasonStaleCAS || dStaleGen.NextState != st {
		t.Fatalf("stale generation must no-op preserving state: %+v", dStaleGen)
	}

	// Stale epoch (3 < 4 on same generation 2).
	dStaleEpoch := Reduce(st, Input{
		SwarmID: "swm-cas", GateID: "gate-cas", Phase: PhaseVotingOpen,
		Generation: 2, Epoch: 3, NowUnix: 6000, LastActivityUnix: 1000,
	})
	if dStaleEpoch.Action != ActionNoop || dStaleEpoch.Reason != ReasonStaleCAS || dStaleEpoch.NextState != st {
		t.Fatalf("stale epoch must no-op preserving state: %+v", dStaleEpoch)
	}

	// Newer epoch (5 > 4) unlatches and resets counters.
	dAdvance := Reduce(st, Input{
		SwarmID: "swm-cas", GateID: "gate-cas", Phase: PhaseVotingOpen,
		Generation: 2, Epoch: 5, NowUnix: 6500, LastActivityUnix: 6000,
		Voters: []VoterSnapshot{{MemberID: "v-local", IsRemote: false, AccordCapable: true, HasVoted: false}},
	})
	if dAdvance.Action != ActionProbeVoter || dAdvance.ProbeNumber != 1 || dAdvance.NextState.Latched {
		t.Fatalf("epoch advance must reset latch and allow fresh probe #1: %+v", dAdvance)
	}

	// Terminal phase clears state and returns accord_not_open.
	dClosed := Reduce(dAdvance.NextState, Input{
		SwarmID: "swm-cas", GateID: "gate-cas", Phase: PhaseResolved,
		Generation: 2, Epoch: 6, NowUnix: 7000,
	})
	if dClosed.Action != ActionNoop || dClosed.Reason != ReasonNotOpen || dClosed.NextState.ProbeCount != 0 {
		t.Fatalf("resolved phase must clear state: %+v", dClosed)
	}
}

func TestReduce_DeterminismAndEffectKeyStability(t *testing.T) {
	inA := Input{
		SwarmID:          "swm-det",
		GateID:           "gate-det",
		Phase:            PhaseVotingOpen,
		Generation:       1,
		Epoch:            2,
		NowUnix:          1400,
		LastActivityUnix: 1000,
		Voters: []VoterSnapshot{
			{MemberID: "v-c", IsRemote: false, AccordCapable: true, HasVoted: false},
			{MemberID: "v-a", IsRemote: false, AccordCapable: true, HasVoted: false},
			{MemberID: "v-b", IsRemote: true, AccordCapable: true, HasVoted: false},
		},
	}
	inB := inA
	inB.Voters = []VoterSnapshot{
		{MemberID: "v-b", IsRemote: true, AccordCapable: true, HasVoted: false},
		{MemberID: "v-a", IsRemote: false, AccordCapable: true, HasVoted: false},
		{MemberID: "v-c", IsRemote: false, AccordCapable: true, HasVoted: false},
	}

	dA := Reduce(State{}, inA)
	dB := Reduce(State{}, inB)
	if dA.Action != dB.Action || dA.TargetVoterID != dB.TargetVoterID || dA.EffectKey != dB.EffectKey {
		t.Fatalf("voter slice permutation changed decision: A=%+v B=%+v", dA, dB)
	}
	if dA.TargetVoterID != "v-a" {
		t.Fatalf("expected deterministic target v-a, got %q", dA.TargetVoterID)
	}
	if ObligationKey("swm-det", "gate-det") != "accord|swm-det|gate-det" {
		t.Fatalf("unexpected ObligationKey: %s", ObligationKey("swm-det", "gate-det"))
	}
}
