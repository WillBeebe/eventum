package accordwatch

import (
	"testing"

	"github.com/WillBeebe/eventum/accordwatch/internal/faripolicy"
)

func toFariInput(st State, in Input) faripolicy.AccordEvalInput {
	hasIncapable := len(collectIncapablePendingVoters(in.Voters)) > 0
	hasLocalTarget := selectLocalProbeTarget(in.Phase, in.Voters) != ""
	return faripolicy.AccordEvalInput{
		Phase:               string(in.Phase),
		StatePhase:          string(st.Phase),
		StateGen:            st.Generation,
		StateEpoch:          st.Epoch,
		InGen:               in.Generation,
		InEpoch:             in.Epoch,
		NowUnix:             in.NowUnix,
		LastActivityUnix:    in.LastActivityUnix,
		PhaseOpenedUnix:     in.PhaseOpenedUnix,
		ProbeCount:          int64(st.ProbeCount),
		AttemptCount:        int64(st.AttemptCount),
		Escalated:           st.Escalated,
		Latched:             st.Latched,
		NextActionUnix:      st.NextActionUnix,
		HasIncapableVoter:   hasIncapable,
		HasLocalProbeTarget: hasLocalTarget,
	}
}

func assertFariParity(t *testing.T, label string, st State, in Input) Decision {
	t.Helper()
	gotGo := Reduce(st, in)
	gotFari := faripolicy.EvaluateAccord(toFariInput(st, in))

	if string(gotGo.Action) != gotFari.Action {
		t.Fatalf("%s: action mismatch: go=%q fari=%q", label, gotGo.Action, gotFari.Action)
	}
	if string(gotGo.Reason) != gotFari.Reason {
		t.Fatalf("%s: reason mismatch: go=%q fari=%q", label, gotGo.Reason, gotFari.Reason)
	}
	if int64(gotGo.NextState.ProbeCount) != gotFari.NextProbeCount {
		t.Fatalf("%s: probe_count mismatch: go=%d fari=%d", label, gotGo.NextState.ProbeCount, gotFari.NextProbeCount)
	}
	if int64(gotGo.NextState.AttemptCount) != gotFari.NextAttemptCount {
		t.Fatalf("%s: attempt_count mismatch: go=%d fari=%d", label, gotGo.NextState.AttemptCount, gotFari.NextAttemptCount)
	}
	if gotGo.NextState.Escalated != gotFari.NextEscalated {
		t.Fatalf("%s: escalated mismatch: go=%v fari=%v", label, gotGo.NextState.Escalated, gotFari.NextEscalated)
	}
	if gotGo.NextState.Latched != gotFari.NextLatched {
		t.Fatalf("%s: latched mismatch: go=%v fari=%v", label, gotGo.NextState.Latched, gotFari.NextLatched)
	}
	if gotGo.NextState.NextActionUnix != gotFari.NextActionUnix {
		t.Fatalf("%s: next_action_unix mismatch: go=%d fari=%d", label, gotGo.NextState.NextActionUnix, gotFari.NextActionUnix)
	}
	if gotGo.StuckSeconds != gotFari.StuckSeconds {
		t.Fatalf("%s: stuck_seconds mismatch: go=%d fari=%d", label, gotGo.StuckSeconds, gotFari.StuckSeconds)
	}
	return gotGo
}

func TestFariParity_Helpers(t *testing.T) {
	cfg := DefaultPolicyConfig()
	phases := []Phase{
		PhaseProposalOpen, PhaseVotingOpen, PhaseReadyToResolve,
		PhaseResolved, PhaseAborted, PhaseExpired, PhaseClosed, "",
	}
	for _, p := range phases {
		if p.IsOpen() != faripolicy.IsOpenPhase(string(p)) {
			t.Fatalf("IsOpenPhase(%q): go=%v fari=%v", p, p.IsOpen(), faripolicy.IsOpenPhase(string(p)))
		}
		if stallThresholdSec(p, cfg) != faripolicy.StallThresholdSec(string(p)) {
			t.Fatalf("StallThresholdSec(%q): go=%d fari=%d", p, stallThresholdSec(p, cfg), faripolicy.StallThresholdSec(string(p)))
		}
	}

	for attempt := 0; attempt <= 4; attempt++ {
		for _, esc := range []bool{false, true} {
			if backoffSec(attempt, esc, cfg) != faripolicy.BackoffSec(int64(attempt), esc) {
				t.Fatalf("BackoffSec(%d,%v) mismatch", attempt, esc)
			}
		}
	}

	for _, p := range []Phase{PhaseProposalOpen, PhaseVotingOpen, PhaseReadyToResolve} {
		for _, remote := range []bool{false, true} {
			for _, cap := range []bool{false, true} {
				for _, prop := range []bool{false, true} {
					for _, voted := range []bool{false, true} {
						v := []VoterSnapshot{{
							MemberID:      "v1",
							IsRemote:      remote,
							AccordCapable: cap,
							HasProposed:   prop,
							HasVoted:      voted,
						}}
						goProbe := selectLocalProbeTarget(p, v) != ""
						fariProbe := faripolicy.IsLocalProbeEligible(string(p), remote, cap, prop, voted)
						if goProbe != fariProbe {
							t.Fatalf("probe eligibility mismatch p=%s remote=%v cap=%v prop=%v voted=%v: go=%v fari=%v",
								p, remote, cap, prop, voted, goProbe, fariProbe)
						}
						goIncap := (p == PhaseProposalOpen || p == PhaseVotingOpen) && len(collectIncapablePendingVoters(v)) > 0
						fariIncap := faripolicy.IsIncapablePendingVoter(string(p), cap, voted)
						if goIncap != fariIncap {
							t.Fatalf("incapable voter mismatch p=%s cap=%v voted=%v: go=%v fari=%v",
								p, cap, voted, goIncap, fariIncap)
						}
					}
				}
			}
		}
	}
}

func TestFariParity_FullMatrix(t *testing.T) {
	phases := []Phase{PhaseProposalOpen, PhaseVotingOpen, PhaseReadyToResolve, PhaseResolved}
	elapsedSamples := []int64{0, 59, 60, 61, 180, 181, 300, 301, 1000}
	voterSets := []struct {
		name   string
		voters []VoterSnapshot
	}{
		{
			name:   "local_capable",
			voters: []VoterSnapshot{{MemberID: "v-local", IsRemote: false, AccordCapable: true}},
		},
		{
			name:   "remote_capable_only",
			voters: []VoterSnapshot{{MemberID: "v-remote", IsRemote: true, AccordCapable: true}},
		},
		{
			name:   "incapable_remote",
			voters: []VoterSnapshot{{MemberID: "v-remote-incap", IsRemote: true, AccordCapable: false}},
		},
		{
			name: "incapable_and_local",
			voters: []VoterSnapshot{
				{MemberID: "v-local", IsRemote: false, AccordCapable: true},
				{MemberID: "v-remote-incap", IsRemote: true, AccordCapable: false},
			},
		},
	}

	for _, p := range phases {
		for _, vs := range voterSets {
			for _, el := range elapsedSamples {
				// Walk full multi-tick lifecycle from fresh state.
				var st State
				now := int64(1000) + el
				for tick := 0; tick < 6; tick++ {
					in := Input{
						SwarmID:          "swm-parity",
						GateID:           "gate-parity",
						Phase:            p,
						Generation:       1,
						Epoch:            1,
						NowUnix:          now,
						PhaseOpenedUnix:  1000,
						LastActivityUnix: 1000,
						Voters:           vs.voters,
					}
					dec := assertFariParity(t, string(p)+"/"+vs.name, st, in)
					st = dec.NextState
					if dec.NextActionUnix > now {
						// Check midpoint cooldown parity first.
						inMid := in
						inMid.NowUnix = now + 1
						assertFariParity(t, string(p)+"/"+vs.name+"/cooldown", st, inMid)
						now = dec.NextActionUnix
					} else {
						now += 100
					}
				}
			}
		}
	}

	// Verify CAS stale + CAS advance + phase transition parity.
	latched := State{
		SwarmID: "swm-p", GateID: "gate-p", Phase: PhaseVotingOpen,
		Generation: 3, Epoch: 5, ProbeCount: 2, AttemptCount: 3, Escalated: true, Latched: true,
	}
	assertFariParity(t, "cas_stale_gen", latched, Input{
		SwarmID: "swm-p", GateID: "gate-p", Phase: PhaseVotingOpen, Generation: 2, Epoch: 9, NowUnix: 2000, LastActivityUnix: 1000,
	})
	assertFariParity(t, "cas_stale_epoch", latched, Input{
		SwarmID: "swm-p", GateID: "gate-p", Phase: PhaseVotingOpen, Generation: 3, Epoch: 4, NowUnix: 2000, LastActivityUnix: 1000,
	})
	assertFariParity(t, "cas_advance_epoch", latched, Input{
		SwarmID: "swm-p", GateID: "gate-p", Phase: PhaseVotingOpen, Generation: 3, Epoch: 6, NowUnix: 2000, LastActivityUnix: 1000,
		Voters: []VoterSnapshot{{MemberID: "v-local", IsRemote: false, AccordCapable: true}},
	})
	assertFariParity(t, "phase_advance", latched, Input{
		SwarmID: "swm-p", GateID: "gate-p", Phase: PhaseReadyToResolve, Generation: 3, Epoch: 5, NowUnix: 2000, LastActivityUnix: 1000,
	})
}
