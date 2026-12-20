package qualification

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/WillBeebe/eventum/contract"
	"github.com/WillBeebe/eventum/internal/admin"
	"github.com/WillBeebe/eventum/internal/reducer"
	"github.com/WillBeebe/eventum/internal/registry"
)

func FuzzEventCodecAndCanonicalization(f *testing.F) {
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b1","type":"build.accepted","subject":"repo","occurred_at":"2030-01-01T09:00:00Z","correlation":"c1","data":{"artifact_ref":"art-1","n":42}}`))
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b1","id":"b2","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z"}`))
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","data":{"f":1.5}}`))
	f.Add([]byte(`{"schema":"eventum.event/v1","namespace":"demo","source":"builds","id":"b1","type":"build.accepted","occurred_at":"2030-01-01T09:00:00Z","unknown":true}`))
	f.Add([]byte(`{`))
	f.Add([]byte("\xff\xfeBearer secret_token_123\r\n"))

	f.Fuzz(func(t *testing.T, raw []byte) {
		san := admin.SanitizeDiagnostic(string(raw), 160)
		if strings.ContainsAny(san, "\r\n\t\x00") {
			t.Fatalf("SanitizeDiagnostic preserved control character in %q", san)
		}
		if len(san) > 160 {
			t.Fatalf("SanitizeDiagnostic exceeded max length: %d", len(san))
		}

		ev, err := contract.DecodeEvent(raw)
		if err != nil {
			return
		}
		// Any accepted event MUST canonicalize deterministically and round-trip with identical digest.
		canon1, err := contract.CanonicalizeValue(ev)
		if err != nil {
			t.Fatalf("CanonicalizeValue failed on valid event: %v", err)
		}
		dig1, err := contract.EventContentDigest(ev)
		if err != nil {
			t.Fatalf("EventContentDigest failed on valid event: %v", err)
		}
		ev2, err := contract.DecodeEvent(canon1)
		if err != nil {
			t.Fatalf("re-DecodeEvent of canonical bytes failed: %v", err)
		}
		dig2, err := contract.EventContentDigest(ev2)
		if err != nil {
			t.Fatalf("second EventContentDigest failed: %v", err)
		}
		if dig1 != dig2 {
			t.Fatalf("non-deterministic event content digest: %s != %s", dig1, dig2)
		}
	})
}

func FuzzRegistryCodecAndCompiler(f *testing.F) {
	f.Add([]byte(`{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"lint","pipeline":"lint-v1","verify":"accepted"}],"workflows":[{"id":"w","version":1,"deadline_s":60,"on":{"source":"builds","type":"build.accepted"},"steps":[{"id":"s1","target":"lint","input":[],"after":[]}]}]}`))
	f.Add([]byte(`{"schema":"eventum.registry/v1","namespace":"demo","targets":[{"id":"lint","pipeline":"lint-v1","verify":"accepted"}],"workflows":[{"id":"cyc","version":1,"deadline_s":60,"on":{"source":"builds","type":"build.accepted"},"steps":[{"id":"a","target":"lint","input":[],"after":["b"]},{"id":"b","target":"lint","input":[],"after":["a"]}]}]}`))
	f.Add([]byte(`{"schema":"eventum.registry/v1","namespace":"demo","targets":[],"workflows":[]}`))
	f.Add([]byte(`not-json`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		comp1, err1 := registry.CompileOffline(raw)
		comp2, err2 := registry.CompileOffline(raw)
		if (err1 == nil) != (err2 == nil) {
			t.Fatalf("non-deterministic CompileOffline error presence: %v vs %v", err1, err2)
		}
		if err1 != nil {
			return
		}
		if comp1.Normalized.Digest != comp2.Normalized.Digest {
			t.Fatalf("non-deterministic normalized registry digest: %s != %s", comp1.Normalized.Digest, comp2.Normalized.Digest)
		}
	})
}

func FuzzReducerSequences(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5})
	f.Add([]byte{1, 1, 2, 4, 6, 7, 8})
	f.Add([]byte{3, 5, 2, 0, 9, 10, 11})
	f.Add([]byte{8, 1, 4, 2, 6, 3, 0})

	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) > 32 {
			ops = ops[:32]
		}
		t0 := time.Date(2030, 1, 1, 9, 0, 0, 0, time.UTC)
		wf := contract.WorkflowSpec{
			ID:        "fz",
			Version:   1,
			DeadlineS: 300,
			On:        &contract.EventTriggerSpec{Source: "builds", Type: "build.accepted"},
			Steps: []contract.StepSpec{
				{ID: "lint", Target: "lint", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 2, RetryDelaysS: []int64{5}},
				{ID: "test", Target: "test", Input: []string{"artifact_ref"}, After: []string{}, Attempts: 1},
				{ID: "report", Target: "report", Input: []string{"artifact_ref"}, After: []string{"lint", "test"}, Attempts: 1},
			},
		}
		targets := map[string]contract.TargetSpec{
			"lint":   {ID: "lint", Pipeline: "lint-v1", Verify: contract.VerifyAccepted},
			"test":   {ID: "test", Pipeline: "test-v1", Verify: contract.VerifyAccepted},
			"report": {ID: "report", Pipeline: "report-v1", Verify: contract.VerifyAccepted},
		}
		polDig, _ := contract.CanonicalDigest("fuzz-policy")
		outDig, _ := contract.CanonicalDigest("fuzz-output")
		ev := contract.Event{
			Schema:     contract.SchemaEventV1,
			Namespace:  "demo",
			Source:     "builds",
			ID:         "fz-1",
			Type:       "build.accepted",
			OccurredAt: contract.FormatUTC(t0),
			Data:       map[string]any{"artifact_ref": "art-fz"},
		}
		evKey, _ := contract.EventKey(ev.Namespace, ev.Source, ev.ID)
		evDig, _ := contract.EventContentDigest(ev)
		trigRec := contract.JournalRecord{
			Seq:           1,
			Kind:          contract.JournalFact,
			EventKey:      evKey,
			ContentDigest: evDig,
			Event:         ev,
			RecordedAt:    t0,
			Principal:     "fuzz",
			PolicyDigest:  polDig,
		}

		red := reducer.New()
		dec0, err := red.Reduce(contract.WorkflowState{}, contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          t0,
			PolicyDigest: polDig,
			Definition:   wf,
			Targets:      targets,
			TriggerEvent: &trigRec,
		})
		if err != nil {
			t.Fatalf("initial trigger reduce failed: %v", err)
		}
		state := dec0.NextState
		var acceptedInputs []contract.ReducerInput
		var acceptedDigests []contract.Digest
		acceptedInputs = append(acceptedInputs, contract.ReducerInput{
			Kind:         contract.InputTrigger,
			Now:          t0,
			PolicyDigest: polDig,
			Definition:   wf,
			Targets:      targets,
			TriggerEvent: &trigRec,
		})
		acceptedDigests = append(acceptedDigests, dec0.StateDigest)

		stepNames := []string{"lint", "test", "report"}
		now := t0
		for idx, b := range ops {
			now = now.Add(time.Second)
			stepID := stepNames[int(b)%len(stepNames)]
			m := state.Members[stepID]
			var in contract.ReducerInput
			in.Now = now
			in.PolicyDigest = polDig
			in.Definition = wf
			in.Targets = targets
			in.StepID = stepID
			in.Iteration = m.Iteration
			in.Attempt = m.Attempt
			in.EffectKey = m.EffectKey

			switch b % 9 {
			case 0: // EffectAccepted with valid verified evidence
				in.Kind = contract.InputEffectObservation
				in.Observation = &contract.Observation{
					EffectKey:  m.EffectKey,
					Handle:     contract.Handle(fmt.Sprintf("%s:%d", stepID, m.Attempt)),
					Status:     contract.EffectAccepted,
					ObservedAt: now,
				}
				in.Evidence = &contract.Evidence{
					Handle:        in.Observation.Handle,
					EffectKey:     m.EffectKey,
					RunKey:        state.RunKey,
					Level:         contract.VerifyAccepted,
					ReceiptRef:    fmt.Sprintf("fz:%s:%d", stepID, idx),
					OutputDigest:  outDig,
					PolicyVersion: "v1",
					PolicyDigest:  polDig,
					CompletedAt:   now,
					VerifiedAt:    now,
					Verified:      true,
				}
			case 1: // Transient EffectFailed
				in.Kind = contract.InputEffectObservation
				in.Observation = &contract.Observation{
					EffectKey:  m.EffectKey,
					Status:     contract.EffectFailed,
					ErrorKind:  contract.ErrKindTransient,
					Reason:     contract.ReasonFailed,
					ObservedAt: now,
				}
			case 2: // Permanent EffectFailed
				in.Kind = contract.InputEffectObservation
				in.Observation = &contract.Observation{
					EffectKey:  m.EffectKey,
					Status:     contract.EffectFailed,
					ErrorKind:  contract.ErrKindPermanent,
					Reason:     contract.ReasonFailed,
					ObservedAt: now,
				}
			case 3: // EffectUnknown
				in.Kind = contract.InputEffectObservation
				in.Observation = &contract.Observation{
					EffectKey:  m.EffectKey,
					Status:     contract.EffectUnknown,
					ErrorKind:  contract.ErrKindUnknown,
					Reason:     contract.ReasonDispatchUnknown,
					ObservedAt: now,
				}
			case 4: // EffectRejected
				in.Kind = contract.InputEffectObservation
				in.Observation = &contract.Observation{
					EffectKey:  m.EffectKey,
					Status:     contract.EffectRejected,
					ErrorKind:  contract.ErrKindPermanent,
					Reason:     contract.ReasonRejected,
					ObservedAt: now,
				}
			case 5: // Cancel workflow
				in.Kind = contract.InputCancel
				in.Reason = contract.ReasonCancelled
			case 6: // Workflow deadline timer
				in.Kind = contract.InputTimer
				in.Timer = &contract.TimerFiring{
					Kind:     contract.TimerWorkflowEnd,
					OwnerKey: string(state.RunKey),
					DueAt:    state.DeadlineAt,
					FiredAt:  now,
				}
			case 7: // Retry timer for step
				in.Kind = contract.InputTimer
				in.Timer = &contract.TimerFiring{
					Kind:     contract.TimerRetry,
					OwnerKey: string(state.RunKey) + ":" + stepID,
					DueAt:    now,
					FiredAt:  now,
				}
			case 8: // Operator resolve failed
				in.Kind = contract.InputOperatorResolve
				in.OperatorResolution = &contract.OperatorResolution{
					Operator:      "op",
					Justification: "fuzz resolve",
					EffectKey:     m.EffectKey,
					TargetStatus:  "failed",
					ResolvedAt:    now,
				}
			}

			wasTerminal := state.Status.IsTerminal()
			prevStatus := state.Status
			prevVer := state.StateVersion
			dec, rerr := red.Reduce(state, in)
			if rerr != nil {
				continue
			}
			// Hard state-machine invariants:
			if dec.NextState.StateVersion != prevVer+1 {
				t.Fatalf("non-monotonic version: prev=%d next=%d", prevVer, dec.NextState.StateVersion)
			}
			if wasTerminal && dec.NextState.Status != prevStatus {
				t.Fatalf("terminal status mutated: %s -> %s", prevStatus, dec.NextState.Status)
			}
			if dec.NextState.Status.IsTerminal() {
				if len(dec.Commands) != 0 {
					t.Fatalf("terminal decision leaked %d commands on status %s", len(dec.Commands), dec.NextState.Status)
				}
				for _, tc := range dec.Timers {
					if tc.Op == "arm" {
						t.Fatalf("terminal decision armed timer %+v on status %s", tc, dec.NextState.Status)
					}
				}
			}
			state = dec.NextState
			acceptedInputs = append(acceptedInputs, in)
			acceptedDigests = append(acceptedDigests, dec.StateDigest)
		}

		// Deterministic replay invariant: re-running exact acceptedInputs produces identical StateDigests.
		var repState contract.WorkflowState
		for i, in := range acceptedInputs {
			dec, err := red.Reduce(repState, in)
			if err != nil {
				t.Fatalf("replay step %d failed unexpectedly: %v", i, err)
			}
			if dec.StateDigest != acceptedDigests[i] {
				t.Fatalf("non-deterministic reducer replay at step %d: %s != %s", i, dec.StateDigest, acceptedDigests[i])
			}
			repState = dec.NextState
		}
	})
}
