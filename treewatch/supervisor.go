package treewatch

// SupervisorState combines Lineage Escalator and BridgeWatch state into one
// pure, serializable state machine snapshot.
type SupervisorState struct {
	Lineage LineageState     `json:"lineage"`
	Bridge  BridgeWatchState `json:"bridge"`
}

// SupervisorInput is the pure input to Reduce. NowUnixSec is supplied by the
// caller so Reduce performs zero wall-clock or I/O calls.
type SupervisorInput struct {
	NowUnixSec         int64               `json:"now_unix_sec"`
	LineageEdges       []LineageEdge       `json:"lineage_edges,omitempty"`
	ChildObservations  []ChildObservation  `json:"child_observations,omitempty"`
	BridgeObservations []BridgeObservation `json:"bridge_observations,omitempty"`
}

// SupervisorResult is the pure output of Reduce.
type SupervisorResult struct {
	State   SupervisorState `json:"state"`
	Effects []Effect        `json:"effects,omitempty"`
}

// Reduce executes one pure deterministic step across both Lineage Escalator
// and BridgeWatch. If either sub-reducer returns a validation error (such as
// ErrURLRejected), Reduce returns that error with zero emitted effects.
func Reduce(state SupervisorState, in SupervisorInput) (SupervisorResult, error) {
	linRes, err := ReduceLineage(state.Lineage, LineageInput{
		NowUnixSec:   in.NowUnixSec,
		Edges:        in.LineageEdges,
		Observations: in.ChildObservations,
	})
	if err != nil {
		return SupervisorResult{}, err
	}

	brRes, err := ReduceBridgeWatch(state.Bridge, BridgeWatchInput{
		NowUnixSec:   in.NowUnixSec,
		Observations: in.BridgeObservations,
	})
	if err != nil {
		return SupervisorResult{}, err
	}

	effects := make([]Effect, 0, len(linRes.Effects)+len(brRes.Effects))
	effects = append(effects, linRes.Effects...)
	effects = append(effects, brRes.Effects...)

	return SupervisorResult{
		State: SupervisorState{
			Lineage: linRes.State,
			Bridge:  brRes.State,
		},
		Effects: effects,
	}, nil
}
