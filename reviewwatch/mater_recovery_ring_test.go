package reviewwatch

import (
	"fmt"
	"testing"

	"github.com/WillBeebe/mater/effect"
)

func TestRecoveryShadowVerifierBoundedRing(t *testing.T) {
	v := newRecoveryShadowVerifier()
	const total = 300
	for i := range total {
		host := effect.Hold
		if i == 10 {
			host = effect.RetrySame
		}
		v.record(effect.Compare(host, effect.Hold, fmt.Sprintf("sample-%03d", i)))
	}

	rep := v.report()
	if rep.Total != total || rep.Matches != total-1 || rep.Disagreements != 1 {
		t.Fatalf("unexpected counters: total=%d matches=%d disagreements=%d", rep.Total, rep.Matches, rep.Disagreements)
	}
	if len(rep.Comparisons) != maxShadowComparisons {
		t.Fatalf("len(Comparisons)=%d, want %d", len(rep.Comparisons), maxShadowComparisons)
	}
	wantFirst := fmt.Sprintf("sample-%03d", total-maxShadowComparisons)
	wantLast := fmt.Sprintf("sample-%03d", total-1)
	if rep.Comparisons[0].Reason != wantFirst || rep.Comparisons[len(rep.Comparisons)-1].Reason != wantLast {
		t.Fatalf("ring order mismatch: first=%q want %q, last=%q want %q", rep.Comparisons[0].Reason, wantFirst, rep.Comparisons[len(rep.Comparisons)-1].Reason, wantLast)
	}
}
