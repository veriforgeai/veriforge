package outcomebank

import "testing"

func TestComputeWeightReadinessBelowThreshold(t *testing.T) {
	tallies := map[string]PatternTally{
		"pb-alpha": {Fixed: 3},
		"pb-beta":  {Fixed: 1, FalsePositive: 1, Ignored: 2},
	}
	r := ComputeWeightReadiness(tallies, 47, 47, WeightConfig{Enabled: false, MinSamples: 5, MaxDelta: 0.25})
	if r.WeightsEnabled || !r.DryRun || r.EnablementReady || r.ThresholdMet {
		t.Fatalf("gate must stay off/not-ready below threshold: %+v", r)
	}
	if r.DistinctPatterns != 2 || r.PatternsMeetingThreshold != 0 || r.PatternsBelowThreshold != 2 {
		t.Fatalf("pattern counts wrong: %+v", r)
	}
	if r.PatternLinks != 7 || r.DecidedPatternLinks != 5 || r.MaxDecidedPerPattern != 3 {
		t.Fatalf("link counts wrong: %+v", r)
	}
	if len(r.Patterns) != 2 || r.Patterns[0].PatternID != "pb-alpha" || r.Patterns[0].Needed != 2 || r.Patterns[0].DryRunMultiplier != 1.0 {
		t.Fatalf("per-pattern dry-run wrong: %+v", r.Patterns)
	}
	wantBlockers := map[string]bool{"weights_flag_off": true, "no_pattern_meets_min_samples": true, "held_out_measurement_pending": true}
	for _, b := range r.Blockers {
		delete(wantBlockers, b)
	}
	if len(wantBlockers) != 0 {
		t.Fatalf("missing blockers %v in %v", wantBlockers, r.Blockers)
	}
}

func TestComputeWeightReadinessMeetingThresholdStillDryRun(t *testing.T) {
	tallies := map[string]PatternTally{
		"pb-strong": {Fixed: 6},
		"pb-weak":   {FalsePositive: 5},
	}
	r := ComputeWeightReadiness(tallies, 11, 11, WeightConfig{Enabled: false, MinSamples: 5, MaxDelta: 0.25})
	if !r.ThresholdMet || r.PatternsMeetingThreshold != 2 {
		t.Fatalf("threshold should be met: %+v", r)
	}
	// Volume alone never enables: flag off + held-out pending keep the gate closed.
	if r.EnablementReady || r.WeightsEnabled {
		t.Fatalf("dry-run must not enable weights: %+v", r)
	}
	byID := map[string]PatternReadiness{}
	for _, p := range r.Patterns {
		byID[p.PatternID] = p
	}
	if byID["pb-strong"].DryRunMultiplier <= 1.0 || byID["pb-strong"].DryRunMultiplier > MaxWeightMultiplier {
		t.Fatalf("strong dry-run multiplier out of bounds: %+v", byID["pb-strong"])
	}
	if byID["pb-weak"].DryRunMultiplier >= 1.0 || byID["pb-weak"].DryRunMultiplier < MinWeightMultiplier {
		t.Fatalf("weak dry-run multiplier out of bounds: %+v", byID["pb-weak"])
	}
}

func TestComputeWeightReadinessEmptyAndDefaults(t *testing.T) {
	r := ComputeWeightReadiness(nil, 0, 0, WeightConfig{})
	if r.MinSamples != DefaultWeightMinSamples || r.MaxDelta != DefaultWeightMaxDelta {
		t.Fatalf("defaults not applied: %+v", r)
	}
	if r.Patterns == nil || r.Blockers == nil {
		t.Fatalf("empty slices must serialize as []: %+v", r)
	}
	var nilStore *Store
	if got := nilStore.WeightReadiness(WeightConfig{}); got.TotalOutcomes != 0 || got.EnablementReady {
		t.Fatalf("nil store readiness wrong: %+v", got)
	}
}
