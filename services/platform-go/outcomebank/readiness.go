package outcomebank

import "sort"

// MaxReadinessPatternsReported caps the per-pattern readiness list in public
// stats so the aggregate endpoint stays bounded as pattern links grow. The
// counts above the list always cover every pattern.
const MaxReadinessPatternsReported = 100

// PatternReadiness is the dry-run, reporting-only view of one pattern's
// outcome tally against the minimum-sample threshold. DryRunMultiplier is
// what ComputeMultiplier would return; it is never applied while the
// weights flag is off.
type PatternReadiness struct {
	PatternID        string       `json:"pattern_id"`
	Tally            PatternTally `json:"tally"`
	Decided          int          `json:"decided"`
	Needed           int          `json:"needed"`
	MeetsThreshold   bool         `json:"meets_threshold"`
	DryRunMultiplier float64      `json:"dry_run_multiplier"`
}

// WeightReadiness is the outcome-weight readiness gate report. It is
// reporting only: computing it never enables weights, never changes hint
// ranking, and never touches held-out data. EnablementReady stays false
// until a separate held-out measurement passes and an operator flips
// VERIFORGE_OUTCOME_WEIGHTS_ENABLED; this report only proves whether the
// volume thresholds are met.
type WeightReadiness struct {
	WeightsEnabled           bool               `json:"weights_enabled"`
	DryRun                   bool               `json:"dry_run"`
	MinSamples               int                `json:"min_samples"`
	MaxDelta                 float64            `json:"max_delta"`
	TotalOutcomes            int                `json:"total_outcomes"`
	DecidedOutcomes          int                `json:"decided_outcomes"`
	PatternLinks             int                `json:"pattern_links"`
	DecidedPatternLinks      int                `json:"decided_pattern_links"`
	DistinctPatterns         int                `json:"distinct_patterns"`
	PatternsMeetingThreshold int                `json:"patterns_meeting_threshold"`
	PatternsBelowThreshold   int                `json:"patterns_below_threshold"`
	MaxDecidedPerPattern     int                `json:"max_decided_per_pattern"`
	ThresholdMet             bool               `json:"threshold_met"`
	EnablementReady          bool               `json:"enablement_ready"`
	Blockers                 []string           `json:"blockers"`
	Patterns                 []PatternReadiness `json:"patterns"`
	PatternsTruncated        bool               `json:"patterns_truncated,omitempty"`
}

// ComputeWeightReadiness builds the readiness report from per-pattern
// tallies plus aggregate totals. Pure function: no I/O, no held-out data,
// no side effects on ranking.
func ComputeWeightReadiness(tallies map[string]PatternTally, totalOutcomes, decidedOutcomes int, cfg WeightConfig) WeightReadiness {
	minSamples := cfg.MinSamples
	if minSamples < 1 {
		minSamples = DefaultWeightMinSamples
	}
	maxDelta := cfg.MaxDelta
	if maxDelta <= 0 || maxDelta > DefaultWeightMaxDelta {
		maxDelta = DefaultWeightMaxDelta
	}
	dryCfg := WeightConfig{Enabled: false, MinSamples: minSamples, MaxDelta: maxDelta}

	report := WeightReadiness{
		WeightsEnabled:  cfg.Enabled,
		DryRun:          true,
		MinSamples:      minSamples,
		MaxDelta:        maxDelta,
		TotalOutcomes:   totalOutcomes,
		DecidedOutcomes: decidedOutcomes,
		Blockers:        []string{},
		Patterns:        []PatternReadiness{},
	}

	patterns := make([]PatternReadiness, 0, len(tallies))
	for id, tally := range tallies {
		decided := tally.DecidedCount()
		report.PatternLinks += decided + tally.Ignored
		report.DecidedPatternLinks += decided
		if decided > report.MaxDecidedPerPattern {
			report.MaxDecidedPerPattern = decided
		}
		needed := minSamples - decided
		if needed < 0 {
			needed = 0
		}
		meets := decided >= minSamples
		if meets {
			report.PatternsMeetingThreshold++
		} else {
			report.PatternsBelowThreshold++
		}
		patterns = append(patterns, PatternReadiness{
			PatternID:        id,
			Tally:            tally,
			Decided:          decided,
			Needed:           needed,
			MeetsThreshold:   meets,
			DryRunMultiplier: ComputeMultiplier(tally, dryCfg),
		})
	}
	report.DistinctPatterns = len(tallies)
	report.ThresholdMet = report.PatternsMeetingThreshold > 0

	// Deterministic order: most decided first, pattern ID as tie-break.
	sort.Slice(patterns, func(i, j int) bool {
		if patterns[i].Decided != patterns[j].Decided {
			return patterns[i].Decided > patterns[j].Decided
		}
		return patterns[i].PatternID < patterns[j].PatternID
	})
	if len(patterns) > MaxReadinessPatternsReported {
		patterns = patterns[:MaxReadinessPatternsReported]
		report.PatternsTruncated = true
	}
	report.Patterns = patterns

	if !cfg.Enabled {
		report.Blockers = append(report.Blockers, "weights_flag_off")
	}
	if !report.ThresholdMet {
		report.Blockers = append(report.Blockers, "no_pattern_meets_min_samples")
	}
	// Held-out measurement is a separate, later gate. Until it passes,
	// enablement is never ready from volume alone.
	report.Blockers = append(report.Blockers, "held_out_measurement_pending")
	report.EnablementReady = false
	return report
}

// WeightReadiness returns the dry-run readiness report for the store's
// current tallies. Reporting only; safe on a nil store.
func (s *Store) WeightReadiness(cfg WeightConfig) WeightReadiness {
	if s == nil {
		return ComputeWeightReadiness(nil, 0, 0, cfg)
	}
	agg := s.AggregateStats(cfg)
	return agg.WeightReadiness
}
