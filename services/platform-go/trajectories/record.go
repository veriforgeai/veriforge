package trajectories

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

const (
	RecordVersion = 1
	MaxSteps      = 32
)

// Label is the closed set of trajectory outcomes.
type Label string

const (
	LabelProven        Label = "proven"
	LabelUnproven      Label = "unproven"
	LabelInconclusive  Label = "inconclusive"
	LabelRejected      Label = "rejected"
	LabelFalsePositive Label = "false_positive"
	LabelPatchVerified Label = "patch_verified"
	LabelPatchFailed   Label = "patch_failed"
)

var ValidLabels = map[Label]bool{
	LabelProven:        true,
	LabelUnproven:      true,
	LabelInconclusive:  true,
	LabelRejected:      true,
	LabelFalsePositive: true,
	LabelPatchVerified: true,
	LabelPatchFailed:   true,
}

// Source records which channel produced the trajectory.
type Source string

const (
	SourcePocProver Source = "poc_prover"
	SourceOutcome   Source = "outcome"
	SourceGitHubApp Source = "github_app"
	SourcePatchLoop Source = "patch_loop"
)

var ValidSources = map[Source]bool{
	SourcePocProver: true,
	SourceOutcome:   true,
	SourceGitHubApp: true,
	SourcePatchLoop: true,
}

var (
	recordIDPattern = regexp.MustCompile(`^traj-[0-9a-f]{24}$`)
	// Step kinds, statuses, and detail codes are bounded slugs, never free
	// prose, so code, finding text, or secrets cannot enter a trajectory.
	slugPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{1,79}$`)
)

// TargetSlice identifies the finding under test by hash and metadata only.
// Raw code, file paths, and finding prose are never stored or exported.
type TargetSlice struct {
	FindingFingerprint string   `json:"finding_fingerprint"`
	Category           string   `json:"category"`
	Language           string   `json:"language"`
	PatternIDs         []string `json:"pattern_ids,omitempty"`
	RepoHash           string   `json:"repo_hash"`
}

// Step is one metadata-only trajectory step.
type Step struct {
	Seq        int    `json:"seq"`
	Kind       string `json:"kind"`
	Status     string `json:"status"`
	DetailCode string `json:"detail_code,omitempty"`
	DurationMs int64  `json:"duration_ms,omitempty"`
}

// VerificationProof carries the sandbox verification evidence by hash.
type VerificationProof struct {
	CanaryMatched bool   `json:"canary_matched"`
	EvidenceHash  string `json:"evidence_hash"`
	SandboxMode   string `json:"sandbox_mode"`
	Verdict       string `json:"verdict"`
	ExitCode      *int   `json:"exit_code"`
	TimedOut      bool   `json:"timed_out"`
}

// Record is one structured trajectory. HeldOut is always false: held-out
// measurement data is never recorded here and never exported.
type Record struct {
	Version           int               `json:"version"`
	ID                string            `json:"id"`
	TargetSlice       TargetSlice       `json:"target_slice"`
	Label             Label             `json:"label"`
	Steps             []Step            `json:"steps"`
	VerificationProof VerificationProof `json:"verification_proof"`
	Source            Source            `json:"source"`
	HeldOut           bool              `json:"held_out"`
	CreatedAt         time.Time         `json:"created_at"`
}

func GenerateID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "traj-" + hex.EncodeToString(raw[:]), nil
}

func (r Record) Validate() error {
	if r.Version != RecordVersion {
		return fmt.Errorf("unsupported trajectory record version %d", r.Version)
	}
	if !recordIDPattern.MatchString(r.ID) {
		return errors.New("trajectory id must match traj-<24-hex>")
	}
	if r.HeldOut {
		return errors.New("held-out records are never stored in the trajectory bank")
	}
	ts := r.TargetSlice
	if !outcomebank.IsSHA256Hex(ts.FindingFingerprint) {
		return errors.New("target_slice.finding_fingerprint must be a 64-character lowercase SHA-256 hex digest")
	}
	if !outcomebank.ValidCategories[ts.Category] {
		return fmt.Errorf("invalid target_slice.category %q", ts.Category)
	}
	if !outcomebank.ValidLanguages[ts.Language] {
		return fmt.Errorf("invalid target_slice.language %q", ts.Language)
	}
	if len(ts.PatternIDs) > outcomebank.MaxPatternIDs {
		return fmt.Errorf("target_slice.pattern_ids exceeds maximum of %d entries", outcomebank.MaxPatternIDs)
	}
	normalized, err := outcomebank.NormalizePatternIDs(ts.PatternIDs)
	if err != nil {
		return err
	}
	if len(normalized) != len(ts.PatternIDs) {
		return errors.New("target_slice.pattern_ids must be unique")
	}
	if !outcomebank.IsSHA256Hex(ts.RepoHash) {
		return errors.New("target_slice.repo_hash must be a 64-character lowercase SHA-256 hex digest")
	}
	if !ValidLabels[r.Label] {
		return fmt.Errorf("invalid label %q", r.Label)
	}
	if len(r.Steps) == 0 || len(r.Steps) > MaxSteps {
		return fmt.Errorf("steps must contain between 1 and %d entries", MaxSteps)
	}
	for i, step := range r.Steps {
		if step.Seq != i+1 {
			return errors.New("steps must be sequentially numbered from 1")
		}
		if !slugPattern.MatchString(step.Kind) || !slugPattern.MatchString(step.Status) {
			return errors.New("step kind and status must be bounded lowercase slugs")
		}
		if step.DetailCode != "" && !slugPattern.MatchString(step.DetailCode) {
			return errors.New("step detail_code must be a bounded lowercase slug")
		}
		if step.DurationMs < 0 {
			return errors.New("step duration_ms must not be negative")
		}
	}
	vp := r.VerificationProof
	if !outcomebank.IsSHA256Hex(vp.EvidenceHash) {
		return errors.New("verification_proof.evidence_hash must be a 64-character lowercase SHA-256 hex digest")
	}
	if vp.SandboxMode != "e2b" && vp.SandboxMode != "none" {
		return fmt.Errorf("invalid verification_proof.sandbox_mode %q", vp.SandboxMode)
	}
	if !slugPattern.MatchString(vp.Verdict) {
		return errors.New("verification_proof.verdict must be a bounded lowercase slug")
	}
	if !ValidSources[r.Source] {
		return fmt.Errorf("invalid source %q", r.Source)
	}
	if r.CreatedAt.IsZero() {
		return errors.New("created_at is required")
	}
	return nil
}

// SlugifyDetail converts an internal mode string into a valid detail slug,
// returning "" when it cannot be represented safely.
func SlugifyDetail(raw string) string {
	slug := strings.ToLower(strings.TrimSpace(raw))
	if slugPattern.MatchString(slug) {
		return slug
	}
	return ""
}
