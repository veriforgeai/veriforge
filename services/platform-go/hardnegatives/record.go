package hardnegatives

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

const RecordVersion = 1

// Verdict is the closed set of hard-negative dispositions. A hard negative is
// a finding that real execution or a real reviewer disposition did not
// support: an unproven or inconclusive sandbox proof, or a rejected /
// false-positive outcome.
type Verdict string

const (
	VerdictUnproven      Verdict = "unproven"
	VerdictInconclusive  Verdict = "inconclusive"
	VerdictRejected      Verdict = "rejected"
	VerdictFalsePositive Verdict = "false_positive"
)

var ValidVerdicts = map[Verdict]bool{
	VerdictUnproven:      true,
	VerdictInconclusive:  true,
	VerdictRejected:      true,
	VerdictFalsePositive: true,
}

// Source records which channel produced the hard negative.
type Source string

const (
	SourcePocProver Source = "poc_prover"
	SourceOutcome   Source = "outcome"
	SourceGitHubApp Source = "github_app"
	SourceAPI       Source = "api"
	SourcePatchLoop Source = "patch_loop"
)

var ValidSources = map[Source]bool{
	SourcePocProver: true,
	SourceOutcome:   true,
	SourceGitHubApp: true,
	SourceAPI:       true,
	SourcePatchLoop: true,
}

var (
	recordIDPattern = regexp.MustCompile(`^hn-[0-9a-f]{24}$`)
	// Reason is a bounded machine-readable slug, never free prose, so code,
	// finding text, or secrets cannot be smuggled into the bank through it.
	reasonPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{2,79}$`)
)

// Record is one metadata-only hard negative. Source code, diffs, file paths,
// finding prose, and raw repository or user identifiers are intentionally
// excluded from this schema.
type Record struct {
	Version            int       `json:"version"`
	ID                 string    `json:"id"`
	FindingFingerprint string    `json:"finding_fingerprint"`
	Category           string    `json:"category"`
	Language           string    `json:"language"`
	PatternIDs         []string  `json:"pattern_ids,omitempty"`
	Verdict            Verdict   `json:"verdict"`
	Reason             string    `json:"reason"`
	RepoHash           string    `json:"repo_hash"`
	Source             Source    `json:"source"`
	Observations       int       `json:"observations"`
	Timestamp          time.Time `json:"timestamp"`
}

func GenerateID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "hn-" + hex.EncodeToString(raw[:]), nil
}

func NormalizeVerdict(raw string) (Verdict, bool) {
	v := Verdict(strings.ToLower(strings.TrimSpace(raw)))
	if !ValidVerdicts[v] {
		return "", false
	}
	return v, true
}

func NormalizeSource(raw string) (Source, bool) {
	s := Source(strings.ToLower(strings.TrimSpace(raw)))
	if !ValidSources[s] {
		return "", false
	}
	return s, true
}

// DefaultReason returns the canonical reason slug for a verdict.
func DefaultReason(v Verdict) string {
	switch v {
	case VerdictUnproven:
		return "poc_not_reproduced"
	case VerdictInconclusive:
		return "poc_inconclusive"
	case VerdictRejected:
		return "finding_rejected"
	case VerdictFalsePositive:
		return "finding_false_positive"
	default:
		return "hard_negative"
	}
}

// NormalizeReason validates a reason slug, defaulting empty values from the
// verdict. Free text is rejected.
func NormalizeReason(raw string, v Verdict) (string, bool) {
	reason := strings.ToLower(strings.TrimSpace(raw))
	if reason == "" {
		return DefaultReason(v), true
	}
	if !reasonPattern.MatchString(reason) {
		return "", false
	}
	return reason, true
}

func (r Record) Validate() error {
	if r.Version != RecordVersion {
		return fmt.Errorf("unsupported hard-negative record version %d", r.Version)
	}
	if !recordIDPattern.MatchString(r.ID) {
		return errors.New("hard-negative id must match hn-<24-hex>")
	}
	if !outcomebank.IsSHA256Hex(r.FindingFingerprint) {
		return errors.New("finding_fingerprint must be a 64-character lowercase SHA-256 hex digest")
	}
	if !outcomebank.ValidCategories[r.Category] {
		return fmt.Errorf("invalid category %q", r.Category)
	}
	if !outcomebank.ValidLanguages[r.Language] {
		return fmt.Errorf("invalid language %q", r.Language)
	}
	if len(r.PatternIDs) > outcomebank.MaxPatternIDs {
		return fmt.Errorf("pattern_ids exceeds maximum of %d entries", outcomebank.MaxPatternIDs)
	}
	normalized, err := outcomebank.NormalizePatternIDs(r.PatternIDs)
	if err != nil {
		return err
	}
	if len(normalized) != len(r.PatternIDs) {
		return errors.New("pattern_ids must be unique")
	}
	if !ValidVerdicts[r.Verdict] {
		return fmt.Errorf("invalid verdict %q", r.Verdict)
	}
	if !reasonPattern.MatchString(r.Reason) {
		return errors.New("reason must be a bounded lowercase slug")
	}
	if !outcomebank.IsSHA256Hex(r.RepoHash) {
		return errors.New("repo_hash must be a 64-character lowercase SHA-256 hex digest")
	}
	if !ValidSources[r.Source] {
		return fmt.Errorf("invalid source %q", r.Source)
	}
	if r.Observations < 1 {
		return errors.New("observations must be at least 1")
	}
	if r.Timestamp.IsZero() {
		return errors.New("timestamp is required")
	}
	return nil
}

// DedupeKey is fingerprint + verdict: the same finding reaching the same
// negative verdict again updates one record instead of inflating totals,
// while a different verdict for the same finding stays distinguishable.
func (r Record) DedupeKey() string {
	return r.FindingFingerprint + ":" + string(r.Verdict)
}
