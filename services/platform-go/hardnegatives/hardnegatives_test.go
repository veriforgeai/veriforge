package hardnegatives

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

func testRecord(fp string, verdict Verdict) Record {
	return Record{
		FindingFingerprint: fp,
		Category:           "security",
		Language:           "PHP",
		PatternIDs:         []string{"sb-php-missing-capability-check"},
		Verdict:            verdict,
		Reason:             DefaultReason(verdict),
		RepoHash:           outcomebank.HashActor("repo", "example/plugin"),
		Source:             SourcePocProver,
	}
}

func TestStoreDedupePersistenceAndAggregates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hard-negative-bank", "hard-negative-bank.json")
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	store, err := OpenStore(StoreConfig{Path: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	fp := outcomebank.HashFindingFingerprint("audit-1", "fixture.php", 7, "Missing capability check")

	stored, updated, err := store.Record(testRecord(fp, VerdictUnproven))
	if err != nil || updated {
		t.Fatalf("first record: stored=%+v updated=%v err=%v", stored, updated, err)
	}
	again, updated, err := store.Record(testRecord(fp, VerdictUnproven))
	if err != nil || !updated {
		t.Fatalf("dedupe record: stored=%+v updated=%v err=%v", again, updated, err)
	}
	if again.ID != stored.ID || again.Observations != 2 {
		t.Fatalf("dedupe must keep id and count observations: %+v vs %+v", stored, again)
	}
	// A different verdict for the same fingerprint stays distinguishable.
	if _, updated, err := store.Record(testRecord(fp, VerdictInconclusive)); err != nil || updated {
		t.Fatalf("second verdict: updated=%v err=%v", updated, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat store: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store file must be 0600, got %v", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "example/plugin") || strings.Contains(string(raw), "fixture.php") {
		t.Fatalf("persisted store must never contain raw repo or file paths: %s", raw)
	}

	reopened, err := OpenStore(StoreConfig{Path: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	agg := reopened.AggregateStats()
	if !agg.Available || agg.Total != 2 || agg.Observations != 3 {
		t.Fatalf("unexpected aggregates after reopen: %+v", agg)
	}
	if agg.ByVerdict["unproven"] != 1 || agg.ByVerdict["inconclusive"] != 1 || agg.ByLanguage["PHP"] != 2 {
		t.Fatalf("unexpected aggregate breakdowns: %+v", agg)
	}
	encoded, _ := json.Marshal(agg)
	if strings.Contains(string(encoded), fp) || strings.Contains(string(encoded), "repo_hash") {
		t.Fatalf("public aggregates must not leak fingerprints or repo hashes: %s", encoded)
	}
}

func TestStoreRetentionPrunesOldRecords(t *testing.T) {
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	store, err := OpenStore(StoreConfig{RetentionDays: 90, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	old := testRecord(outcomebank.HashFindingFingerprint("audit-old", "a.php", 1, "Old"), VerdictRejected)
	old.Timestamp = now.Add(-91 * 24 * time.Hour)
	old.Source = SourceOutcome
	if _, _, err := store.Record(old); err == nil {
		t.Fatal("record already past retention must be rejected, not silently pruned after success")
	}
	if agg := store.AggregateStats(); agg.Total != 0 {
		t.Fatalf("record past retention must not be counted, got %+v", agg)
	}
}

func TestRecordValidationRejectsProseAndBadMetadata(t *testing.T) {
	fp := outcomebank.HashFindingFingerprint("audit-1", "a.php", 1, "Title")
	cases := []Record{}
	prose := testRecord(fp, VerdictUnproven)
	prose.Reason = "the code looked fine to me"
	cases = append(cases, prose)
	badVerdict := testRecord(fp, Verdict("proven"))
	cases = append(cases, badVerdict)
	badRepo := testRecord(fp, VerdictUnproven)
	badRepo.RepoHash = "example/plugin"
	cases = append(cases, badRepo)
	badPattern := testRecord(fp, VerdictUnproven)
	badPattern.PatternIDs = []string{"not a pattern id"}
	cases = append(cases, badPattern)
	for i, rec := range cases {
		rec.Version = RecordVersion
		rec.ID = "hn-0123456789abcdef01234567"
		rec.Observations = 1
		rec.Timestamp = time.Now().UTC()
		if err := rec.Validate(); err == nil {
			t.Fatalf("case %d must fail validation: %+v", i, rec)
		}
	}
	if _, ok := NormalizeReason("free prose reason", VerdictUnproven); ok {
		t.Fatal("free-prose reason must be rejected")
	}
	if reason, ok := NormalizeReason("", VerdictFalsePositive); !ok || reason != "finding_false_positive" {
		t.Fatalf("default reason mismatch: %q %v", reason, ok)
	}
}
