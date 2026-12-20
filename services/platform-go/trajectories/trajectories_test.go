package trajectories

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/outcomebank"
)

func testRecord(repo string, label Label) Record {
	return Record{
		TargetSlice: TargetSlice{
			FindingFingerprint: outcomebank.HashFindingFingerprint("audit-1", "fixture.php", 7, "Missing capability check"),
			Category:           "security",
			Language:           "PHP",
			PatternIDs:         []string{"sb-php-missing-capability-check"},
			RepoHash:           outcomebank.HashActor("repo", repo),
		},
		Label: label,
		Steps: []Step{
			{Seq: 1, Kind: "audit_finding", Status: "selected"},
			{Seq: 2, Kind: "sandbox_execution", Status: "completed", DetailCode: "e2b", DurationMs: 42},
			{Seq: 3, Kind: "verdict_evaluated", Status: "completed", DetailCode: string(label)},
		},
		VerificationProof: VerificationProof{
			CanaryMatched: label == LabelProven,
			EvidenceHash:  outcomebank.HashActor("evidence", string(label)),
			SandboxMode:   "e2b",
			Verdict:       string(label),
			TimedOut:      false,
		},
		Source:  SourcePocProver,
		HeldOut: false,
	}
}

func TestStoreRecordSnapshotRepoScopeAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trajectory-bank", "trajectory-bank.json")
	now := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	store, err := OpenStore(StoreConfig{Path: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(testRecord("wp/fixture-plugin", LabelUnproven)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(testRecord("other/repo", LabelProven)); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("store file must be 0600, got %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "wp/fixture-plugin") || strings.Contains(string(raw), "fixture.php") {
		t.Fatalf("persisted store must never contain raw repo or file paths: %s", raw)
	}

	reopened, err := OpenStore(StoreConfig{Path: path, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	snapshot := reopened.Snapshot(outcomebank.HashActor("repo", "wp/fixture-plugin"), 10)
	if len(snapshot) != 1 || snapshot[0].Label != LabelUnproven || snapshot[0].HeldOut {
		t.Fatalf("repo-scoped snapshot mismatch: %+v", snapshot)
	}
	if got := reopened.Count(); got != 2 {
		t.Fatalf("expected 2 retained trajectories, got %d", got)
	}

	// Snapshot is oldest-first by created_at regardless of insertion order.
	older := testRecord("wp/fixture-plugin", LabelInconclusive)
	older.CreatedAt = now.Add(-time.Hour)
	if _, err := reopened.Record(older); err != nil {
		t.Fatal(err)
	}
	ordered := reopened.Snapshot(outcomebank.HashActor("repo", "wp/fixture-plugin"), 1)
	if len(ordered) != 1 || ordered[0].Label != LabelInconclusive {
		t.Fatalf("snapshot limit must apply after oldest-first ordering: %+v", ordered)
	}

	// Recording with an existing ID is idempotent.
	dup := testRecord("wp/fixture-plugin", LabelProven)
	dup.ID = snapshot[0].ID
	stored, err := reopened.Record(dup)
	if err != nil {
		t.Fatal(err)
	}
	if stored.ID != snapshot[0].ID || stored.Label != LabelUnproven {
		t.Fatalf("duplicate ID must return the stored record: %+v", stored)
	}
	if got := reopened.Count(); got != 3 {
		t.Fatalf("duplicate ID must not append, count=%d", got)
	}
}

func TestRecordValidationRejectsHeldOutAndProse(t *testing.T) {
	heldOut := testRecord("wp/fixture-plugin", LabelProven)
	heldOut.HeldOut = true
	heldOut.Version = RecordVersion
	heldOut.ID = "traj-0123456789abcdef01234567"
	heldOut.CreatedAt = time.Now().UTC()
	if err := heldOut.Validate(); err == nil {
		t.Fatal("held-out record must fail validation")
	}

	prose := testRecord("wp/fixture-plugin", LabelUnproven)
	prose.Steps[1].DetailCode = "ran the code and it looked fine"
	prose.Version = RecordVersion
	prose.ID = "traj-0123456789abcdef01234567"
	prose.CreatedAt = time.Now().UTC()
	if err := prose.Validate(); err == nil {
		t.Fatal("free-prose step detail must fail validation")
	}

	store, err := OpenStore(StoreConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Record(heldOut); err == nil {
		t.Fatal("store must reject held-out records")
	}
	if got := store.Count(); got != 0 {
		t.Fatalf("held-out record must never enter the bank, count=%d", got)
	}
}
