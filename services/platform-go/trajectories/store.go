package trajectories

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	storeSchemaVersion = 1

	DefaultRetentionDays = 90
	DefaultMaxRecords    = 50000
	maxRetentionDays     = 365
)

// StoreConfig configures durable storage and retention for the trajectory
// bank. An empty Path selects a process-local in-memory store.
type StoreConfig struct {
	Path          string
	RetentionDays int
	MaxRecords    int
	Now           func() time.Time
}

// StoreConfigFromEnv reads persistence and retention settings. When
// VERIFORGE_TRAJECTORY_BANK_PATH is unset but VERIFORGE_EVAL_DATASET_DIR is
// configured, the store defaults to
// <VERIFORGE_EVAL_DATASET_DIR>/trajectory-bank/trajectory-bank.json.
func StoreConfigFromEnv(getenv func(string) string) StoreConfig {
	cfg := StoreConfig{
		RetentionDays: DefaultRetentionDays,
		MaxRecords:    DefaultMaxRecords,
	}
	if getenv == nil {
		return cfg
	}
	path := strings.TrimSpace(getenv("VERIFORGE_TRAJECTORY_BANK_PATH"))
	if path == "" {
		if dir := strings.TrimSpace(getenv("VERIFORGE_EVAL_DATASET_DIR")); dir != "" {
			path = filepath.Join(dir, "trajectory-bank", "trajectory-bank.json")
		}
	}
	cfg.Path = path
	if raw := strings.TrimSpace(getenv("VERIFORGE_TRAJECTORY_RETENTION_DAYS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= maxRetentionDays {
			cfg.RetentionDays = parsed
		}
	}
	return cfg
}

type persistedStore struct {
	SchemaVersion int       `json:"schema_version"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	Records       []Record  `json:"records"`
}

// Store manages durable trajectory records. Safe for concurrent use.
type Store struct {
	mu            sync.RWMutex
	path          string
	retentionDays int
	maxRecords    int
	now           func() time.Time

	updatedAt time.Time
	records   []Record
	// prunePersistPending is set when a retention prune changed memory
	// but could not be persisted, so later calls retry the cleanup write
	// instead of leaving expired records on disk indefinitely.
	prunePersistPending bool
}

func OpenStore(cfg StoreConfig) (*Store, error) {
	retention := cfg.RetentionDays
	if retention < 1 || retention > maxRetentionDays {
		retention = DefaultRetentionDays
	}
	maxRecords := cfg.MaxRecords
	if maxRecords < 1 {
		maxRecords = DefaultMaxRecords
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	s := &Store{
		path:          strings.TrimSpace(cfg.Path),
		retentionDays: retention,
		maxRecords:    maxRecords,
		now:           nowFn,
	}
	fileExisted := false
	if s.path != "" {
		existed, err := s.loadLocked()
		if err != nil {
			return nil, err
		}
		fileExisted = existed
	}
	dirty := s.applyRetentionLocked(s.now())
	if s.path != "" && (dirty || !fileExisted) {
		if _, err := s.persistLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Record validates and durably appends one trajectory. Held-out records
// are rejected by validation and never enter the bank.
func (s *Store) Record(rec Record) (Record, error) {
	if s == nil {
		return Record{}, errors.New("trajectory bank store is unavailable")
	}
	if rec.Version == 0 {
		rec.Version = RecordVersion
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = s.now().UTC()
	} else {
		rec.CreatedAt = rec.CreatedAt.UTC()
	}
	if rec.ID == "" {
		id, err := GenerateID()
		if err != nil {
			return Record{}, fmt.Errorf("generate trajectory id: %w", err)
		}
		rec.ID = id
	}
	if err := rec.Validate(); err != nil {
		return Record{}, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.CreatedAt.Before(s.now().UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)) {
		return Record{}, errors.New("trajectory record is already past the retention window")
	}
	// Idempotent by record ID: a retry with the same ID returns the
	// stored trajectory instead of appending a duplicate.
	for _, existing := range s.records {
		if existing.ID == rec.ID {
			return cloneRecord(existing), nil
		}
	}
	prevRecords := cloneRecords(s.records)
	prevUpdated := s.updatedAt
	stored := cloneRecord(rec)
	s.records = append(s.records, stored)
	if stored.CreatedAt.After(s.updatedAt) {
		s.updatedAt = stored.CreatedAt
	} else if s.updatedAt.IsZero() {
		s.updatedAt = s.now().UTC()
	}
	s.applyRetentionLocked(s.now())
	if s.path != "" {
		if renamed, err := s.persistLocked(); err != nil {
			if !renamed {
				s.records = prevRecords
				s.updatedAt = prevUpdated
			}
			return Record{}, err
		}
	}
	return cloneRecord(stored), nil
}

// Snapshot returns up to limit retained records for one repository hash,
// oldest first. Held-out records cannot exist in the store, and the
// export path filters them again as defense in depth.
func (s *Store) Snapshot(repoHash string, limit int) []Record {
	if s == nil || limit < 1 {
		return nil
	}
	s.pruneExpired()
	s.mu.RLock()
	defer s.mu.RUnlock()
	matching := make([]Record, 0, len(s.records))
	for _, rec := range s.records {
		if rec.HeldOut || rec.TargetSlice.RepoHash != repoHash {
			continue
		}
		matching = append(matching, cloneRecord(rec))
	}
	sort.SliceStable(matching, func(i, j int) bool {
		return matching[i].CreatedAt.Before(matching[j].CreatedAt)
	})
	if len(matching) > limit {
		matching = matching[:limit]
	}
	return matching
}

// Count returns the number of retained records (all repositories).
func (s *Store) Count() int {
	if s == nil {
		return 0
	}
	s.pruneExpired()
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.records)
}

func (s *Store) pruneExpired() {
	cutoff := s.now().UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	s.mu.RLock()
	expired := s.prunePersistPending
	if !expired {
		for _, rec := range s.records {
			if rec.CreatedAt.Before(cutoff) {
				expired = true
				break
			}
		}
	}
	s.mu.RUnlock()
	if !expired {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := s.applyRetentionLocked(s.now())
	if (changed || s.prunePersistPending) && s.path != "" {
		if _, err := s.persistLocked(); err != nil {
			s.prunePersistPending = true
			log.Printf("veriforge platform: trajectory retention prune could not be persisted: %v", err)
		} else {
			s.prunePersistPending = false
		}
	}
}

func (s *Store) applyRetentionLocked(now time.Time) bool {
	cutoff := now.UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	kept := make([]Record, 0, len(s.records))
	changed := false
	for _, rec := range s.records {
		if rec.CreatedAt.Before(cutoff) {
			changed = true
			continue
		}
		kept = append(kept, rec)
	}
	if len(kept) > s.maxRecords {
		sort.SliceStable(kept, func(i, j int) bool {
			return kept[i].CreatedAt.Before(kept[j].CreatedAt)
		})
		kept = kept[len(kept)-s.maxRecords:]
		changed = true
	}
	s.records = kept
	return changed
}

func (s *Store) loadLocked() (bool, error) {
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat trajectory bank store: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("trajectory bank store path must not be a symlink")
	}
	if info.IsDir() {
		return false, errors.New("trajectory bank store path must be a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		if err := os.Chmod(s.path, 0o600); err != nil {
			return false, fmt.Errorf("tighten trajectory bank store permissions to 0600: %w", err)
		}
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return false, fmt.Errorf("read trajectory bank store: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var disk persistedStore
	if err := json.Unmarshal(data, &disk); err != nil {
		return false, fmt.Errorf("decode trajectory bank store: %w", err)
	}
	if disk.SchemaVersion != storeSchemaVersion {
		return false, fmt.Errorf("unsupported trajectory bank schema version %d", disk.SchemaVersion)
	}
	s.updatedAt = disk.UpdatedAt.UTC()
	s.records = make([]Record, 0, len(disk.Records))
	skipped := 0
	for _, rec := range disk.Records {
		if err := rec.Validate(); err != nil {
			skipped++
			continue
		}
		s.records = append(s.records, cloneRecord(rec))
	}
	if skipped > 0 {
		log.Printf("veriforge platform: trajectory bank skipped %d invalid persisted record(s) on load", skipped)
	}
	return true, nil
}

// persistLocked atomically writes the store file; the boolean reports
// whether the rename already happened (see hardnegatives store).
func (s *Store) persistLocked() (bool, error) {
	if s.path == "" {
		return false, nil
	}
	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, errors.New("trajectory bank store path must not be a symlink")
		}
		if info.IsDir() {
			return false, errors.New("trajectory bank store path must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat trajectory bank store: %w", err)
	}
	disk := persistedStore{
		SchemaVersion: storeSchemaVersion,
		UpdatedAt:     s.updatedAt.UTC(),
		Records:       s.records,
	}
	if disk.Records == nil {
		disk.Records = []Record{}
	}
	payload, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return false, fmt.Errorf("encode trajectory bank store: %w", err)
	}
	payload = append(payload, '\n')
	return writeFileAtomic0600(s.path, payload)
}

func writeFileAtomic0600(path string, data []byte) (bool, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create trajectory bank dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".trajectory-bank-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temp trajectory bank file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("chmod temp trajectory bank file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write temp trajectory bank file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync temp trajectory bank file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close temp trajectory bank file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, fmt.Errorf("rename trajectory bank file: %w", err)
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return true, fmt.Errorf("open trajectory bank dir for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return true, fmt.Errorf("sync trajectory bank dir: %w", syncErr)
	}
	if closeErr != nil {
		return true, fmt.Errorf("close trajectory bank dir: %w", closeErr)
	}
	return true, nil
}

func cloneRecord(in Record) Record {
	out := in
	if len(in.TargetSlice.PatternIDs) > 0 {
		out.TargetSlice.PatternIDs = append([]string(nil), in.TargetSlice.PatternIDs...)
	}
	if len(in.Steps) > 0 {
		out.Steps = append([]Step(nil), in.Steps...)
	}
	if in.VerificationProof.ExitCode != nil {
		exit := *in.VerificationProof.ExitCode
		out.VerificationProof.ExitCode = &exit
	}
	return out
}

func cloneRecords(in []Record) []Record {
	out := make([]Record, len(in))
	for i, rec := range in {
		out[i] = cloneRecord(rec)
	}
	return out
}
