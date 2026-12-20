package hardnegatives

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

// StoreConfig configures durable storage and retention for the Hard Negative
// Bank. An empty Path selects a process-local in-memory store (fail-open
// fallback; aggregates still work, records do not survive a restart).
type StoreConfig struct {
	Path          string
	RetentionDays int
	MaxRecords    int
	Now           func() time.Time
}

// StoreConfigFromEnv reads persistence and retention settings. When
// VERIFORGE_HARD_NEGATIVE_BANK_PATH is unset but VERIFORGE_EVAL_DATASET_DIR
// is configured (staging/production Compose), the store defaults to
// <VERIFORGE_EVAL_DATASET_DIR>/hard-negative-bank/hard-negative-bank.json so
// records survive container recreates.
func StoreConfigFromEnv(getenv func(string) string) StoreConfig {
	cfg := StoreConfig{
		RetentionDays: DefaultRetentionDays,
		MaxRecords:    DefaultMaxRecords,
	}
	if getenv == nil {
		return cfg
	}
	path := strings.TrimSpace(getenv("VERIFORGE_HARD_NEGATIVE_BANK_PATH"))
	if path == "" {
		if dir := strings.TrimSpace(getenv("VERIFORGE_EVAL_DATASET_DIR")); dir != "" {
			path = filepath.Join(dir, "hard-negative-bank", "hard-negative-bank.json")
		}
	}
	cfg.Path = path
	if raw := strings.TrimSpace(getenv("VERIFORGE_HARD_NEGATIVE_RETENTION_DAYS")); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil && parsed >= 1 && parsed <= maxRetentionDays {
			cfg.RetentionDays = parsed
		}
	}
	return cfg
}

// AggregateStats is the public, aggregate-only view of the Hard Negative
// Bank. No fingerprints, repository hashes, or record identifiers are ever
// included.
type AggregateStats struct {
	Bank          string         `json:"bank"`
	Available     bool           `json:"available"`
	Total         int            `json:"total"`
	Observations  int            `json:"observations"`
	ByVerdict     map[string]int `json:"by_verdict"`
	ByCategory    map[string]int `json:"by_category"`
	ByLanguage    map[string]int `json:"by_language"`
	BySource      map[string]int `json:"by_source"`
	RetentionDays int            `json:"retention_days"`
	UpdatedAt     string         `json:"updated_at,omitempty"`
}

type persistedStore struct {
	SchemaVersion int       `json:"schema_version"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
	Records       []Record  `json:"records"`
}

// Store manages durable hard-negative records and public aggregate
// statistics. Safe for concurrent use.
type Store struct {
	mu            sync.RWMutex
	path          string
	retentionDays int
	maxRecords    int
	now           func() time.Time

	updatedAt   time.Time
	records     []Record
	byDedupeKey map[string]int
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
		byDedupeKey:   make(map[string]int),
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
	s.rebuildIndexLocked()
	if s.path != "" && (dirty || !fileExisted) {
		if _, err := s.persistLocked(); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Record validates and durably persists one hard negative. A repeat of the
// same fingerprint + verdict updates the existing record and increments its
// observation count instead of inflating the unique total.
func (s *Store) Record(rec Record) (Record, bool, error) {
	if s == nil {
		return Record{}, false, errors.New("hard-negative bank store is unavailable")
	}
	if rec.Version == 0 {
		rec.Version = RecordVersion
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = s.now().UTC()
	} else {
		rec.Timestamp = rec.Timestamp.UTC()
	}
	if rec.Observations < 1 {
		rec.Observations = 1
	}
	if rec.ID == "" {
		id, err := GenerateID()
		if err != nil {
			return Record{}, false, fmt.Errorf("generate hard-negative id: %w", err)
		}
		rec.ID = id
	}
	if err := rec.Validate(); err != nil {
		return Record{}, false, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if rec.Timestamp.Before(s.now().UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)) {
		return Record{}, false, errors.New("hard-negative record is already past the retention window")
	}

	prevRecords := cloneRecords(s.records)
	prevUpdated := s.updatedAt

	updated := false
	stored := cloneRecord(rec)
	if idx, exists := s.byDedupeKey[rec.DedupeKey()]; exists {
		stored.ID = s.records[idx].ID
		stored.Observations = s.records[idx].Observations + rec.Observations
		if s.records[idx].Timestamp.After(stored.Timestamp) {
			stored.Timestamp = s.records[idx].Timestamp
		}
		s.records[idx] = stored
		updated = true
	} else {
		s.records = append(s.records, stored)
	}
	if stored.Timestamp.After(s.updatedAt) {
		s.updatedAt = stored.Timestamp
	} else if s.updatedAt.IsZero() {
		s.updatedAt = s.now().UTC()
	}
	s.applyRetentionLocked(s.now())
	s.rebuildIndexLocked()

	if s.path != "" {
		if renamed, err := s.persistLocked(); err != nil {
			if !renamed {
				s.records = prevRecords
				s.updatedAt = prevUpdated
				s.rebuildIndexLocked()
			}
			return Record{}, false, err
		}
	}
	return cloneRecord(stored), updated, nil
}

// AggregateStats computes public counts-only statistics over retained records.
func (s *Store) AggregateStats() AggregateStats {
	agg := AggregateStats{
		Bank:      "hard_negative",
		Available: false,
		ByVerdict: map[string]int{
			string(VerdictUnproven):      0,
			string(VerdictInconclusive):  0,
			string(VerdictRejected):      0,
			string(VerdictFalsePositive): 0,
		},
		ByCategory:    map[string]int{},
		ByLanguage:    map[string]int{},
		BySource:      map[string]int{},
		RetentionDays: DefaultRetentionDays,
	}
	if s == nil {
		return agg
	}
	cutoff := s.now().UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	s.mu.RLock()
	expired := false
	for _, rec := range s.records {
		if rec.Timestamp.Before(cutoff) {
			expired = true
			break
		}
	}
	s.mu.RUnlock()
	if expired {
		s.mu.Lock()
		if s.applyRetentionLocked(s.now()) {
			s.rebuildIndexLocked()
			if s.path != "" {
				// Best-effort: aggregates stay correct in memory even if
				// this prune cannot be persisted right now.
				_, _ = s.persistLocked()
			}
		}
		s.mu.Unlock()
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	agg.Available = true
	agg.RetentionDays = s.retentionDays
	for _, rec := range s.records {
		agg.Total++
		agg.Observations += rec.Observations
		agg.ByVerdict[string(rec.Verdict)]++
		agg.ByCategory[rec.Category]++
		agg.ByLanguage[rec.Language]++
		agg.BySource[string(rec.Source)]++
	}
	if !s.updatedAt.IsZero() {
		agg.UpdatedAt = s.updatedAt.UTC().Format(time.RFC3339)
	}
	return agg
}

func (s *Store) applyRetentionLocked(now time.Time) bool {
	cutoff := now.UTC().Add(-time.Duration(s.retentionDays) * 24 * time.Hour)
	kept := make([]Record, 0, len(s.records))
	changed := false
	for _, rec := range s.records {
		if rec.Timestamp.Before(cutoff) {
			changed = true
			continue
		}
		kept = append(kept, rec)
	}
	if len(kept) > s.maxRecords {
		sort.SliceStable(kept, func(i, j int) bool {
			return kept[i].Timestamp.Before(kept[j].Timestamp)
		})
		kept = kept[len(kept)-s.maxRecords:]
		changed = true
	}
	s.records = kept
	return changed
}

func (s *Store) rebuildIndexLocked() {
	s.byDedupeKey = make(map[string]int, len(s.records))
	for i, rec := range s.records {
		s.byDedupeKey[rec.DedupeKey()] = i
	}
}

func (s *Store) loadLocked() (bool, error) {
	info, err := os.Lstat(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("stat hard-negative bank store: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return false, errors.New("hard-negative bank store path must not be a symlink")
	}
	if info.IsDir() {
		return false, errors.New("hard-negative bank store path must be a regular file")
	}
	if info.Mode().Perm() != 0o600 {
		if err := os.Chmod(s.path, 0o600); err != nil {
			return false, fmt.Errorf("tighten hard-negative bank store permissions to 0600: %w", err)
		}
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		return false, fmt.Errorf("read hard-negative bank store: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var disk persistedStore
	if err := json.Unmarshal(data, &disk); err != nil {
		return false, fmt.Errorf("decode hard-negative bank store: %w", err)
	}
	if disk.SchemaVersion != storeSchemaVersion {
		return false, fmt.Errorf("unsupported hard-negative bank schema version %d", disk.SchemaVersion)
	}
	s.updatedAt = disk.UpdatedAt.UTC()
	s.records = make([]Record, 0, len(disk.Records))
	s.byDedupeKey = make(map[string]int, len(disk.Records))
	for _, rec := range disk.Records {
		if err := rec.Validate(); err != nil {
			continue
		}
		key := rec.DedupeKey()
		if idx, dup := s.byDedupeKey[key]; dup {
			merged := cloneRecord(rec)
			merged.ID = s.records[idx].ID
			merged.Observations += s.records[idx].Observations
			s.records[idx] = merged
			continue
		}
		s.byDedupeKey[key] = len(s.records)
		s.records = append(s.records, cloneRecord(rec))
	}
	return true, nil
}

// persistLocked atomically writes the store file. The boolean reports
// whether the rename onto the store path already happened, so callers do
// not roll memory back away from what disk now holds.
func (s *Store) persistLocked() (bool, error) {
	if s.path == "" {
		return false, nil
	}
	if info, err := os.Lstat(s.path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, errors.New("hard-negative bank store path must not be a symlink")
		}
		if info.IsDir() {
			return false, errors.New("hard-negative bank store path must be a regular file")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("stat hard-negative bank store: %w", err)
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
		return false, fmt.Errorf("encode hard-negative bank store: %w", err)
	}
	payload = append(payload, '\n')
	return writeFileAtomic0600(s.path, payload)
}

func writeFileAtomic0600(path string, data []byte) (bool, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, fmt.Errorf("create hard-negative bank dir: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".hard-negative-bank-*.tmp")
	if err != nil {
		return false, fmt.Errorf("create temp hard-negative bank file: %w", err)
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
		return false, fmt.Errorf("chmod temp hard-negative bank file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("write temp hard-negative bank file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return false, fmt.Errorf("sync temp hard-negative bank file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return false, fmt.Errorf("close temp hard-negative bank file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, fmt.Errorf("rename hard-negative bank file: %w", err)
	}
	cleanup = false
	d, err := os.Open(dir)
	if err != nil {
		return true, fmt.Errorf("open hard-negative bank dir for sync: %w", err)
	}
	syncErr := d.Sync()
	closeErr := d.Close()
	if syncErr != nil {
		return true, fmt.Errorf("sync hard-negative bank dir: %w", syncErr)
	}
	if closeErr != nil {
		return true, fmt.Errorf("close hard-negative bank dir: %w", closeErr)
	}
	return true, nil
}

func cloneRecord(in Record) Record {
	out := in
	if len(in.PatternIDs) > 0 {
		out.PatternIDs = append([]string(nil), in.PatternIDs...)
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
