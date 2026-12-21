package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Anonymous one-scan trial: a visitor without an account may run exactly
// one review per IP/device, ever. Enforcement is server-side and durable:
// only HMAC-SHA256 hashes of the client IP and the browser-supplied device
// fingerprint are stored (state file mode 0600), never raw IPs.
//
// Operator test allowlist (never hardcode addresses in the repo):
//   - MERGEVET_ANON_TRIAL_ALLOWLIST: comma-separated IPs or device:<hex>
//   - MERGEVET_ANON_TRIAL_ALLOWLIST_PATH: file (mode 0600) with one IP or
//     device:<hex> per line; re-read on every claim so it can be edited
//     without a restart. A group/world-readable file is ignored.
const (
	anonTrialStatePathEnv     = "MERGEVET_ANON_TRIAL_STATE_PATH"
	anonTrialAllowlistEnv     = "MERGEVET_ANON_TRIAL_ALLOWLIST"
	anonTrialAllowlistPathEnv = "MERGEVET_ANON_TRIAL_ALLOWLIST_PATH"
	deviceFingerprintHeader   = "X-Device-Fingerprint"
)

type anonTrialState struct {
	SaltHex string            `json:"salt_hex"`
	Used    map[string]string `json:"used"` // hash -> first-used RFC3339
	Jobs    map[string]string `json:"jobs"` // job hash -> created RFC3339
}

type anonTrialStore struct {
	mu    sync.Mutex
	path  string
	salt  []byte
	used  map[string]string
	jobs  map[string]string
	ready bool
}

func anonTrialStatePath() string {
	if p := strings.TrimSpace(mergevetGetenv(anonTrialStatePathEnv)); p != "" {
		return p
	}
	if dir := strings.TrimSpace(mergevetGetenv("VERIFORGE_EVAL_DATASET_DIR")); dir != "" {
		return filepath.Join(dir, "anon-trial", "anon-trial.json")
	}
	return ""
}

func newAnonTrialStore() *anonTrialStore {
	s := &anonTrialStore{
		path: anonTrialStatePath(),
		used: map[string]string{},
		jobs: map[string]string{},
	}
	if s.path != "" {
		if raw, err := os.ReadFile(s.path); err == nil {
			var st anonTrialState
			if json.Unmarshal(raw, &st) == nil {
				if salt, err := hex.DecodeString(st.SaltHex); err == nil && len(salt) >= 16 {
					s.salt = salt
				}
				if st.Used != nil {
					s.used = st.Used
				}
				if st.Jobs != nil {
					s.jobs = st.Jobs
				}
			}
		}
	}
	if len(s.salt) == 0 {
		s.salt = make([]byte, 32)
		if _, err := rand.Read(s.salt); err != nil {
			log.Printf("veriforge platform: anon trial salt unavailable: %v", err)
			return s
		}
		s.mu.Lock()
		s.ready = true
		s.persistLocked()
		s.mu.Unlock()
		return s
	}
	s.ready = true
	return s
}

func (s *anonTrialStore) hash(kind, value string) string {
	mac := hmac.New(sha256.New, s.salt)
	mac.Write([]byte(kind + ":" + strings.TrimSpace(value)))
	return hex.EncodeToString(mac.Sum(nil))
}

func (s *anonTrialStore) persistLocked() {
	if s.path == "" {
		return
	}
	raw, err := json.Marshal(anonTrialState{
		SaltHex: hex.EncodeToString(s.salt),
		Used:    s.used,
		Jobs:    s.jobs,
	})
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		log.Printf("veriforge platform: anon trial state dir failed: %v", err)
		return
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		log.Printf("veriforge platform: anon trial state write failed: %v", err)
		return
	}
	if err := os.Rename(tmp, s.path); err != nil {
		log.Printf("veriforge platform: anon trial state rename failed: %v", err)
	}
}

func validDeviceFingerprint(fp string) bool {
	if len(fp) < 32 || len(fp) > 128 {
		return false
	}
	for _, c := range fp {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// allowlisted reports whether the IP or device is on the operator test
// allowlist. Entries are compared as hashes; raw values exist only in the
// operator's env/config file.
func (s *anonTrialStore) allowlisted(ip, deviceFP string) bool {
	if s == nil || !s.ready {
		return false
	}
	entries := []string{}
	if raw := strings.TrimSpace(mergevetGetenv(anonTrialAllowlistEnv)); raw != "" {
		entries = append(entries, strings.Split(raw, ",")...)
	}
	if path := strings.TrimSpace(mergevetGetenv(anonTrialAllowlistPathEnv)); path != "" {
		if info, err := os.Stat(path); err == nil {
			if info.Mode().Perm()&0o077 != 0 {
				log.Printf("veriforge platform: anon trial allowlist file %s is group/world accessible; ignoring (chmod 600)", path)
			} else if raw, err := os.ReadFile(path); err == nil {
				entries = append(entries, strings.Split(string(raw), "\n")...)
			}
		}
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		if strings.HasPrefix(entry, "device:") {
			if deviceFP != "" && hmac.Equal([]byte(s.hash("device", strings.ToLower(deviceFP))), []byte(s.hash("device", strings.ToLower(strings.TrimPrefix(entry, "device:"))))) {
				return true
			}
			continue
		}
		if ip != "" && hmac.Equal([]byte(s.hash("ip", ip)), []byte(s.hash("ip", entry))) {
			return true
		}
	}
	return false
}

type anonTrialClaim struct {
	store     *anonTrialStore
	ipHash    string
	devHash   string
	allowlist bool
	settled   bool
}

// claim atomically consumes the one anonymous scan for this IP/device.
// ok=false means the trial was already used (or the store is unavailable,
// which fails closed). Allowlisted operators never consume the trial.
func (s *anonTrialStore) claim(ip, deviceFP string) (*anonTrialClaim, bool) {
	if s == nil || !s.ready {
		return nil, false
	}
	deviceFP = strings.ToLower(strings.TrimSpace(deviceFP))
	if !validDeviceFingerprint(deviceFP) {
		deviceFP = ""
	}
	if s.allowlisted(ip, deviceFP) {
		return &anonTrialClaim{store: s, allowlist: true, settled: true}, true
	}
	claim := &anonTrialClaim{store: s, ipHash: s.hash("ip", ip)}
	if deviceFP != "" {
		claim.devHash = s.hash("device", deviceFP)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, seen := s.used[claim.ipHash]; seen {
		return nil, false
	}
	if claim.devHash != "" {
		if _, seen := s.used[claim.devHash]; seen {
			return nil, false
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	s.used[claim.ipHash] = now
	if claim.devHash != "" {
		s.used[claim.devHash] = now
	}
	s.persistLocked()
	return claim, true
}

// release refunds the claim when the scan never became a job (validation or
// preparation failure), so a broken first attempt does not burn the trial.
func (c *anonTrialClaim) release() {
	if c == nil || c.allowlist || c.settled {
		return
	}
	c.settled = true
	s := c.store
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.used, c.ipHash)
	if c.devHash != "" {
		delete(s.used, c.devHash)
	}
	s.persistLocked()
}

// attachJob records the admitted job so its result can be polled without an
// account; the job ID itself is unguessable and only its hash is stored.
func (c *anonTrialClaim) attachJob(jobID string) {
	if c == nil {
		return
	}
	c.settled = true
	c.store.attachJob(jobID)
}

// attachJob also records the codebase audit derived from a trial scan so the
// same visitor can poll it and prove its findings with the trial capability.
func (s *anonTrialStore) attachJob(jobID string) {
	if s == nil || !s.ready || jobID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour)
	for hash, created := range s.jobs {
		if t, err := time.Parse(time.RFC3339, created); err != nil || t.Before(cutoff) {
			delete(s.jobs, hash)
		}
	}
	s.jobs[s.hash("job", jobID)] = time.Now().UTC().Format(time.RFC3339)
	s.persistLocked()
}

func (s *anonTrialStore) isTrialJob(jobID string) bool {
	if s == nil || !s.ready || jobID == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.jobs[s.hash("job", jobID)]
	return ok
}

func deviceFingerprintFromRequest(r *http.Request) string {
	return strings.TrimSpace(r.Header.Get(deviceFingerprintHeader))
}
