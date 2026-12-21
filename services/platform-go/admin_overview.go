package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"os"
	"strings"
	"time"
)

const (
	adminGitHubLoginsEnv = "ADMIN_GITHUB_LOGINS"
	adminEmailsEnv       = "ADMIN_EMAILS"
	defaultMeteringLog   = "/tmp/veriforge-metering.jsonl"
	defaultAIUsageLog    = "/tmp/veriforge-ai-usage.jsonl"
	maxMeteringLogBytes  = 32 << 20
)

type adminOverviewDeps struct {
	orchestrator  *Orchestrator
	users         *userAccountService
	openReviews   *openReviewService
	outcomes      *outcomeBankService
	hardNegatives *hardNegativeBankService
	githubApp     *githubAppService
	getenv        func(string) string
}

type adminBankSummary struct {
	Available bool   `json:"available"`
	Total     int    `json:"total"`
	UpdatedAt string `json:"updated_at,omitempty"`
	WaveCount int    `json:"wave_count,omitempty"`
}

type adminWaveStatus struct {
	Label         string         `json:"label"`
	Available     bool           `json:"available"`
	Reason        string         `json:"reason,omitempty"`
	Note          string         `json:"note,omitempty"`
	SecurityWaves int            `json:"security_waves,omitempty"`
	Waves         []bankWaveStat `json:"waves,omitempty"`
	BugTotal      int            `json:"bug_total,omitempty"`
	BugUpdatedAt  string         `json:"bug_updated_at,omitempty"`
	BankUpdatedAt string         `json:"bank_updated_at,omitempty"`
}

type adminReviewJobStats struct {
	Available bool   `json:"available"`
	Scope     string `json:"scope"`
	Reason    string `json:"reason,omitempty"`
	Total     int    `json:"total"`
	Queued    int    `json:"queued"`
	Running   int    `json:"running"`
	Completed int    `json:"completed"`
	Failed    int    `json:"failed"`
	Cancelled int    `json:"cancelled"`
}

type adminQuotaSummary struct {
	Available     bool   `json:"available"`
	Month         string `json:"month"`
	Reason        string `json:"reason,omitempty"`
	Accounts      int    `json:"accounts"`
	UsedThisMonth int    `json:"used_this_month"`
	MonthlyLimit  int    `json:"monthly_limit"`
}

type adminOpenBudgetSummary struct {
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
	HourlyLimit int    `json:"hourly_limit"`
	HourlyUsed  int    `json:"hourly_used"`
	DailyLimit  int    `json:"daily_limit"`
	DailyUsed   int    `json:"daily_used"`
}

type adminMeteringSummary struct {
	Available           bool           `json:"available"`
	Reason              string         `json:"reason,omitempty"`
	Records             int            `json:"records"`
	InputChars          int64          `json:"input_chars"`
	ByPlan              map[string]int `json:"by_plan,omitempty"`
	TokensCostAvailable bool           `json:"tokens_cost_available"`
	TokensCostReason    string         `json:"tokens_cost_reason,omitempty"`
	UsageRecords        int            `json:"usage_records"`
	PromptTokens        int64          `json:"prompt_tokens"`
	CompletionTokens    int64          `json:"completion_tokens"`
	TotalTokens         int64          `json:"total_tokens"`
	CachedTokens        int64          `json:"cached_tokens"`
	CostUSD             float64        `json:"cost_usd"`
	Incomplete          bool           `json:"incomplete,omitempty"`
	Note                string         `json:"note"`
}

type adminInstallationsSummary struct {
	Available bool   `json:"available"`
	Reason    string `json:"reason"`
	Total     int    `json:"total"`
	Suspended int    `json:"suspended"`
	CheckedAt string `json:"checked_at,omitempty"`
}

type adminServiceHealth struct {
	Available bool          `json:"available"`
	Status    string        `json:"status"`
	Service   string        `json:"service"`
	CheckedAt string        `json:"checked_at"`
	Storage   storageStatus `json:"storage"`
}

type adminOverviewResponse struct {
	GeneratedAt            string                      `json:"generated_at"`
	ServiceHealth          adminServiceHealth          `json:"service_health"`
	Banks                  map[string]adminBankSummary `json:"banks"`
	WaveStatus             adminWaveStatus             `json:"wave_status"`
	ReviewJobs             adminReviewJobStats         `json:"review_jobs"`
	QuotaUsage             adminQuotaSummary           `json:"quota_usage"`
	AnonymousBudget        adminOpenBudgetSummary      `json:"anonymous_budget"`
	Metering               adminMeteringSummary        `json:"metering"`
	GitHubAppInstallations adminInstallationsSummary   `json:"github_app_installations"`
}

func newAdminOverviewHandler(deps adminOverviewDeps) http.HandlerFunc {
	if deps.getenv == nil {
		deps.getenv = mergevetGetenv
	}
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if deps.users == nil || deps.users.store == nil {
			writeError(w, http.StatusServiceUnavailable, "account_storage_unavailable", "account storage is unavailable")
			return
		}
		profile, ok := deps.users.requireSession(w, r)
		if !ok {
			return
		}
		if !adminAllowlistAllows(profile, deps.getenv) {
			writeError(w, http.StatusForbidden, "admin_required", "admin access required")
			return
		}
		writeJSON(w, http.StatusOK, deps.snapshot(r.Context(), time.Now().UTC()))
	}
}

// adminAllowlistAllows checks the configured comma-separated GitHub login and
// email allowlists. An empty allowlist denies every profile.
func adminAllowlistAllows(profile UserProfile, getenv func(string) string) bool {
	login := strings.TrimSpace(profile.GitHubLogin)
	for _, candidate := range splitAdminList(getenv(adminGitHubLoginsEnv)) {
		if login != "" && strings.EqualFold(strings.TrimPrefix(candidate, "@"), login) {
			return true
		}
	}
	// Email allowlist matches only for GitHub-authenticated profiles, where
	// the address came from GitHub. Password signup accepts any address
	// without ownership proof, so it must never grant admin access.
	if !strings.EqualFold(strings.TrimSpace(profile.AuthProvider), "github") {
		return false
	}
	email := strings.TrimSpace(profile.Email)
	for _, candidate := range splitAdminList(getenv(adminEmailsEnv)) {
		if email != "" && strings.EqualFold(candidate, email) {
			return true
		}
	}
	return false
}

func splitAdminList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if value := strings.TrimSpace(part); value != "" {
			out = append(out, value)
		}
	}
	return out
}

func (d adminOverviewDeps) snapshot(ctx context.Context, now time.Time) adminOverviewResponse {
	bug := bugBankAggregate()
	security := loadSecBankAggregate()
	var outcomeTotal int
	var outcomeAvailable bool
	var outcomeUpdated string
	if d.outcomes != nil {
		stats := d.outcomes.aggregateStats()
		outcomeTotal = stats.Total
		outcomeAvailable = stats.Available
		outcomeUpdated = stats.UpdatedAt
	}
	var hardTotal int
	var hardAvailable bool
	var hardUpdated string
	if d.hardNegatives != nil {
		stats := d.hardNegatives.aggregateStats()
		hardTotal = stats.Total
		hardAvailable = stats.Available
		hardUpdated = stats.UpdatedAt
	}
	banks := map[string]adminBankSummary{
		"bug": {
			Available: bug.Available,
			Total:     bug.Total,
			UpdatedAt: bug.UpdatedAt,
		},
		"security": {
			Available: security.Available,
			Total:     security.Total,
			UpdatedAt: security.UpdatedAt,
			WaveCount: security.WaveCount,
		},
		"outcome": {
			Available: outcomeAvailable,
			Total:     outcomeTotal,
			UpdatedAt: outcomeUpdated,
		},
		"hard_negative": {
			Available: hardAvailable,
			Total:     hardTotal,
			UpdatedAt: hardUpdated,
		},
	}

	wave := adminWaveStatus{
		Label:        "Bank promotion status",
		BugTotal:     bug.Total,
		BugUpdatedAt: bug.UpdatedAt,
	}
	if security.Available && security.WaveCount > 0 {
		wave.Available = true
		wave.SecurityWaves = security.WaveCount
		wave.Waves = security.Waves
		wave.Note = "Counts come from the published bank aggregates; a live wave runner is not exposed."
	} else if !security.Available {
		wave.Reason = "Security bank wave counts are unavailable."
	} else {
		wave.Reason = "Security bank has not published wave counts yet."
	}
	var latestBankUpdate time.Time
	for _, bank := range banks {
		parsed, err := time.Parse(time.RFC3339, bank.UpdatedAt)
		if err == nil && parsed.After(latestBankUpdate) {
			latestBankUpdate = parsed
		}
	}
	if !latestBankUpdate.IsZero() {
		wave.BankUpdatedAt = latestBankUpdate.UTC().Format(time.RFC3339)
	}

	health := adminServiceHealth{
		Available: true,
		Status:    "ok",
		Service:   "platform-go",
		CheckedAt: now.Format(time.RFC3339),
	}
	if d.orchestrator != nil {
		health.Storage = d.orchestrator.storageStatus()
	}

	return adminOverviewResponse{
		GeneratedAt:            now.Format(time.RFC3339),
		ServiceHealth:          health,
		Banks:                  banks,
		WaveStatus:             wave,
		ReviewJobs:             d.reviewJobStats(),
		QuotaUsage:             d.quotaUsage(now),
		AnonymousBudget:        d.anonymousBudget(now),
		Metering:               readAdminMetering(),
		GitHubAppInstallations: d.installationsSummary(ctx),
	}
}

func (d adminOverviewDeps) installationsSummary(ctx context.Context) adminInstallationsSummary {
	if d.githubApp == nil {
		return adminInstallationsSummary{
			Reason: "GitHub App authentication is not configured.",
		}
	}
	total, suspended, checkedAt, err := d.githubApp.installationsSummary(ctx)
	if err != nil {
		return adminInstallationsSummary{Reason: err.Error()}
	}
	return adminInstallationsSummary{
		Available: true,
		Total:     total,
		Suspended: suspended,
		CheckedAt: checkedAt.UTC().Format(time.RFC3339),
	}
}

func (d adminOverviewDeps) reviewJobStats() adminReviewJobStats {
	stats := adminReviewJobStats{Scope: "current platform process"}
	if d.orchestrator == nil {
		stats.Reason = "Review job storage is unavailable."
		return stats
	}
	stats.Available = true
	d.orchestrator.mu.Lock()
	defer d.orchestrator.mu.Unlock()
	stats.Total = len(d.orchestrator.jobs)
	for _, record := range d.orchestrator.jobs {
		switch record.state {
		case StateQueued:
			stats.Queued++
		case StateRunning:
			stats.Running++
		case StateCompleted:
			stats.Completed++
		case StateFailed:
			stats.Failed++
		case StateCancelled:
			stats.Cancelled++
		}
	}
	return stats
}

func (d adminOverviewDeps) quotaUsage(now time.Time) adminQuotaSummary {
	summary := adminQuotaSummary{Month: now.Format("2006-01")}
	if d.users == nil || d.users.store == nil {
		summary.Reason = "Account storage is unavailable."
		return summary
	}
	store := d.users.store
	store.mu.RLock()
	ids := make([]string, 0, len(store.accountsByID))
	for id := range store.accountsByID {
		ids = append(ids, id)
	}
	store.mu.RUnlock()
	summary.Available = true
	summary.Accounts = len(ids)
	for _, id := range ids {
		used, limit, _, err := store.monthlyReviewQuota(id)
		if err != nil {
			continue
		}
		summary.UsedThisMonth += used
		summary.MonthlyLimit += limit
	}
	return summary
}

func (d adminOverviewDeps) anonymousBudget(now time.Time) adminOpenBudgetSummary {
	summary := adminOpenBudgetSummary{
		HourlyLimit: 60,
		DailyLimit:  300,
	}
	if d.openReviews == nil || d.openReviews.budget == nil {
		summary.Reason = "Anonymous open-review budget state is unavailable."
		return summary
	}
	budget := d.openReviews.budget
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.loadErr != nil {
		summary.Reason = "Anonymous open-review budget state is unavailable."
		return summary
	}
	summary.Available = true
	summary.HourlyLimit = budget.hourlyLimit
	summary.DailyLimit = budget.dailyLimit
	status := budget.statusLocked(now)
	summary.HourlyUsed = clampNonNegative(summary.HourlyLimit - status.HourlyRemaining)
	summary.DailyUsed = clampNonNegative(summary.DailyLimit - status.DailyRemaining)
	return summary
}

func clampNonNegative(value int) int {
	if value < 0 {
		return 0
	}
	return value
}

type meteringLogEntry struct {
	Timestamp  string `json:"ts"`
	Plan       string `json:"plan"`
	InputChars int64  `json:"input_chars"`
}

type aiUsageLogEntry struct {
	Timestamp        string  `json:"ts"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	CachedTokens     int64   `json:"cached_tokens"`
	ReasoningTokens  int64   `json:"reasoning_tokens"`
	CostUSD          float64 `json:"cost_usd"`
}

func readAdminMetering() adminMeteringSummary {
	summary := adminMeteringSummary{
		TokensCostAvailable: false,
		Note:                "Review metering counts admitted reviews and input characters; token and cost totals come from the AI service usage log.",
	}
	path := strings.TrimSpace(mergevetGetenv("VERIFORGE_METERING_LOG"))
	if path == "" {
		path = defaultMeteringLog
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			summary.Reason = "No metering records have been written yet."
		} else {
			summary.Reason = "Metering log is unavailable."
		}
		readAIUsageMetering(&summary)
		return summary
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		summary.Reason = "Metering log is not a regular file."
		readAIUsageMetering(&summary)
		return summary
	}
	file, err := os.Open(path)
	if err != nil {
		summary.Reason = "Metering log is unavailable."
		readAIUsageMetering(&summary)
		return summary
	}
	defer file.Close()
	summary.Available = true
	if info.Size() > maxMeteringLogBytes {
		summary.Incomplete = true
		summary.Note += " Review totals are partial: the log exceeds the bounded read limit."
	}
	summary.ByPlan = map[string]int{}
	scanner := bufio.NewScanner(io.LimitReader(file, maxMeteringLogBytes))
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	for scanner.Scan() {
		var entry meteringLogEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			continue
		}
		plan := strings.TrimSpace(entry.Plan)
		if plan == "" {
			plan = "unknown"
		}
		if entry.InputChars < 0 {
			entry.InputChars = 0
		}
		summary.Records++
		summary.InputChars += entry.InputChars
		summary.ByPlan[plan]++
	}
	if scanner.Err() != nil {
		summary.Incomplete = true
		summary.Note += " Review totals are partial: the metering log could not be fully read."
	}
	readAIUsageMetering(&summary)
	return summary
}

func readAIUsageMetering(summary *adminMeteringSummary) {
	path := strings.TrimSpace(mergevetGetenv("VERIFORGE_AI_METERING_LOG"))
	if path == "" {
		path = defaultAIUsageLog
	}
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			summary.TokensCostReason = "No AI usage records have been written yet."
		} else {
			summary.TokensCostReason = "AI usage log is unavailable."
		}
		return
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
		summary.TokensCostReason = "AI usage log is not a regular file."
		return
	}
	file, err := os.Open(path)
	if err != nil {
		summary.TokensCostReason = "AI usage log is unavailable."
		return
	}
	defer file.Close()
	summary.TokensCostAvailable = true
	if info.Size() > maxMeteringLogBytes {
		summary.Incomplete = true
		summary.Note += " Token and cost totals are partial: the AI usage log exceeds the bounded read limit."
	}
	scanner := bufio.NewScanner(io.LimitReader(file, maxMeteringLogBytes))
	scanner.Buffer(make([]byte, 64*1024), 64*1024)
	var cost float64
	for scanner.Scan() {
		var entry aiUsageLogEntry
		if err := json.Unmarshal(scanner.Bytes(), &entry); err != nil {
			continue
		}
		entry.PromptTokens = clampInt64NonNegative(entry.PromptTokens)
		entry.CompletionTokens = clampInt64NonNegative(entry.CompletionTokens)
		entry.TotalTokens = clampInt64NonNegative(entry.TotalTokens)
		entry.CachedTokens = clampInt64NonNegative(entry.CachedTokens)
		entryCost := entry.CostUSD
		if math.IsNaN(entryCost) || math.IsInf(entryCost, 0) || entryCost < 0 {
			entryCost = 0
		}
		summary.UsageRecords++
		summary.PromptTokens += entry.PromptTokens
		summary.CompletionTokens += entry.CompletionTokens
		summary.TotalTokens += entry.TotalTokens
		summary.CachedTokens += entry.CachedTokens
		cost += entryCost
	}
	summary.CostUSD = math.Round(cost*1e6) / 1e6
	if scanner.Err() != nil {
		summary.Incomplete = true
		summary.Note += " Token and cost totals are partial: the AI usage log could not be fully read."
	}
	if summary.UsageRecords == 0 {
		summary.TokensCostAvailable = false
		summary.TokensCostReason = "AI usage log is empty."
	}
}

func clampInt64NonNegative(value int64) int64 {
	if value < 0 {
		return 0
	}
	return value
}
