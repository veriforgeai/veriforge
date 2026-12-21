package bugbank

import (
	"math"
	"sort"
	"strings"
)

// SourceLocalFullContent labels hints recalled by the in-process full-content
// lexical channel (local_recall.go). Unlike the 0G neural layer, this channel
// scores the reviewed file content directly inside the process; no review
// content ever leaves the process through it, so the MinimizeDiffForEmbedding
// external-minimization contract is untouched.
const SourceLocalFullContent = "local-fullcontent"

// Full-content lexical recall thresholds. Candidates must be same-language as
// a query file (mirroring core retrieval's language partition) and clear
// DefaultMinSimilarity so weak lexical noise is never injected below the
// platform-wide minimum similarity floor.
const (
	localRecallChunkLines   = 25
	localRecallChunkStep    = 13
	localRecallMinMatched   = 2
	localRecallMinScore     = 0.06
	localRecallPrefilterTop = 512
)

// localRecallStopwords is a minimal English stop list for the local channel.
// It is much smaller than the hybrid reranker's list on purpose: domain words
// like error, output, file or check are meaningful bug-pattern anchors.
var localRecallStopwords = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "that": true, "this": true,
	"from": true, "into": true, "only": true, "not": true, "are": true, "use": true,
	"can": true, "may": true, "does": true, "without": true, "before": true, "after": true,
	"when": true, "else": true, "case": true, "then": true, "than": true, "but": true,
	"also": true, "its": true, "has": true, "have": true, "was": true, "were": true,
	"will": true, "would": true, "should": true, "could": true, "their": true, "there": true,
	"these": true, "those": true, "is": true, "an": true, "as": true, "by": true,
	"or": true, "of": true, "to": true, "in": true, "on": true, "at": true, "be": true,
	"it": true, "if": true, "a": true, "no": true, "so": true, "up": true, "do": true,
}

// localRecallAliases normalizes spelling variants that tokenize differently
// on each side (utf-8 vs utf8) so exact anchors still meet.
var localRecallAliases = map[string]string{"utf": "utf8", "uri": "url"}

// extractLocalRecallTokens splits text into lowercase identifier/domain tokens
// (camelCase and snake_case aware), keeping tokens of two or more characters.
func extractLocalRecallTokens(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var cur []rune

	flush := func() {
		if len(cur) >= 2 {
			w := strings.ToLower(string(cur))
			if !localRecallStopwords[w] {
				out = append(out, w)
				if alias, ok := localRecallAliases[w]; ok {
					out = append(out, alias)
				}
			}
		}
		cur = cur[:0]
	}
	runes := []rune(s)
	for i, c := range runes {
		isLower := c >= 'a' && c <= 'z'
		isUpper := c >= 'A' && c <= 'Z'
		isDigit := c >= '0' && c <= '9'
		switch {
		case isLower || isDigit:
			cur = append(cur, c)
		case isUpper:
			if len(cur) > 0 {
				prev := cur[len(cur)-1]
				prevLower := prev >= 'a' && prev <= 'z'
				prevDigit := prev >= '0' && prev <= '9'
				nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
				prevUpper := prev >= 'A' && prev <= 'Z'
				if prevLower || prevDigit || (prevUpper && nextLower) {
					flush()
				}
			}
			cur = append(cur, c)
		default:
			flush()
		}
	}
	flush()
	return out
}

// SetLocalFullContentRecallEnabled toggles the in-process full-content lexical
// recall channel. Call during initialization, before concurrent use.
func (r *Retriever) SetLocalFullContentRecallEnabled(enabled bool) {
	if r == nil {
		return
	}
	r.localRecallEnabled = enabled
}

// LocalFullContentRecallEnabled reports whether the in-process full-content
// lexical recall channel is active on this retriever.
func (r *Retriever) LocalFullContentRecallEnabled() bool {
	return r != nil && r.localRecallEnabled
}

type localRecallCandidate struct {
	entry indexedEntry
	score float64
}

// localFullContentCandidates scores production entries against the reviewed
// content using IDF-weighted coverage of each entry's bug-description tokens,
// with an exact class-anchor boost. Scoring is purely local: the full content
// is only tokenized in-process and never leaves the process.
func (r *Retriever) localFullContentCandidates(items []QueryItem, limit int) []RetrievedEntry {
	if r == nil || !r.localRecallEnabled || r.totalEntries == 0 || len(items) == 0 || limit < 1 {
		return nil
	}
	itemLangs := make(map[string]bool, len(items))
	whole := make(map[string]struct{}, 512)
	for _, item := range items {
		lang, ok := LanguageFromPath(item.Path)
		if !ok {
			// Mirror core retrieval: items whose language cannot be mapped
			// contribute neither tokens nor candidates.
			continue
		}
		itemLangs[lang] = true
		for _, tok := range extractLocalRecallTokens(item.Path) {
			whole[tok] = struct{}{}
		}
		for _, tok := range extractLocalRecallTokens(item.Content) {
			whole[tok] = struct{}{}
		}
	}
	if len(whole) == 0 || len(itemLangs) == 0 {
		return nil
	}

	// Stage 1: cheap whole-content pass picks the candidates worth chunk scoring.
	type prefilt struct {
		idx     int
		matched int
		weight  float64
	}
	prefilts := make([]prefilt, 0, 256)
	for i := range r.allEntries {
		ie := &r.allEntries[i]
		matched := 0
		var weight float64
		for _, tok := range ie.contentTokens {
			if _, hit := whole[tok]; hit {
				matched++
				w := r.contentIDF[tok]
				weight += w * w
			}
		}
		if matched >= localRecallMinMatched {
			prefilts = append(prefilts, prefilt{idx: i, matched: matched, weight: weight})
		}
	}
	if len(prefilts) == 0 {
		return nil
	}
	sort.Slice(prefilts, func(a, b int) bool {
		if prefilts[a].weight != prefilts[b].weight {
			return prefilts[a].weight > prefilts[b].weight
		}
		return r.allEntries[prefilts[a].idx].entry.ID < r.allEntries[prefilts[b].idx].entry.ID
	})
	if len(prefilts) > localRecallPrefilterTop {
		prefilts = prefilts[:localRecallPrefilterTop]
	}

	// Stage 2: chunk windows localize the evidence, so a strongly matching
	// region of a large file is not diluted by unrelated sections.
	type localRecallWindow struct {
		tokens map[string]struct{}
		lang   string
	}
	windows := make([]localRecallWindow, 0, 16)
	for _, item := range items {
		lang, ok := LanguageFromPath(item.Path)
		if !ok {
			continue
		}
		for _, ct := range localRecallChunkTokens(item.Content) {
			windows = append(windows, localRecallWindow{tokens: ct, lang: lang})
		}
	}
	if len(windows) == 0 {
		return nil
	}

	cands := make([]localRecallCandidate, 0, 64)
	for _, pf := range prefilts {
		ie := &r.allEntries[pf.idx]
		if !itemLangs[ie.entry.Language] {
			// Same eligibility as core retrieval: only entries in a query
			// file's language are ever injected.
			continue
		}
		best, matched := 0.0, 0
		for _, win := range windows {
			if win.lang != ie.entry.Language {
				// A window from another language's file never supplies the
				// evidence for this entry.
				continue
			}
			score, _, m, ok := r.scoreLocalRecallChunk(ie, win.tokens)
			if ok && score > best {
				best, matched = score, m
			}
		}
		if best <= 0 {
			continue
		}
		if matched < localRecallMinMatched || best < localRecallMinScore {
			continue
		}
		// The reported Similarity feeds the same min-similarity contract as
		// core retrieval, so candidates below DefaultMinSimilarity are never
		// surfaced.
		if score := roundSimilarity(best); score < DefaultMinSimilarity {
			continue
		}
		cands = append(cands, localRecallCandidate{entry: *ie, score: best})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(a, b int) bool {
		if cands[a].score != cands[b].score {
			return cands[a].score > cands[b].score
		}
		return cands[a].entry.entry.ID < cands[b].entry.entry.ID
	})

	selected := make([]RetrievedEntry, 0, limit)
	seenClass := make(map[string]bool, limit)
	for _, c := range cands {
		if len(selected) >= limit {
			break
		}
		classKey := strings.ToLower(c.entry.hint.Class)
		if seenClass[classKey] {
			continue
		}
		seenClass[classKey] = true
		selected = append(selected, retrievedFromIndexed(c.entry, roundSimilarity(c.score), SourceLocalFullContent))
	}
	return selected
}

// localRecallChunkTokens splits content into overlapping line windows plus the
// whole content as a fallback window, tokenized per window.
func localRecallChunkTokens(content string) []map[string]struct{} {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	lines := strings.Split(content, "\n")
	var out []map[string]struct{}
	add := func(s string) {
		toks := extractLocalRecallTokens(s)
		if len(toks) == 0 {
			return
		}
		set := make(map[string]struct{}, len(toks))
		for _, t := range toks {
			set[t] = struct{}{}
		}
		out = append(out, set)
	}
	add(content)
	for i := 0; i < len(lines); i += localRecallChunkStep {
		end := i + localRecallChunkLines
		if end > len(lines) {
			end = len(lines)
		}
		add(strings.Join(lines[i:end], "\n"))
		if end >= len(lines) {
			break
		}
	}
	return out
}

// scoreLocalRecallChunk scores one entry against one content window: the
// IDF-weighted share of the entry's bug description evidenced in the window,
// boosted by how much of the class anchor the window matches.
func (r *Retriever) scoreLocalRecallChunk(ie *indexedEntry, chunk map[string]struct{}) (score, anchorCov float64, matched int, ok bool) {
	var hitWeight float64
	for _, tok := range ie.contentTokens {
		if _, hit := chunk[tok]; hit {
			matched++
			w := r.contentIDF[tok]
			hitWeight += w * w
		}
	}
	if matched < 2 {
		return 0, 0, 0, false
	}
	entryWeight := r.contentWeight(ie)
	if entryWeight <= 0 {
		return 0, 0, 0, false
	}
	cov := hitWeight / entryWeight
	anchorWeight := 0.0
	anchorHit := 0.0
	anchorHits := 0
	for _, tok := range ie.anchorTokens {
		w := r.contentIDF[tok]
		anchorWeight += w
		if _, hit := chunk[tok]; hit {
			anchorHits++
			anchorHit += w
		}
	}
	if anchorWeight > 0 {
		anchorCov = anchorHit / anchorWeight
	} else if len(ie.anchorTokens) > 0 {
		// Every anchor token is uninformative (zero IDF); use unweighted
		// coverage so complete matching evidence still scores fully.
		anchorCov = float64(anchorHits) / float64(len(ie.anchorTokens))
	}
	if anchorHits == 0 {
		return 0, 0, matched, false
	}
	score = cov * (0.45 + 0.55*anchorCov)
	return score, anchorCov, matched, true
}

func (r *Retriever) contentWeight(ie *indexedEntry) float64 {
	var w float64
	for _, tok := range ie.contentTokens {
		iw := r.contentIDF[tok]
		w += iw * iw
	}
	return w
}

// augmentWithLocalFullContent merges the in-process full-content lexical
// channel into a base retrieval result. Base entries keep their slot unless a
// local candidate scores strictly higher for the same bug class; free slots
// are backfilled from local recall. The per-entry source records the local
// contribution so per-case hint precision can be audited.
func (r *Retriever) augmentWithLocalFullContent(items []QueryItem, base RetrievalResult) RetrievalResult {
	if r == nil || !r.localRecallEnabled || r.totalEntries == 0 || len(items) == 0 {
		return base
	}
	local := r.localFullContentCandidates(items, r.maxEntries)
	if len(local) == 0 {
		return base
	}
	combined := make([]RetrievedEntry, 0, len(base.Entries)+len(local))
	byID := make(map[string]int, len(base.Entries)+len(local))
	byClass := make(map[string]int, len(base.Entries)+len(local))
	for _, e := range base.Entries {
		byID[e.ID] = len(combined)
		byClass[strings.ToLower(e.Hint.Class)] = len(combined)
		combined = append(combined, e)
	}
	usedTokens := base.TotalTokens
	added := false
	for _, c := range local {
		classKey := strings.ToLower(c.Hint.Class)
		if idx, ok := byClass[classKey]; ok {
			current := combined[idx]
			if c.Similarity <= current.Similarity {
				continue
			}
			// A replacement that no longer fits the token budget would
			// be dropped by SelectBounded, losing the base hint too.
			if usedTokens-current.Tokens+c.Tokens > r.maxTokens {
				continue
			}
			combined[idx] = c
			byID[c.ID] = idx
			usedTokens += c.Tokens - current.Tokens
			added = true
			continue
		}
		if _, ok := byID[c.ID]; ok {
			continue
		}
		if usedTokens+c.Tokens > r.maxTokens {
			continue
		}
		byID[c.ID] = len(combined)
		byClass[classKey] = len(combined)
		combined = append(combined, c)
		usedTokens += c.Tokens
		added = true
	}
	if !added {
		return base
	}
	source := base.Source
	if source == "" {
		source = SourceLocalFullContent
	} else if !strings.Contains(source, SourceLocalFullContent) {
		source = source + "+" + SourceLocalFullContent
	}
	return r.SelectBounded(combined, source, base.FallbackReason)
}

// buildContentCorpusIDF computes IDF weights over the full hint text tokens
// (class, trigger, guard, root cause, example, fix, trap) across the whole
// production index, so rare bug-domain tokens dominate lexical scoring.
func buildContentCorpusIDF(entries []indexedEntry) map[string]float64 {
	if len(entries) == 0 {
		return nil
	}
	df := make(map[string]int, 8192)
	for _, ie := range entries {
		// Document frequency counts entries, not occurrences: a token
		// repeated inside one entry must raise its DF by exactly one.
		seen := make(map[string]struct{}, len(ie.contentTokens))
		for _, tok := range ie.contentTokens {
			if _, dup := seen[tok]; dup {
				continue
			}
			seen[tok] = struct{}{}
			df[tok]++
		}
	}
	n := float64(len(entries))
	idf := make(map[string]float64, len(df))
	for tok, count := range df {
		idf[tok] = math.Log((n + 1.0) / (float64(count) + 1.0))
	}
	return idf
}
