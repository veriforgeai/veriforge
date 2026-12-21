package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sieralabs/veriforge/services/platform-go/bugbank"
)

func logRetrievalFallback(res bugbank.RetrievalResult) {
	log.Printf("veriforge platform: bug-bank retrieval fallback=%s effective_source=%s entries=%d",
		sanitizeForLog(res.FallbackReason), sanitizeForLog(res.Source), len(res.Entries))
}

// retrieveBugBankResult runs the production retrieval path for a batch of
// query items: RetrieveWithContext under the review budget, plus the
// security cross-language recall merge used for security-mode reviews.
func retrieveBugBankResult(ctx context.Context, retriever *bugbank.Retriever, items []bugbank.QueryItem, mode string) bugbank.RetrievalResult {
	if ctx == nil {
		ctx = context.Background()
	}
	// Reserve the majority of the review context deadline for AI analysis:
	// cap pre-model retrieval to at most 25% of remaining parent budget when
	// the parent context has a deadline.
	retrievalCtx := ctx
	var cancelRetrieval context.CancelFunc
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem > 0 {
			budget := rem / 4
			if budget < 200*time.Millisecond {
				budget = rem / 2
			}
			retrievalCtx, cancelRetrieval = context.WithTimeout(ctx, budget)
			defer cancelRetrieval()
		}
	}
	res := retriever.RetrieveWithContext(retrievalCtx, items)
	if res.FallbackReason != "" {
		logRetrievalFallback(res)
	}
	if mode == "security" && len(res.Entries) < bugbank.MaxInjectedEntries {
		secRes := retriever.RetrieveSecurityCrossLanguage(items, bugbank.MaxInjectedEntries-len(res.Entries))
		if len(secRes.Entries) > 0 {
			seenID := make(map[string]bool, len(res.Entries))
			seenClass := make(map[string]bool, len(res.Entries))
			for _, e := range res.Entries {
				seenID[e.ID] = true
				seenClass[strings.ToLower(e.Class)] = true
			}
			for _, e := range secRes.Entries {
				if len(res.Entries) >= bugbank.MaxInjectedEntries {
					break
				}
				if seenID[e.ID] || seenClass[strings.ToLower(e.Class)] {
					continue
				}
				if res.TotalTokens+e.Tokens > bugbank.MaxInjectedTokens {
					continue
				}
				seenID[e.ID] = true
				seenClass[strings.ToLower(e.Class)] = true
				res.Entries = append(res.Entries, e)
				res.TotalTokens += e.Tokens
			}
			if res.Source == "" {
				res.Source = secRes.Source
			}
		}
	}
	return res
}

type bugBankHintsCaseInput struct {
	CaseID string             `json:"case_id"`
	Mode   string             `json:"mode"`
	Items  []bugBankHintsItem `json:"items"`
}

type bugBankHintsItem struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Kind    string `json:"kind,omitempty"`
}

type bugBankHintsRequest struct {
	Cases []bugBankHintsCaseInput `json:"cases"`
}

type bugBankHintsCaseOutput struct {
	CaseID         string                 `json:"case_id"`
	HintCount      int                    `json:"hint_count"`
	Hints          []BugBankHint          `json:"hints"`
	Entries        []BugBankInjectedEntry `json:"entries"`
	Source         string                 `json:"source"`
	FallbackReason string                 `json:"fallback_reason"`
	TotalTokens    int                    `json:"total_tokens"`
	RetrievalMS    int64                  `json:"retrieval_ms"`
	Error          string                 `json:"error,omitempty"`
}

type bugBankHintsBankOutput struct {
	BugTotal int `json:"bug_total"`
}

type bugBankHintsOutput struct {
	OK    bool                     `json:"ok"`
	Error string                   `json:"error,omitempty"`
	Bank  bugBankHintsBankOutput   `json:"bank"`
	Cases []bugBankHintsCaseOutput `json:"cases"`
}

func writeBugBankHintsJSON(w io.Writer, payload bugBankHintsOutput) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(payload)
}

const maxBugBankHintsRequestBytes = 32 << 20

func readBugBankHintsRequest(path string) (bugBankHintsRequest, error) {
	var req bugBankHintsRequest
	var raw []byte
	var err error
	if path == "-" {
		raw, err = io.ReadAll(io.LimitReader(os.Stdin, maxBugBankHintsRequestBytes+1))
	} else {
		file, openErr := os.Open(path)
		if openErr != nil {
			return req, fmt.Errorf("read request: %w", openErr)
		}
		raw, err = io.ReadAll(io.LimitReader(file, maxBugBankHintsRequestBytes+1))
		closeErr := file.Close()
		if err == nil {
			err = closeErr
		}
	}
	if err != nil {
		return req, fmt.Errorf("read request: %w", err)
	}
	if len(raw) > maxBugBankHintsRequestBytes {
		return req, fmt.Errorf("request exceeds %d bytes", maxBugBankHintsRequestBytes)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return req, fmt.Errorf("parse request: %w", err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return req, errors.New("parse request: trailing data after JSON object")
	}
	if len(req.Cases) == 0 {
		return req, errors.New("request must contain at least one case")
	}
	seen := make(map[string]bool, len(req.Cases))
	for i, c := range req.Cases {
		if strings.TrimSpace(c.CaseID) == "" {
			return req, fmt.Errorf("case %d: case_id is required", i)
		}
		if seen[c.CaseID] {
			return req, fmt.Errorf("duplicate case_id %q", c.CaseID)
		}
		seen[c.CaseID] = true
		if len(c.Items) == 0 {
			return req, fmt.Errorf("case %q: at least one item is required", c.CaseID)
		}
		for j, item := range c.Items {
			if strings.TrimSpace(item.Path) == "" || len(item.Path) > 512 {
				return req, fmt.Errorf("case %q item %d: invalid path", c.CaseID, j)
			}
			if item.Content == "" {
				return req, fmt.Errorf("case %q item %d: content is required", c.CaseID, j)
			}
		}
	}
	return req, nil
}

// runBugBankHints emits production-retrieval bug-bank hints for a batch of
// review inputs. It builds the retriever exactly as the review worker does
// (newBugBankRetriever with production env extensions) so the daily benchmark
// runs BANK ON through the same retrieval path production uses.
func runBugBankHints(args []string) int {
	flags := flag.NewFlagSet("bugbank-hints", flag.ContinueOnError)
	inputPath := flags.String("input", "", "path to hints request JSON (- for stdin)")
	outputPath := flags.String("output", "", "optional output path (default stdout)")
	timeout := flags.Duration("timeout", 20*time.Second, "per-case retrieval timeout")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	out := bugBankHintsOutput{OK: false}
	fail := func(code int, format string, a ...any) int {
		out.Error = fmt.Sprintf(format, a...)
		_ = writeBugBankHintsJSON(os.Stderr, out)
		return code
	}
	if strings.TrimSpace(*inputPath) == "" {
		return fail(2, "bugbank-hints: --input is required")
	}
	req, err := readBugBankHintsRequest(*inputPath)
	if err != nil {
		return fail(2, "bugbank-hints: %v", err)
	}
	retriever := newBugBankRetriever(mergevetGetenv, bugbank.SeedEntries)
	if retriever == nil || retriever.EntryCount() == 0 {
		return fail(1, "bugbank-hints: production bug-bank retrieval is unavailable (disabled or failed to load)")
	}
	out.Bank.BugTotal = retriever.EntryCount()

	results := make([]bugBankHintsCaseOutput, 0, len(req.Cases))
	for _, c := range req.Cases {
		item := bugBankHintsCaseOutput{CaseID: c.CaseID, Hints: []BugBankHint{}, Entries: []BugBankInjectedEntry{}}
		items := make([]bugbank.QueryItem, len(c.Items))
		for i, in := range c.Items {
			items[i] = bugbank.QueryItem{Path: in.Path, Content: in.Content, Kind: bugbank.ContentKind(in.Kind)}
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		started := time.Now()
		res := retrieveBugBankResult(ctx, retriever, items, c.Mode)
		cancel()
		item.RetrievalMS = time.Since(started).Milliseconds()
		item.Source = res.Source
		item.FallbackReason = res.FallbackReason
		item.TotalTokens = res.TotalTokens
		for _, entry := range res.Entries {
			src := entry.Source
			if src == "" {
				src = res.Source
			}
			item.Hints = append(item.Hints, BugBankHint{
				Class:        entry.Hint.Class,
				Category:     entry.Hint.Category,
				Trigger:      entry.Hint.Trigger,
				GuardMissing: entry.Hint.GuardMissing,
				RootCause:    entry.Hint.RootCause,
				Example:      entry.Hint.Example,
				FixExample:   entry.Hint.FixExample,
				Trap:         entry.Hint.Trap,
			})
			item.Entries = append(item.Entries, BugBankInjectedEntry{
				ID:         entry.ID,
				Class:      entry.Class,
				Language:   entry.Language,
				Similarity: entry.Similarity,
				Source:     src,
			})
		}
		item.HintCount = len(item.Hints)
		results = append(results, item)
	}
	out.OK = true
	out.Cases = results

	var writer io.Writer = os.Stdout
	if strings.TrimSpace(*outputPath) != "" {
		if dir := filepath.Dir(*outputPath); dir != "" {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return fail(1, "bugbank-hints: create output directory: %v", err)
			}
		}
		tmp, err := os.CreateTemp(filepath.Dir(*outputPath), ".bugbank-hints-*")
		if err != nil {
			return fail(1, "bugbank-hints: create output temp file: %v", err)
		}
		defer os.Remove(tmp.Name())
		if err := writeBugBankHintsJSON(tmp, out); err != nil {
			tmp.Close()
			return fail(1, "bugbank-hints: write output: %v", err)
		}
		if err := tmp.Close(); err != nil {
			return fail(1, "bugbank-hints: close output: %v", err)
		}
		if err := os.Chmod(tmp.Name(), 0o600); err != nil {
			return fail(1, "bugbank-hints: chmod output: %v", err)
		}
		if err := os.Rename(tmp.Name(), *outputPath); err != nil {
			return fail(1, "bugbank-hints: rename output: %v", err)
		}
	} else {
		if err := writeBugBankHintsJSON(writer, out); err != nil {
			return fail(1, "bugbank-hints: write stdout: %v", err)
		}
	}
	return 0
}
