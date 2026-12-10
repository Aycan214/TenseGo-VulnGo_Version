package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Check is one family of security tests (TLS, headers, cookies, ...).
type Check interface {
	ID() string
	Name() string
	Description() string
	Rules() []Rule
	Run(ctx context.Context, t *Target) ([]Finding, error)
}

// EventKind tells whether a check started or finished.
type EventKind int

const (
	EventCheckStarted EventKind = iota
	EventCheckFinished
)

// Event reports scan progress to the UI.
type Event struct {
	Kind     EventKind
	CheckID  string
	Name     string
	Status   CheckStatus
	Findings int
	Worst    Severity
	Err      error
	Note     string // reason a check was skipped
	Duration time.Duration
}

// RunOptions tunes a scan.
type RunOptions struct {
	// Parallel is how many checks run at once (default 4). Requests are still
	// capped by Options.Concurrency.
	Parallel int
	// OnEvent receives progress events. Calls are serialized.
	OnEvent func(Event)
}

// Run executes checks against t and always returns a report. If ctx is
// cancelled the report is marked Interrupted and contains partial results.
func Run(ctx context.Context, t *Target, checks []Check, opts RunOptions) *Report {
	if opts.Parallel <= 0 {
		opts.Parallel = 4
	}
	var emitMu sync.Mutex
	emit := func(e Event) {
		if opts.OnEvent == nil {
			return
		}
		emitMu.Lock()
		defer emitMu.Unlock()
		opts.OnEvent(e)
	}

	rep := &Report{
		Target:    t.Label(),
		StartedAt: time.Now().UTC(),
		Checks:    make([]CheckResult, len(checks)),
	}
	findingsByCheck := make([][]Finding, len(checks))

	sem := make(chan struct{}, opts.Parallel)
	var wg sync.WaitGroup
	for i, c := range checks {
		cat := CategoryOf(c)
		for _, r := range c.Rules() {
			r.Category = cat
			rep.Rules = append(rep.Rules, r)
		}
		rep.Checks[i] = CheckResult{ID: c.ID(), Name: c.Name(), Category: cat, Status: StatusCancelled}

		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			emit(Event{Kind: EventCheckStarted, CheckID: c.ID(), Name: c.Name()})
			start := time.Now()
			findings, err := runCheck(ctx, c, t)
			elapsed := time.Since(start)

			status := StatusOK
			note := ""
			switch {
			case ctx.Err() != nil:
				status = StatusCancelled
			case errors.Is(err, ErrNotApplicable):
				status, note, err = StatusNotApplicable, SkipReason(err), nil
			case errors.Is(err, ErrUnavailable):
				status, note, err = StatusSkipped, SkipReason(err), nil
			case err != nil:
				status = StatusError
			}
			for j := range findings {
				findings[j].Check = c.ID()
				findings[j].Category = cat
			}
			findingsByCheck[i] = findings

			res := CheckResult{ID: c.ID(), Name: c.Name(), Category: cat, Status: status, Note: note, Findings: len(findings), DurationMs: elapsed.Milliseconds()}
			if err != nil && status == StatusError {
				res.Error = err.Error()
			}
			rep.Checks[i] = res
			emit(Event{
				Kind: EventCheckFinished, CheckID: c.ID(), Name: c.Name(), Status: status,
				Findings: len(findings), Worst: worst(findings), Err: err, Note: note, Duration: elapsed,
			})
		}()
	}
	wg.Wait()
	if cb := t.loadedCodebase(); cb != nil {
		rep.Repo, rep.Files = t.RepoName(), len(cb.Files)
	}
	rep.Pages = t.Pages()
	rep.Screenshots = t.Screenshots()
	t.Close() // stops a headless browser, if a check started one

	seen := make(map[string]bool)
	for _, fs := range findingsByCheck {
		for _, f := range fs {
			if seen[f.Fingerprint] {
				continue
			}
			seen[f.Fingerprint] = true
			rep.Findings = append(rep.Findings, f)
		}
	}
	SortFindings(rep.Findings)
	rep.FinishedAt = time.Now().UTC()
	rep.Interrupted = ctx.Err() != nil
	return rep
}

// runCheck isolates a check so a panic becomes an error instead of killing the scan.
func runCheck(ctx context.Context, c Check, t *Target) (findings []Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error in check %s: %v", c.ID(), r)
		}
	}()
	return c.Run(ctx, t)
}

func worst(findings []Finding) Severity {
	w := SeverityInfo
	for _, f := range findings {
		w = max(w, f.Severity)
	}
	return w
}

// SortFindings orders findings by severity (most severe first), then rule, then URL.
func SortFindings(fs []Finding) {
	slices.SortStableFunc(fs, func(a, b Finding) int {
		if c := cmp.Compare(b.Severity, a.Severity); c != 0 {
			return c
		}
		if c := cmp.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		return cmp.Compare(a.URL, b.URL)
	})
}
