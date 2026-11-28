// Package reporter delivers heartbeats synchronously and alert events
// asynchronously — queued on a background goroutine, retried with backoff,
// and buffered to local disk if the network stays down so an alert is
// never silently dropped.
package reporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
	"github.com/securityagent/agent/internal/telegram"
)

const (
	maxSpoolFiles  = 1000             // oldest buffered alerts are dropped beyond this
	replayInterval = 60 * time.Second // how often the disk buffer is retried while running
)

// permanent reports whether an HTTP status means the payload itself is bad and
// retrying can never succeed. Everything else — network errors, 5xx, 408, 429,
// and the account states 401/402/403 (which an admin can fix) — is retried.
func permanent(code int) bool {
	if code/100 != 4 {
		return false
	}
	switch code {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden,
		http.StatusRequestTimeout, http.StatusTooManyRequests:
		return false
	}
	return true
}

type Reporter struct {
	cfg    *config.Config
	client *http.Client
	queue  chan model.Event
	done   chan struct{}
	tg     *telegram.Notifier // nil when disabled
	tgWG   sync.WaitGroup
}

func New(cfg *config.Config) *Reporter {
	return &Reporter{
		cfg:    cfg,
		client: &http.Client{Timeout: cfg.HTTPTimeout()},
		queue:  make(chan model.Event, 512),
		done:   make(chan struct{}),
		tg:     telegram.New(cfg),
	}
}

func (r *Reporter) url(path string) string { return r.cfg.SaaS.BaseURL + path }

func (r *Reporter) post(ctx context.Context, path string, body []byte) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.url(path), bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.SaaS.APIKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// SendHeartbeat posts synchronously with a short timeout. A slow beat never
// blocks detection because it runs on its own goroutine.
func (r *Reporter) SendHeartbeat(ctx context.Context, hb model.Heartbeat) {
	if !r.cfg.SaaSEnabled() {
		return // standalone: no dashboard to report to
	}
	body, _ := json.Marshal(hb)
	code, err := r.post(ctx, "/api/v1/heartbeat", body)
	switch {
	case err != nil:
		log.Printf("[warn] heartbeat failed: %v", err)
	case code/100 == 2:
		log.Printf("[info] heartbeat ok (%d)", code)
	case code == 402:
		log.Printf("[warn] heartbeat refused (402) — server not covered by the account's plan")
	default:
		log.Printf("[warn] heartbeat rejected (%d)", code)
	}
}

// QueueEvent hands an alert to the async sender. Never blocks: if the queue
// is somehow full the event is spooled straight to disk.
func (r *Reporter) QueueEvent(ev model.Event) {
	if r.tg != nil {
		r.tgWG.Add(1)
		go func() { defer r.tgWG.Done(); r.tg.Send(context.Background(), ev) }()
	}
	select {
	case r.queue <- ev:
	default:
		if r.cfg.SaaSEnabled() {
			log.Printf("[warn] alert queue full — spooling to disk")
			r.spool(ev)
		} else {
			log.Printf("[warn] alert queue full — dropped %s", ev.Event.Rule)
		}
	}
}

// Run drains the queue until ctx is cancelled, then flushes what remains.
func (r *Reporter) Run(ctx context.Context) {
	defer close(r.done)
	if !r.cfg.SaaSEnabled() {
		if r.tg != nil {
			log.Printf("[info] no dashboard configured: standalone mode (alerts -> journal + Telegram)")
		} else {
			log.Printf("[warn] no dashboard and no Telegram configured: alerts will only be written to the journal")
		}
	}
	r.replaySpool(ctx)

	replay := time.NewTicker(replayInterval)
	defer replay.Stop()

	for {
		select {
		case <-ctx.Done():
			r.flush()
			return
		case <-replay.C:
			r.replaySpool(ctx) // re-send alerts buffered during an outage
		case ev := <-r.queue:
			r.deliver(ctx, ev)
		}
	}
}

// Wait blocks until Run has finished flushing.
func (r *Reporter) Wait() { <-r.done; r.tgWG.Wait() }

func (r *Reporter) deliver(ctx context.Context, ev model.Event) {
	if !r.cfg.SaaSEnabled() {
		// Standalone: the journal is the record (Telegram, if on, was already
		// triggered in QueueEvent). Nothing to retry or spool.
		ip := "-"
		if ev.Event.SourceIP != nil {
			ip = *ev.Event.SourceIP
		}
		log.Printf("[alert] rule=%s severity=%s ip=%s count=%d details=%v",
			ev.Event.Rule, ev.Event.Severity, ip, ev.Event.RawCount, ev.Event.Details)
		return
	}
	body, _ := json.Marshal(ev)
	retry := r.cfg.SaaS.Retry
	for attempt := 1; attempt <= retry.MaxAttempts; attempt++ {
		code, err := r.post(ctx, "/api/v1/events", body)
		switch {
		case err == nil && code/100 == 2:
			log.Printf("[info] delivered %s (attempt %d)", ev.Event.Rule, attempt)
			return
		case err == nil && permanent(code):
			log.Printf("[error] event %s rejected (%d) — payload invalid, not retrying", ev.Event.Rule, code)
			return
		}
		delay := time.Duration(math.Min(
			float64(retry.BaseDelay)*math.Pow(2, float64(attempt-1)),
			float64(retry.MaxDelay),
		)) * time.Second
		log.Printf("[warn] delivery failed for %s (attempt %d/%d); retry in %s",
			ev.Event.Rule, attempt, retry.MaxAttempts, delay)
		select {
		case <-ctx.Done():
			r.spool(ev)
			return
		case <-time.After(delay):
		}
	}
	log.Printf("[error] buffering %s to disk after %d failed attempts", ev.Event.Rule, retry.MaxAttempts)
	r.spool(ev)
}

func (r *Reporter) flush() {
	for {
		select {
		case ev := <-r.queue:
			if r.cfg.SaaSEnabled() {
				r.spool(ev) // shutting down: persist, deliver on next start
			}
		default:
			return
		}
	}
}

// --- disk buffer -----------------------------------------------------------

func (r *Reporter) spoolDir() string { return r.cfg.SaaS.SpoolDir }

func (r *Reporter) spool(ev model.Event) {
	dir := r.spoolDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		log.Printf("[error] cannot create spool dir: %v", err)
		return
	}
	r.trimSpool(dir)
	body, _ := json.MarshalIndent(ev, "", "  ")
	name := filepath.Join(dir, fmt.Sprintf("%d.json", time.Now().UnixNano()))
	tmp := name + ".tmp"
	if err := os.WriteFile(tmp, body, 0o640); err != nil {
		log.Printf("[error] spool write: %v", err)
		return
	}
	_ = os.Rename(tmp, name) // atomic publish
}

// trimSpool keeps the buffer bounded by dropping the oldest files.
func (r *Reporter) trimSpool(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && filepath.Ext(e.Name()) == ".json" {
			files = append(files, e.Name())
		}
	}
	for i := 0; len(files)-i >= maxSpoolFiles; i++ { // names are timestamps => sorted oldest first
		_ = os.Remove(filepath.Join(dir, files[i]))
		log.Printf("[warn] spool full — dropped oldest buffered alert %s", files[i])
	}
}

func (r *Reporter) replaySpool(ctx context.Context) {
	if !r.cfg.SaaSEnabled() {
		return
	}
	dir := r.spoolDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		path := filepath.Join(dir, e.Name())
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		code, err := r.post(ctx, "/api/v1/events", b)
		if err != nil || !(code/100 == 2 || permanent(code)) {
			break // still unreachable / refused: keep files, try again next tick
		}
		_ = os.Remove(path)
		n++
	}
	if n > 0 {
		log.Printf("[info] replayed %d buffered event(s) from previous run", n)
	}
}
