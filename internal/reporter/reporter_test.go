package reporter

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

func newR(t *testing.T, url string) *Reporter {
	t.Helper()
	cfg := &config.Config{}
	cfg.SaaS.BaseURL = url
	cfg.SaaS.APIKey = "k"
	cfg.SaaS.RequestTimeout = 2
	cfg.SaaS.Retry.MaxAttempts = 1
	cfg.SaaS.Retry.BaseDelay = 1
	cfg.SaaS.Retry.MaxDelay = 1
	cfg.SaaS.SpoolDir = t.TempDir()
	return New(cfg)
}

func ev() model.Event { return model.NewEvent("a", "1", "r", "high", "", 0, nil) }
func files(t *testing.T, r *Reporter) int {
	m, _ := filepath.Glob(filepath.Join(r.spoolDir(), "*.json"))
	return len(m)
}

func TestPermanent(t *testing.T) {
	for code, want := range map[int]bool{400: true, 404: true, 422: true, 401: false, 402: false, 403: false,
		408: false, 429: false, 500: false, 503: false, 200: false} {
		if permanent(code) != want {
			t.Errorf("permanent(%d) != %v", code, want)
		}
	}
}

// 429 used to be spooled and then DELETED on replay while still rate-limited.
func TestRateLimitedEventIsKeptNotDropped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(429) }))
	defer srv.Close()
	r := newR(t, srv.URL)
	r.deliver(context.Background(), ev())
	if files(t, r) != 1 {
		t.Fatal("429 event should be spooled")
	}
	r.replaySpool(context.Background())
	if files(t, r) != 1 {
		t.Fatal("429 replay must keep the file")
	}
}

func TestInvalidPayloadDroppedNotSpooled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(422) }))
	defer srv.Close()
	r := newR(t, srv.URL)
	r.deliver(context.Background(), ev())
	if files(t, r) != 0 {
		t.Fatal("422 must not be spooled")
	}
}

// Outage: event is spooled, then re-sent by replay once the server is back.
func TestSpoolReplayedAfterOutage(t *testing.T) {
	var up atomic.Bool
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !up.Load() {
			w.WriteHeader(503)
			return
		}
		got.Add(1)
	}))
	defer srv.Close()
	r := newR(t, srv.URL)
	r.deliver(context.Background(), ev())
	r.deliver(context.Background(), ev())
	if files(t, r) != 2 {
		t.Fatalf("want 2 spooled, got %d", files(t, r))
	}
	r.replaySpool(context.Background()) // still down: keep both
	if files(t, r) != 2 {
		t.Fatal("files lost while server down")
	}
	up.Store(true)
	r.replaySpool(context.Background())
	if files(t, r) != 0 || got.Load() != 2 {
		t.Fatalf("after recovery want 0 files/2 delivered, got %d/%d", files(t, r), got.Load())
	}
}

func TestSpoolIsBounded(t *testing.T) {
	r := newR(t, "http://127.0.0.1:1")
	for i := 0; i < maxSpoolFiles+25; i++ {
		os.WriteFile(filepath.Join(r.spoolDir(), "x"+string(rune('a'+i%26))+itoa(i)+".json"), []byte("{}"), 0o640)
	}
	r.spool(ev())
	if n := files(t, r); n > maxSpoolFiles {
		t.Fatalf("spool has %d files, cap %d", n, maxSpoolFiles)
	}
}

func itoa(i int) string {
	b := []byte{}
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b) + "0"
}

// Standalone: nothing is POSTed and nothing is written to disk.
func TestStandaloneSendsAndSpoolsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	r := newR(t, srv.URL)
	r.cfg.SaaS.BaseURL, r.cfg.SaaS.APIKey = "", ""
	r.deliver(context.Background(), ev())
	r.SendHeartbeat(context.Background(), model.Heartbeat{})
	r.replaySpool(context.Background())
	if hits.Load() != 0 || files(t, r) != 0 {
		t.Fatalf("standalone must not post/spool: posts=%d files=%d", hits.Load(), files(t, r))
	}
}
