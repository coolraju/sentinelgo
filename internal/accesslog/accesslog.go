// Package accesslog tails web-server access logs (nginx / apache, common or
// combined format) via inotify and raises an "http_flood" alert when a single
// client IP sends more than N requests inside a rolling time window.
//
// Memory is bounded: each IP keeps at most N timestamps, idle IPs are swept
// every minute, and the number of tracked IPs is capped.
package accesslog

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

// 203.0.113.9 - - [07/Sep/2026:12:00:01 +0000] "GET /wp-login.php HTTP/1.1" 404 153 ...
var reLine = regexp.MustCompile(`^(\S+) \S+ \S+ \[[^\]]*\] "(?:(\S+) (\S+)[^"]*|[^"]*)" (\d{3})`)

const maxTrackedIPs = 50000

type hit struct {
	t   time.Time
	bad bool // HTTP status >= 400
}

type ipState struct {
	hits     []hit // most recent <= MaxRequests hits
	lastPath string
	cooldown time.Time
}

type Watcher struct {
	cfg  *config.Config
	emit func(model.Event)

	mu  sync.Mutex
	ips map[string]*ipState

	allowIP  map[string]bool
	allowNet []*net.IPNet

	offs map[string]int64 // per-file read offset; present = being tailed
}

func New(cfg *config.Config, emit func(model.Event)) *Watcher {
	w := &Watcher{
		cfg: cfg, emit: emit,
		ips:     map[string]*ipState{},
		allowIP: map[string]bool{},
		offs:    map[string]int64{},
	}
	for _, s := range cfg.AccessLog.Whitelist {
		s = strings.TrimSpace(s)
		if _, n, err := net.ParseCIDR(s); err == nil {
			w.allowNet = append(w.allowNet, n)
		} else if ip := net.ParseIP(s); ip != nil {
			w.allowIP[ip.String()] = true
		}
	}
	return w
}

func (w *Watcher) allowed(ip net.IP) bool {
	if w.allowIP[ip.String()] {
		return true
	}
	for _, n := range w.allowNet {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (w *Watcher) Run(ctx context.Context) error {
	c := w.cfg.AccessLog
	if !c.Enabled {
		log.Printf("[info] access-log flood detection disabled")
		<-ctx.Done()
		return nil
	}

	fw, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer fw.Close()

	// Watch each log's directory to catch rotation / late creation.
	for _, p := range c.Paths {
		_ = fw.Add(filepath.Dir(p))
	}
	w.attachAll(fw, true)

	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	retry := time.NewTicker(30 * time.Second) // pick up logs that appear later
	defer retry.Stop()

	log.Printf("[info] watching access logs %v (threshold %d req/%ds, cooldown %ds)",
		c.Paths, c.MaxRequests, c.WindowSeconds, c.CooldownSeconds)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sweep.C:
			w.sweepStale()
		case <-retry.C:
			w.attachAll(fw, false)
		case err := <-fw.Errors:
			log.Printf("[warn] access-log watch error: %v", err)
		case ev := <-fw.Events:
			if !w.isWatched(ev.Name) {
				continue
			}
			switch {
			case ev.Op&(fsnotify.Rename|fsnotify.Remove) != 0:
				log.Printf("[info] access log %s rotated; reopening", ev.Name)
				delete(w.offs, ev.Name)
			case ev.Op&fsnotify.Create != 0:
				w.offs[ev.Name] = 0
				_ = fw.Add(ev.Name)
				w.drain(ev.Name)
			case ev.Op&fsnotify.Write != 0:
				w.drain(ev.Name)
			}
		}
	}
}

func (w *Watcher) isWatched(name string) bool {
	for _, p := range w.cfg.AccessLog.Paths {
		if p == name {
			return true
		}
	}
	return false
}

// attachAll starts tailing every configured file that exists and isn't yet tailed.
func (w *Watcher) attachAll(fw *fsnotify.Watcher, first bool) {
	for _, p := range w.cfg.AccessLog.Paths {
		if _, tailing := w.offs[p]; tailing {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			continue // not there (yet)
		}
		_ = fw.Add(p)
		if first {
			w.offs[p] = fi.Size() // start at the end: only new traffic counts
		} else {
			w.offs[p] = 0 // appeared later / reappeared after rotation: read it all
		}
		log.Printf("[info] tailing access log %s", p)
		if !first {
			w.drain(p)
		}
	}
}

func (w *Watcher) drain(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return
	}
	off := w.offs[path]
	if fi.Size() < off { // truncated in place
		off = 0
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		w.processLine(sc.Text())
		off += int64(len(sc.Bytes())) + 1
	}
	w.offs[path] = off
}

func (w *Watcher) processLine(line string) {
	m := reLine.FindStringSubmatch(line)
	if m == nil {
		return
	}
	ip := net.ParseIP(m[1])
	if ip == nil || w.allowed(ip) {
		return
	}
	status, _ := strconv.Atoi(m[4])
	w.onRequest(ip.String(), cleanPath(m[3]), status >= 400)
}

// cleanPath drops the query string (it can carry tokens / secrets that must not
// reach the dashboard or Telegram) and bounds attacker-controlled length.
func cleanPath(p string) string {
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if len(p) > 200 {
		p = p[:200]
	}
	return p
}

func (w *Watcher) onRequest(ip, path string, bad bool) {
	c := w.cfg.AccessLog
	now := time.Now()
	cutoff := now.Add(-time.Duration(c.WindowSeconds) * time.Second)

	w.mu.Lock()
	st := w.ips[ip]
	if st == nil {
		if len(w.ips) >= maxTrackedIPs {
			w.mu.Unlock()
			return // table full; sweep will free space
		}
		st = &ipState{}
		w.ips[ip] = st
	}
	st.hits = append(st.hits, hit{now, bad})
	if len(st.hits) > c.MaxRequests {
		st.hits = st.hits[len(st.hits)-c.MaxRequests:]
	}
	if path != "" {
		st.lastPath = path
	}

	// The newest MaxRequests hits are all inside the window iff the oldest is.
	if len(st.hits) < c.MaxRequests || !st.hits[0].t.After(cutoff) || now.Before(st.cooldown) {
		w.mu.Unlock()
		return
	}

	st.cooldown = now.Add(time.Duration(c.CooldownSeconds) * time.Second)
	count := len(st.hits)
	errs := 0
	for _, h := range st.hits {
		if h.bad {
			errs++
		}
	}
	span := now.Sub(st.hits[0].t).Seconds()
	lastPath := st.lastPath
	w.mu.Unlock()

	log.Printf("[warn] HTTP flood from %s (%d requests in %.0fs)", ip, count, span)
	w.emit(model.NewEvent(w.cfg.Agent.ID, w.cfg.Agent.Version, "http_flood", c.Severity, ip, count,
		map[string]any{
			"window_seconds": c.WindowSeconds,
			"threshold":      c.MaxRequests,
			"elapsed_sec":    int(span),
			"error_requests": errs,
			"last_path":      lastPath,
		}))
}

// sweepStale drops IPs with no recent hits and no active cooldown.
func (w *Watcher) sweepStale() {
	now := time.Now()
	maxAge := time.Duration(w.cfg.AccessLog.WindowSeconds) * time.Second

	w.mu.Lock()
	defer w.mu.Unlock()
	for ip, st := range w.ips {
		if now.Before(st.cooldown) {
			continue
		}
		if n := len(st.hits); n == 0 || now.Sub(st.hits[n-1].t) > maxAge {
			delete(w.ips, ip)
		}
	}
}
