// Package logwatch tails the auth log via inotify (no polling) and detects
// SSH brute-force and "brute-force then success" (likely compromise).
//
// Per-IP sliding windows auto-expire, so memory stays bounded even under a
// sustained attack from one or many source IPs.
package logwatch

import (
	"bufio"
	"context"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

var (
	// Anchored to the sshd process tag and to the END of the line. sshd appends
	// "from <real-ip> port N ssh2" last, so a hostile username containing
	// "... from 8.8.8.8 port 1" can't make us blame a different IP. The
	// username group is greedy for the same reason.
	reFailed = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: Failed password for (?:invalid user )?(.+) from (\S+) port (\d+) ssh2$`)
	// Attempts that never produce "Failed password" - e.g. PasswordAuthentication
	// no, key probing, or scanners that drop during auth. Each is anchored the
	// same way (real IP/port are always last on the line).
	reInvalid   = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: Invalid user (.+) from (\S+) port (\d+)$`)
	reFailedKey = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: Failed (?:publickey|keyboard-interactive/pam) for (?:invalid user )?(.+) from (\S+) port (\d+) ssh2(?:: .*)?$`)
	reClosed    = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: (?:Connection closed by|Disconnected from) (?:invalid|authenticating) user (.+) (\S+) port (\d+) \[preauth\]$`)
	reAccepted  = regexp.MustCompile(`sshd(?:-session)?\[\d+\]: Accepted (\S+) for (.+) from (\S+) port \d+ ssh2(?:: .*)?$`)
)

type ipState struct {
	fails       []time.Time // sliding window of failed attempts
	bfTriggered time.Time   // when brute-force last fired (zero = never)
	cooldown    time.Time   // suppress repeat brute-force alerts until this
}

// connState dedupes the several log lines one SSH connection can produce
// (Invalid user + Failed password + Connection closed ...) so a single attempt
// is counted once. Keyed by "ip:srcport".
type connState struct {
	at     time.Time
	strong bool // a "Failed password" attempt was already counted
	weak   bool // a weaker line (invalid user / key / closed) was already counted
}

const maxTrackedConns = 8192

type Watcher struct {
	cfg  *config.Config
	emit func(model.Event)
	mu   sync.Mutex
	ips  map[string]*ipState
	conn map[string]*connState
	path string
	off  int64
}

func New(cfg *config.Config, emit func(model.Event)) *Watcher {
	return &Watcher{cfg: cfg, emit: emit, ips: map[string]*ipState{}, conn: map[string]*connState{}, path: cfg.Logs.AuthLog}
}

func (w *Watcher) Run(ctx context.Context) error {
	if !w.cfg.SSHBruteforce.Enabled {
		log.Printf("[info] ssh brute-force detection disabled")
		<-ctx.Done()
		return nil
	}

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()

	dir := filepath.Dir(w.path)
	_ = watcher.Add(dir) // catch log rotation (file recreated)
	w.openTail(watcher)

	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()

	log.Printf("[info] watching %s (threshold %d/%ds, cooldown %ds)",
		w.path, w.cfg.SSHBruteforce.MaxAttempts, w.cfg.SSHBruteforce.WindowSeconds,
		w.cfg.SSHBruteforce.CooldownSeconds)

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-sweep.C:
			w.sweepStale()
		case err := <-watcher.Errors:
			log.Printf("[warn] watch error: %v", err)
		case ev := <-watcher.Events:
			if ev.Name == w.path && ev.Op&(fsnotify.Rename|fsnotify.Remove) != 0 {
				log.Printf("[info] auth log rotated; reopening")
				w.off = 0
				w.openTail(watcher)
				continue
			}
			if ev.Name == w.path && ev.Op&fsnotify.Create != 0 {
				w.off = 0
				w.openTail(watcher)
				continue
			}
			if ev.Name == w.path && ev.Op&fsnotify.Write != 0 {
				w.drain()
			}
		}
	}
}

func (w *Watcher) openTail(watcher *fsnotify.Watcher) {
	_ = watcher.Add(w.path)
	if fi, err := os.Stat(w.path); err == nil && w.off == 0 {
		w.off = fi.Size() // start at end on first open
	}
	w.drain()
}

func (w *Watcher) drain() {
	f, err := os.Open(w.path)
	if err != nil {
		return
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return
	}
	if fi.Size() < w.off { // truncated in place
		w.off = 0
	}
	if _, err := f.Seek(w.off, io.SeekStart); err != nil {
		return
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		w.processLine(sc.Text())
		w.off += int64(len(sc.Bytes())) + 1
	}
}

func (w *Watcher) processLine(line string) {
	line = strings.TrimRight(line, "\r\n ")

	// Failed password: every attempt counts (a connection may try several).
	if m := reFailed.FindStringSubmatch(line); m != nil {
		w.attempt(m[2], m[3], m[1], "failed_password", true)
		return
	}
	// Everything below is a weaker signal: at most one count per connection,
	// and none if that connection already produced a counted password failure.
	if m := reInvalid.FindStringSubmatch(line); m != nil {
		w.attempt(m[2], m[3], m[1], "invalid_user", false)
		return
	}
	if m := reFailedKey.FindStringSubmatch(line); m != nil {
		w.attempt(m[2], m[3], m[1], "failed_publickey", false)
		return
	}
	if m := reClosed.FindStringSubmatch(line); m != nil {
		w.attempt(m[2], m[3], m[1], "closed_preauth", false)
		return
	}
	if m := reAccepted.FindStringSubmatch(line); m != nil {
		if ip := net.ParseIP(m[3]); ip != nil {
			w.onAccepted(ip.String(), clip(m[2], 64), m[1])
		}
	}
}

// attempt validates the source, de-duplicates per connection, then counts it.
//
// One real attempt can log several lines on the same source port, e.g.
//
//	Invalid user bob from IP port 5            (weak)
//	Failed password for invalid user bob ...   (strong)
//	Connection closed by invalid user bob ...  (weak)
//
// A weak line is counted only if its connection hasn't been counted yet; the
// first strong line on a connection that was only counted weakly replaces that
// count instead of adding to it.
func (w *Watcher) attempt(rawIP, port, user, trigger string, strong bool) {
	ip := net.ParseIP(rawIP)
	if ip == nil {
		return
	}
	key := ip.String() + ":" + port
	now := time.Now()

	w.mu.Lock()
	c := w.conn[key]
	if c == nil {
		if len(w.conn) >= maxTrackedConns {
			w.pruneConnsLocked(now)
		}
		if len(w.conn) < maxTrackedConns { // else: untracked, counted without dedupe
			c = &connState{}
			w.conn[key] = c
		}
	}
	count := true
	if c != nil {
		switch {
		case strong && !c.strong:
			// First password failure on this connection. If a weak line
			// already counted this same attempt, don't count it twice.
			count = !c.weak
			c.strong = true
		case strong:
			// further password attempts on one connection each count
		default:
			count = !c.strong && !c.weak
			c.weak = true
		}
		c.at = now
	}
	w.mu.Unlock()

	if count {
		w.onFailed(ip.String(), clip(user, 64), trigger)
	}
}

func (w *Watcher) pruneConnsLocked(now time.Time) {
	for k, c := range w.conn {
		if now.Sub(c.at) > 5*time.Minute {
			delete(w.conn, k)
		}
	}
}

// clip bounds attacker-controlled text before it goes into an alert.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (w *Watcher) onFailed(ip, user, trigger string) {
	now := time.Now()
	win := time.Duration(w.cfg.SSHBruteforce.WindowSeconds) * time.Second
	cutoff := now.Add(-win)

	w.mu.Lock()
	defer w.mu.Unlock()

	st := w.ips[ip]
	if st == nil {
		st = &ipState{}
		w.ips[ip] = st
	}

	// prune expired attempts, then append
	kept := st.fails[:0]
	for _, t := range st.fails {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	st.fails = append(kept, now)

	if len(st.fails) < w.cfg.SSHBruteforce.MaxAttempts {
		return
	}
	if now.Before(st.cooldown) {
		return // still cooling down
	}

	st.cooldown = now.Add(time.Duration(w.cfg.SSHBruteforce.CooldownSeconds) * time.Second)
	st.bfTriggered = now
	count := len(st.fails)

	log.Printf("[warn] SSH brute-force from %s (%d failures / %ds)", ip, count, w.cfg.SSHBruteforce.WindowSeconds)
	w.emit(model.NewEvent(w.cfg.Agent.ID, w.cfg.Agent.Version, "ssh_bruteforce", "high", ip, count,
		map[string]any{
			"window_seconds": w.cfg.SSHBruteforce.WindowSeconds,
			"threshold":      w.cfg.SSHBruteforce.MaxAttempts,
			"username":       user,
			"trigger":        trigger,
		}))
}

func (w *Watcher) onAccepted(ip, user, method string) {
	now := time.Now()
	w.mu.Lock()
	st := w.ips[ip]
	if st == nil || st.bfTriggered.IsZero() {
		w.mu.Unlock()
		return
	}
	age := now.Sub(st.bfTriggered)
	st.bfTriggered = time.Time{}
	w.mu.Unlock()

	if age <= time.Duration(w.cfg.SSHBruteforce.SuccessWindowSeconds)*time.Second {
		log.Printf("[error] COMPROMISE LIKELY: %s authenticated %s after brute-force", ip, age.Round(time.Second))
		w.emit(model.NewEvent(w.cfg.Agent.ID, w.cfg.Agent.Version, "ssh_bruteforce_then_success", "critical", ip, 1,
			map[string]any{
				"seconds_after_bruteforce": int(age.Seconds()),
				"username":                 user,
				"method":                   method,
			}))
	}
}

// sweepStale drops per-IP entries whose data is outside every relevant window.
func (w *Watcher) sweepStale() {
	now := time.Now()
	maxAge := time.Duration(w.cfg.SSHBruteforce.WindowSeconds+
		w.cfg.SSHBruteforce.CooldownSeconds+
		w.cfg.SSHBruteforce.SuccessWindowSeconds) * time.Second

	w.mu.Lock()
	defer w.mu.Unlock()
	w.pruneConnsLocked(now)
	for ip, st := range w.ips {
		last := st.cooldown
		if n := len(st.fails); n > 0 && st.fails[n-1].After(last) {
			last = st.fails[n-1]
		}
		if st.bfTriggered.After(last) {
			last = st.bfTriggered
		}
		if now.Sub(last) > maxAge {
			delete(w.ips, ip)
		}
	}
}
