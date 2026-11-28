package logwatch

import (
	"strings"
	"testing"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

func newW(t *testing.T) (*Watcher, *[]model.Event) {
	t.Helper()
	cfg := &config.Config{}
	cfg.SSHBruteforce.Enabled = true
	cfg.SSHBruteforce.MaxAttempts = 3
	cfg.SSHBruteforce.WindowSeconds = 60
	cfg.SSHBruteforce.CooldownSeconds = 300
	cfg.SSHBruteforce.SuccessWindowSeconds = 120
	var evs []model.Event
	return New(cfg, func(e model.Event) { evs = append(evs, e) }), &evs
}

func TestBruteforceDetected(t *testing.T) {
	w, evs := newW(t)
	for i := 0; i < 3; i++ {
		w.processLine("Sep  7 12:00:01 h sshd[11]: Failed password for root from 203.0.113.9 port 5 ssh2")
	}
	if len(*evs) != 1 || *(*evs)[0].Event.SourceIP != "203.0.113.9" {
		t.Fatalf("want 1 brute-force event for 203.0.113.9, got %+v", *evs)
	}
}

// A username crafted to look like "from <victim> port N" must not shift blame.
func TestSpoofedUsernameCannotFrameAnotherIP(t *testing.T) {
	w, evs := newW(t)
	for i := 0; i < 3; i++ {
		w.processLine("Sep  7 12:00:01 h sshd[11]: Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.9 port 5 ssh2")
	}
	if len(*evs) != 1 {
		t.Fatalf("want 1 event, got %d", len(*evs))
	}
	if ip := *(*evs)[0].Event.SourceIP; ip != "203.0.113.9" {
		t.Fatalf("blamed %s, want the real source 203.0.113.9", ip)
	}
}

func TestLinesNotFromSSHDIgnored(t *testing.T) {
	w, evs := newW(t)
	for i := 0; i < 5; i++ { // e.g. a local user running `logger`
		w.processLine("Sep  7 12:00:01 h bob: Failed password for root from 8.8.8.8 port 1 ssh2")
	}
	if len(*evs) != 0 {
		t.Fatalf("non-sshd line must be ignored, got %d events", len(*evs))
	}
}

func TestInvalidIPRejectedAndUsernameClipped(t *testing.T) {
	w, evs := newW(t)
	for i := 0; i < 3; i++ {
		w.processLine("h sshd[1]: Failed password for root from not-an-ip port 1 ssh2")
	}
	if len(*evs) != 0 {
		t.Fatal("non-IP source must be ignored")
	}
	long := strings.Repeat("a", 500)
	for i := 0; i < 3; i++ {
		w.processLine("h sshd[1]: Failed password for " + long + " from 203.0.113.1 port 1 ssh2")
	}
	if u := (*evs)[0].Event.Details["username"].(string); len(u) != 64 {
		t.Fatalf("username len %d, want 64", len(u))
	}
}

func TestBruteforceThenSuccessStillCritical(t *testing.T) {
	w, evs := newW(t)
	for i := 0; i < 3; i++ {
		w.processLine("h sshd[1]: Failed password for root from 203.0.113.9 port 5 ssh2")
	}
	w.processLine("h sshd[1]: Accepted publickey for root from 203.0.113.9 port 7 ssh2: RSA SHA256:abc")
	if n := len(*evs); n != 2 || (*evs)[1].Event.Rule != "ssh_bruteforce_then_success" {
		t.Fatalf("want critical follow-up, got %+v", *evs)
	}
}

func count(evs *[]model.Event, rule string) int {
	n := 0
	for _, e := range *evs {
		if e.Event.Rule == rule {
			n++
		}
	}
	return n
}

// PasswordAuthentication no: attacker only produces Invalid user + closed lines.
func TestPasswordlessAttackDetected(t *testing.T) {
	w, evs := newW(t) // threshold 3
	for _, port := range []string{"1001", "1002", "1003"} {
		w.processLine("h sshd[9]: Invalid user admin from 203.0.113.9 port " + port)
		w.processLine("h sshd[9]: Connection closed by invalid user admin 203.0.113.9 port " + port + " [preauth]")
	}
	if count(evs, "ssh_bruteforce") != 1 {
		t.Fatalf("want 1 brute-force alert from 3 connections, got %d", count(evs, "ssh_bruteforce"))
	}
}

// One connection, three log lines => ONE count, so 2 connections stay below 3.
func TestNoDoubleCountWithinConnection(t *testing.T) {
	w, evs := newW(t)
	for _, port := range []string{"2001", "2002"} {
		w.processLine("h sshd[9]: Invalid user bob from 203.0.113.9 port " + port)
		w.processLine("h sshd[9]: Failed password for invalid user bob from 203.0.113.9 port " + port + " ssh2")
		w.processLine("h sshd[9]: Connection closed by invalid user bob 203.0.113.9 port " + port + " [preauth]")
	}
	if len(*evs) != 0 {
		t.Fatalf("2 connections must count as 2 (< threshold 3), got alert: %+v", *evs)
	}
	w.processLine("h sshd[9]: Invalid user bob from 203.0.113.9 port 2003") // 3rd connection
	if count(evs, "ssh_bruteforce") != 1 {
		t.Fatal("3rd connection should trip the alert")
	}
}

// Several password tries on ONE connection still each count (existing behaviour).
func TestRepeatedPasswordAttemptsOnOneConnectionCount(t *testing.T) {
	w, evs := newW(t)
	w.processLine("h sshd[9]: Invalid user bob from 203.0.113.9 port 3001")
	for i := 0; i < 3; i++ {
		w.processLine("h sshd[9]: Failed password for invalid user bob from 203.0.113.9 port 3001 ssh2")
	}
	// Invalid(1, replaced by first Failed) + 2 more Failed = 3 attempts => alert
	if count(evs, "ssh_bruteforce") != 1 {
		t.Fatalf("want alert after 3 real attempts, got %d", count(evs, "ssh_bruteforce"))
	}
}

func TestFailedPublickeyAndSpoofResistance(t *testing.T) {
	w, evs := newW(t)
	for _, port := range []string{"4001", "4002", "4003"} {
		w.processLine("h sshd[9]: Failed publickey for root from 203.0.113.9 port " + port + " ssh2: RSA SHA256:abc")
	}
	if count(evs, "ssh_bruteforce") != 1 {
		t.Fatal("failed publickey x3 connections should alert")
	}
	w2, evs2 := newW(t)
	for _, port := range []string{"1", "2", "3"} {
		w2.processLine("h sshd[9]: Invalid user z from 8.8.8.8 port 1 from 203.0.113.50 port " + port)
	}
	if len(*evs2) != 1 || *(*evs2)[0].Event.SourceIP != "203.0.113.50" {
		t.Fatalf("spoofed Invalid-user line must blame the real IP, got %+v", *evs2)
	}
}
