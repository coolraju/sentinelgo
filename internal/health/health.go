// Package health samples host resources every check interval, sends the
// heartbeat on its own (longer) interval, probes monitored TCP ports, and raises
// threshold alerts (disk, memory, CPU, network traffic).
package health

import (
	"context"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
	psnet "github.com/shirou/gopsutil/v3/net"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

type Sender interface {
	SendHeartbeat(context.Context, model.Heartbeat)
	QueueEvent(model.Event)
}

type Monitor struct {
	cfg     *config.Config
	send    Sender
	prevNet struct {
		in, out uint64
		at      time.Time
	}
	netInAcc, netOutAcc uint64 // bytes since the last heartbeat
	lastHB              time.Time
	lastPorts           []model.Port
	rateIn, rateOut     float64 // Mbit/s over the last check interval
	cpuOverSince        time.Time
	cooldowns           map[string]time.Time // per-rule
	portState           map[int]bool         // last known listening state
	portCooldown        map[int]time.Time
}

func New(cfg *config.Config, send Sender) *Monitor {
	return &Monitor{
		cfg: cfg, send: send,
		cooldowns:    map[string]time.Time{},
		portState:    map[int]bool{},
		portCooldown: map[int]time.Time{},
	}
}

func (m *Monitor) Run(ctx context.Context) {
	check, hb := m.cfg.CheckInterval(), m.cfg.HeartbeatInterval()
	log.Printf("[info] health monitor started (checks every %s, heartbeat every %s)", check, hb)

	m.tick(ctx) // fire immediately
	t := time.NewTicker(check)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			m.tick(ctx)
		}
	}
}

// tick runs on every check interval: it samples, evaluates alert thresholds,
// and sends a heartbeat only when the (longer) heartbeat interval has passed.
func (m *Monitor) tick(ctx context.Context) {
	r := m.sample(ctx)
	m.evaluate(r)

	if !m.lastHB.IsZero() && time.Since(m.lastHB) < m.cfg.HeartbeatInterval()-time.Second {
		return
	}
	m.lastHB = time.Now()
	r.NetIn, r.NetOut = m.netInAcc, m.netOutAcc
	m.netInAcc, m.netOutAcc = 0, 0
	m.send.SendHeartbeat(ctx, model.NewHeartbeat(m.cfg.Agent.ID, m.cfg.Agent.Version, r))
}

func (m *Monitor) sample(ctx context.Context) model.Resources {
	r := model.Resources{IntervalSec: m.cfg.Heartbeat.Interval, Disks: []model.Disk{}, Ports: []model.Port{}}

	if pcts, err := cpu.PercentWithContext(ctx, time.Second, false); err == nil && len(pcts) > 0 {
		r.CPUPct = round2(pcts[0])
	}

	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		r.MemUsed = vm.Used
		r.MemTotal = vm.Total
		r.MemPct = round2(vm.UsedPercent)
	}

	var maxDisk float64
	for _, mount := range m.cfg.Health.Mounts {
		u, err := disk.UsageWithContext(ctx, mount)
		if err != nil {
			continue
		}
		r.Disks = append(r.Disks, model.Disk{
			Mount: mount, Used: u.Used, Total: u.Total, Pct: round2(u.UsedPercent),
		})
		if u.UsedPercent > maxDisk {
			maxDisk = u.UsedPercent
		}
	}
	r.DiskPct = round2(maxDisk)

	// Per-interface, skipping loopback: the "all" aggregate includes lo, so
	// local traffic (app <-> database) would inflate bandwidth and alerts.
	if counters, err := psnet.IOCountersWithContext(ctx, true); err == nil && len(counters) > 0 {
		var in, out uint64
		for _, c := range counters {
			if c.Name == "lo" || strings.HasPrefix(c.Name, "lo0") {
				continue
			}
			in += c.BytesRecv
			out += c.BytesSent
		}
		now := time.Now()
		if !m.prevNet.at.IsZero() && in >= m.prevNet.in && out >= m.prevNet.out {
			dIn, dOut := in-m.prevNet.in, out-m.prevNet.out
			m.netInAcc += dIn
			m.netOutAcc += dOut
			if secs := now.Sub(m.prevNet.at).Seconds(); secs > 0 {
				m.rateIn = float64(dIn) * 8 / 1e6 / secs
				m.rateOut = float64(dOut) * 8 / 1e6 / secs
			}
		}
		m.prevNet.in, m.prevNet.out, m.prevNet.at = in, out, now
	}

	r.Ports = m.checkPorts()
	return r
}

// --- port monitoring -----------------------------------------------------

func (m *Monitor) checkPorts() []model.Port {
	if !m.cfg.Ports.Enabled || len(m.cfg.Ports.Monitor) == 0 {
		return []model.Port{}
	}
	out := make([]model.Port, 0, len(m.cfg.Ports.Monitor))
	now := time.Now()

	for _, port := range m.cfg.Ports.Monitor {
		up := portOpen(m.cfg.Ports.Host, port)
		out = append(out, model.Port{Port: port, Listening: up})

		prev, seen := m.portState[port]
		m.portState[port] = up

		switch {
		case up && seen && !prev:
			log.Printf("[info] port %d recovered", port)
			m.send.QueueEvent(model.NewEvent(m.cfg.Agent.ID, m.cfg.Agent.Version,
				"port_up", "medium", "", port,
				map[string]any{"port": port, "host": m.cfg.Ports.Host}))
			delete(m.portCooldown, port)
		case !up:
			if cd, ok := m.portCooldown[port]; ok && now.Before(cd) {
				break
			}
			log.Printf("[warn] monitored port %d is DOWN on %s", port, m.cfg.Ports.Host)
			m.send.QueueEvent(model.NewEvent(m.cfg.Agent.ID, m.cfg.Agent.Version,
				"port_down", m.cfg.Ports.Severity, "", port,
				map[string]any{"port": port, "host": m.cfg.Ports.Host, "expected": "listening"}))
			m.portCooldown[port] = now.Add(time.Duration(m.cfg.Ports.CooldownSeconds) * time.Second)
		}
	}
	return out
}

func portOpen(host string, port int) bool {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), 2*time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// --- threshold alerts --------------------------------------------------

func (m *Monitor) evaluate(r model.Resources) {
	h := m.cfg.Health

	if r.DiskPct > h.DiskPct {
		m.raise("health_disk", "high", map[string]any{
			"disk_pct": r.DiskPct, "threshold": h.DiskPct, "disks": r.Disks,
		})
	}
	if r.MemPct > h.MemPct {
		m.raise("health_memory", "high", map[string]any{
			"mem_pct": r.MemPct, "threshold": h.MemPct,
			"mem_used": r.MemUsed, "mem_total": r.MemTotal,
		})
	}

	if h.NetMbps > 0 && (m.rateIn > h.NetMbps || m.rateOut > h.NetMbps) {
		m.raise("health_network", "high", map[string]any{
			"in_mbps": round2(m.rateIn), "out_mbps": round2(m.rateOut), "threshold": h.NetMbps,
		})
	}

	if r.CPUPct > h.CPUPct {
		if m.cpuOverSince.IsZero() {
			m.cpuOverSince = time.Now()
		}
		if dur := time.Since(m.cpuOverSince); dur >= time.Duration(h.CPUSustainSeconds)*time.Second {
			m.raise("health_cpu", "high", map[string]any{
				"cpu_pct": r.CPUPct, "threshold": h.CPUPct,
				"sustained_seconds": int(dur.Seconds()),
			})
		}
	} else {
		m.cpuOverSince = time.Time{}
	}
}

func (m *Monitor) raise(rule, severity string, details map[string]any) {
	cd := time.Duration(m.cfg.Health.CooldownSeconds) * time.Second
	if until, ok := m.cooldowns[rule]; ok && time.Now().Before(until) {
		return
	}
	m.cooldowns[rule] = time.Now().Add(cd)
	log.Printf("[warn] health alert: %s (%s)", rule, severity)
	m.send.QueueEvent(model.NewEvent(m.cfg.Agent.ID, m.cfg.Agent.Version, rule, severity, "", 0, details))
}

func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }
