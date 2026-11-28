// Package model defines the frozen JSON payload shapes for the SaaS ingest API.
package model

import "time"

func nowISO() string { return time.Now().UTC().Format("2006-01-02T15:04:05Z") }

// ISO renders a time in the wire format the backend expects.
func ISO(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

type Disk struct {
	Mount string  `json:"mount"`
	Used  uint64  `json:"used"`
	Total uint64  `json:"total"`
	Pct   float64 `json:"pct"`
}

type Port struct {
	Port      int  `json:"port"`
	Listening bool `json:"listening"`
}

type Resources struct {
	CPUPct      float64 `json:"cpu_pct"`
	MemUsed     uint64  `json:"mem_used"`
	MemTotal    uint64  `json:"mem_total"`
	MemPct      float64 `json:"mem_pct"`
	DiskPct     float64 `json:"disk_pct"`
	Disks       []Disk  `json:"disks"`
	NetIn       uint64  `json:"net_in"`
	NetOut      uint64  `json:"net_out"`
	Ports       []Port  `json:"ports"`
	IntervalSec int     `json:"interval_sec"`
}

// POST /api/v1/heartbeat
type Heartbeat struct {
	AgentID      string    `json:"agent_id"`
	AgentVersion string    `json:"agent_version"`
	SentAt       string    `json:"sent_at"`
	Status       string    `json:"status"`
	Resources    Resources `json:"resources"`
}

func NewHeartbeat(id, ver string, r Resources) Heartbeat {
	return Heartbeat{AgentID: id, AgentVersion: ver, SentAt: nowISO(), Status: "online", Resources: r}
}

type eventBody struct {
	Rule       string         `json:"rule"`
	Severity   string         `json:"severity"`
	SourceIP   *string        `json:"source_ip"`
	RawCount   int            `json:"raw_count"`
	OccurredAt string         `json:"occurred_at"`
	Details    map[string]any `json:"details"`
}

// POST /api/v1/events
type Event struct {
	AgentID      string    `json:"agent_id"`
	AgentVersion string    `json:"agent_version"`
	SentAt       string    `json:"sent_at"`
	Event        eventBody `json:"event"`
}

// NewEvent builds an alert payload. Pass ip == "" for health/port events.
func NewEvent(id, ver, rule, severity, ip string, rawCount int, details map[string]any) Event {
	var sip *string
	if ip != "" {
		sip = &ip
	}
	if details == nil {
		details = map[string]any{}
	}
	ts := nowISO()
	return Event{
		AgentID: id, AgentVersion: ver, SentAt: ts,
		Event: eventBody{
			Rule: rule, Severity: severity, SourceIP: sip,
			RawCount: rawCount, OccurredAt: ts, Details: details,
		},
	}
}
