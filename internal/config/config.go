// Package config loads the single YAML file that tunes the whole agent.
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	Agent struct {
		ID      string `yaml:"id"`
		Version string `yaml:"version"`
	} `yaml:"agent"`

	SaaS struct {
		BaseURL        string `yaml:"base_url"`
		APIKey         string `yaml:"api_key"`
		RequestTimeout int    `yaml:"request_timeout"`
		Retry          struct {
			MaxAttempts int `yaml:"max_attempts"`
			BaseDelay   int `yaml:"base_delay"`
			MaxDelay    int `yaml:"max_delay"`
		} `yaml:"retry"`
		SpoolDir string `yaml:"spool_dir"`
	} `yaml:"saas"`

	Heartbeat struct {
		Interval int `yaml:"interval"`
	} `yaml:"heartbeat"`

	Logs struct {
		AuthLog string `yaml:"auth_log"`
	} `yaml:"logs"`

	SSHBruteforce struct {
		Enabled              bool `yaml:"enabled"`
		MaxAttempts          int  `yaml:"max_attempts"`
		WindowSeconds        int  `yaml:"window_seconds"`
		CooldownSeconds      int  `yaml:"cooldown_seconds"`
		SuccessWindowSeconds int  `yaml:"success_window_seconds"`
	} `yaml:"ssh_bruteforce"`

	Health struct {
		DiskPct           float64  `yaml:"disk_pct"`
		MemPct            float64  `yaml:"mem_pct"`
		CPUPct            float64  `yaml:"cpu_pct"`
		CPUSustainSeconds int      `yaml:"cpu_sustain_seconds"`
		CheckInterval     int      `yaml:"check_interval"`
		NetMbps           float64  `yaml:"net_mbps"`
		Mounts            []string `yaml:"mounts"`
		CooldownSeconds   int      `yaml:"cooldown_seconds"`
	} `yaml:"health"`

	Ports struct {
		Enabled         bool   `yaml:"enabled"`
		Monitor         []int  `yaml:"monitor"`
		Host            string `yaml:"host"`
		Severity        string `yaml:"severity"`
		CooldownSeconds int    `yaml:"cooldown_seconds"`
	} `yaml:"ports"`

	AccessLog struct {
		Enabled         bool     `yaml:"enabled"`
		Paths           []string `yaml:"paths"`
		MaxRequests     int      `yaml:"max_requests"`
		WindowSeconds   int      `yaml:"window_seconds"`
		CooldownSeconds int      `yaml:"cooldown_seconds"`
		Severity        string   `yaml:"severity"`
		Whitelist       []string `yaml:"whitelist"`
	} `yaml:"access_log"`

	Notify struct {
		Telegram struct {
			Enabled  bool   `yaml:"enabled"`
			BotToken string `yaml:"bot_token"`
			ChatID   string `yaml:"chat_id"`
		} `yaml:"telegram"`
	} `yaml:"notify"`

	// resolved paths
	StateDir string `yaml:"-"`
}

const placeholderKey = "REPLACE_WITH_PER_AGENT_API_KEY"

// SaaSEnabled reports whether a dashboard is configured. When false the agent
// runs standalone: detection + local log + Telegram, nothing is POSTed.
func (c *Config) SaaSEnabled() bool { return c.SaaS.BaseURL != "" && c.SaaS.APIKey != "" }

// TelegramEnabled reports whether direct Telegram alerts are fully configured.
func (c *Config) TelegramEnabled() bool {
	t := c.Notify.Telegram
	return t.Enabled && t.BotToken != "" && t.ChatID != ""
}

func (c *Config) HeartbeatInterval() time.Duration {
	return time.Duration(c.Heartbeat.Interval) * time.Second
}
func (c *Config) CheckInterval() time.Duration {
	return time.Duration(c.Health.CheckInterval) * time.Second
}
func (c *Config) HTTPTimeout() time.Duration {
	return time.Duration(c.SaaS.RequestTimeout) * time.Second
}

// Load reads path, applies defaults, and validates required fields.
func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	c := &Config{}
	if err := yaml.Unmarshal(b, c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	// defaults
	setDefault(&c.Agent.Version, "1.0.0")
	setDefaultInt(&c.SaaS.RequestTimeout, 10)
	setDefaultInt(&c.SaaS.Retry.MaxAttempts, 5)
	setDefaultInt(&c.SaaS.Retry.BaseDelay, 2)
	setDefaultInt(&c.SaaS.Retry.MaxDelay, 60)
	setDefault(&c.SaaS.SpoolDir, "/var/lib/securityagent/spool")
	setDefaultInt(&c.Heartbeat.Interval, 300)
	setDefaultInt(&c.Health.CheckInterval, 30)
	setDefault(&c.Logs.AuthLog, "/var/log/auth.log")
	setDefaultInt(&c.SSHBruteforce.MaxAttempts, 5)
	setDefaultInt(&c.SSHBruteforce.WindowSeconds, 60)
	setDefaultInt(&c.SSHBruteforce.CooldownSeconds, 300)
	setDefaultInt(&c.SSHBruteforce.SuccessWindowSeconds, 120)
	setDefaultFloat(&c.Health.DiskPct, 90)
	setDefaultFloat(&c.Health.MemPct, 90)
	setDefaultFloat(&c.Health.CPUPct, 85)
	setDefaultInt(&c.Health.CPUSustainSeconds, 300)
	setDefaultInt(&c.Health.CooldownSeconds, 600)
	if len(c.Health.Mounts) == 0 {
		c.Health.Mounts = []string{"/"}
	}
	setDefault(&c.Ports.Host, "127.0.0.1")
	setDefault(&c.Ports.Severity, "high")
	setDefaultInt(&c.Ports.CooldownSeconds, 600)

	if len(c.AccessLog.Paths) == 0 {
		c.AccessLog.Paths = []string{"/var/log/nginx/access.log", "/var/log/apache2/access.log"}
	}
	setDefaultInt(&c.AccessLog.MaxRequests, 300)
	setDefaultInt(&c.AccessLog.WindowSeconds, 60)
	setDefaultInt(&c.AccessLog.CooldownSeconds, 300)
	setDefault(&c.AccessLog.Severity, "high")
	if len(c.AccessLog.Whitelist) == 0 {
		c.AccessLog.Whitelist = []string{"127.0.0.1", "::1"}
	}

	// secrets may come from the environment instead of the YAML file
	if v := os.Getenv("SA_TELEGRAM_BOT_TOKEN"); v != "" {
		c.Notify.Telegram.BotToken = v
	}
	if v := os.Getenv("SA_TELEGRAM_CHAT_ID"); v != "" {
		c.Notify.Telegram.ChatID = v
	}

	c.SaaS.BaseURL = strings.TrimRight(c.SaaS.BaseURL, "/")
	c.StateDir = envOr("SA_STATE_DIR", "/var/lib/securityagent")

	for _, p := range c.Ports.Monitor {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("ports.monitor: %d is not a valid TCP port (1-65535)", p)
		}
	}
	if c.Agent.ID == "" {
		return nil, fmt.Errorf("agent.id is required")
	}
	// The dashboard is optional. Leave saas.* empty (or the installer's
	// placeholder key) to run standalone. Setting only one of the two is a
	// mistake worth failing loudly on.
	if c.SaaS.APIKey == placeholderKey {
		c.SaaS.APIKey = ""
	}
	if (c.SaaS.BaseURL == "") != (c.SaaS.APIKey == "") {
		return nil, fmt.Errorf("saas.base_url and saas.api_key must be set together (or both left empty to run without a dashboard)")
	}
	return c, nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
func setDefault(s *string, def string) {
	if *s == "" {
		*s = def
	}
}
func setDefaultInt(i *int, def int) {
	if *i == 0 {
		*i = def
	}
}
func setDefaultFloat(f *float64, def float64) {
	if *f == 0 {
		*f = def
	}
}
