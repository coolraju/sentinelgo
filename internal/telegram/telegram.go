// Package telegram sends alert events straight to a Telegram bot, independent
// of the SaaS backend, so an alert still reaches you if the dashboard is down.
package telegram

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"log"
	"net/http"
	"time"

	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/model"
)

type Notifier struct {
	cfg    *config.Config
	client *http.Client
}

// New returns nil when Telegram notifications are disabled.
func New(cfg *config.Config) *Notifier {
	t := cfg.Notify.Telegram
	if !t.Enabled || t.BotToken == "" || t.ChatID == "" {
		return nil
	}
	return &Notifier{cfg: cfg, client: &http.Client{Timeout: 8 * time.Second}}
}

var icons = map[string]string{"critical": "🚨", "high": "⚠️", "medium": "ℹ️"}

func (n *Notifier) format(ev model.Event) string {
	e := ev.Event
	esc := html.EscapeString
	msg := fmt.Sprintf("%s <b>%s</b> — %s\nServer: %s\n",
		icons[e.Severity], esc(e.Rule), esc(e.Severity), esc(ev.AgentID))
	if e.SourceIP != nil {
		msg += "Source IP: " + esc(*e.SourceIP) + "\n"
	}
	for _, k := range []string{"username", "port", "disk_pct", "mem_pct", "cpu_pct", "in_mbps", "out_mbps", "threshold", "sustained_seconds", "method", "window_seconds", "error_requests", "last_path"} {
		if v, ok := e.Details[k]; ok {
			msg += fmt.Sprintf("%s: %s\n", k, esc(fmt.Sprint(v)))
		}
	}
	return msg + "When: " + esc(e.OccurredAt)
}

// Send delivers one event, retrying a couple of times. Errors are logged
// without the URL, which contains the bot token.
func (n *Notifier) Send(ctx context.Context, ev model.Event) {
	t := n.cfg.Notify.Telegram
	body, _ := json.Marshal(map[string]any{
		"chat_id":                  t.ChatID,
		"text":                     n.format(ev),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	url := "https://api.telegram.org/bot" + t.BotToken + "/sendMessage"

	for attempt := 1; attempt <= 3; attempt++ {
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := n.client.Do(req)
		if err == nil {
			code := resp.StatusCode
			resp.Body.Close()
			if code/100 == 2 {
				return
			}
			if code/100 == 4 && code != 429 {
				log.Printf("[warn] telegram rejected %s (%d) — check bot_token/chat_id", ev.Event.Rule, code)
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(attempt*2) * time.Second):
		}
	}
	log.Printf("[warn] telegram delivery failed for %s", ev.Event.Rule)
}
