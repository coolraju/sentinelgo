package config

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, body string) (*Config, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(body), 0o600)
	return Load(p)
}

func TestStandaloneWithoutDashboard(t *testing.T) {
	c, err := load(t, "agent: { id: s1 }\n")
	if err != nil || c.SaaSEnabled() {
		t.Fatalf("standalone should load with SaaS disabled: err=%v", err)
	}
}

func TestPlaceholderKeyMeansStandalone(t *testing.T) {
	c, err := load(t, "agent: { id: s1 }\nsaas: { base_url: \"\", api_key: REPLACE_WITH_PER_AGENT_API_KEY }\n")
	if err != nil || c.SaaSEnabled() {
		t.Fatalf("placeholder key must not enable SaaS: err=%v", err)
	}
}

func TestHalfConfiguredDashboardIsAnError(t *testing.T) {
	if _, err := load(t, "agent: { id: s1 }\nsaas: { base_url: \"https://d.example\" }\n"); err == nil {
		t.Fatal("base_url without api_key must fail")
	}
	if _, err := load(t, "agent: { id: s1 }\nsaas: { api_key: abc }\n"); err == nil {
		t.Fatal("api_key without base_url must fail")
	}
}

func TestFullDashboardConfigEnabled(t *testing.T) {
	c, err := load(t, "agent: { id: s1 }\nsaas: { base_url: \"https://d.example/\", api_key: abc }\n")
	if err != nil || !c.SaaSEnabled() || c.SaaS.BaseURL != "https://d.example" {
		t.Fatalf("got err=%v enabled=%v", err, c != nil && c.SaaSEnabled())
	}
}

func TestAgentIDStillRequired(t *testing.T) {
	if _, err := load(t, "saas: {}\n"); err == nil {
		t.Fatal("agent.id must remain required")
	}
}
