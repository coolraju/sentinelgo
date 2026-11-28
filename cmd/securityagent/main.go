// securityagent — event-driven Linux security + host-health agent.
//
// One static binary. Runs as a non-root systemd service, boxed by
// CPUQuota/MemoryMax. Watches auth.log for SSH brute-force, samples host
// resources, probes TCP ports, and reports to the SaaS backend.
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/securityagent/agent/internal/accesslog"
	"github.com/securityagent/agent/internal/config"
	"github.com/securityagent/agent/internal/health"
	"github.com/securityagent/agent/internal/logwatch"
	"github.com/securityagent/agent/internal/reporter"
)

var version = "1.0.0" // overridden at build time via -ldflags

func main() {
	cfgPath := flag.String("config", envOr("SA_CONFIG", "/etc/securityagent/config.yaml"), "path to config.yaml")
	showVer := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.LUTC)

	if *showVer {
		log.Printf("securityagent %s", version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("[fatal] %v", err)
	}
	if cfg.Agent.Version == "" {
		cfg.Agent.Version = version
	}
	log.Printf("[info] securityagent %s starting (agent_id=%s, config=%s)", version, cfg.Agent.ID, *cfgPath)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Push-only: the agent never polls or receives anything from the
	// dashboard. It only POSTs outbound webhooks — the heartbeat (health
	// snapshot) and alert events.
	rep := reporter.New(cfg)

	var wg sync.WaitGroup
	var failed atomic.Bool // set when a core component dies unexpectedly

	wg.Add(1)
	go func() { defer wg.Done(); rep.Run(ctx) }()

	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := logwatch.New(cfg, rep.QueueEvent).Run(ctx); err != nil {
			log.Printf("[error] logwatch stopped: %v", err)
			failed.Store(true)
			stop() // bring the whole agent down; exit non-zero below so systemd restarts it
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		// A failure here must not take down SSH/health monitoring.
		if err := accesslog.New(cfg, rep.QueueEvent).Run(ctx); err != nil {
			log.Printf("[error] access-log watcher stopped: %v", err)
		}
	}()

	wg.Add(1)
	go func() { defer wg.Done(); health.New(cfg, rep).Run(ctx) }()

	<-ctx.Done()
	log.Printf("[info] shutting down")
	wg.Wait()
	rep.Wait()
	if failed.Load() {
		// Restart=on-failure only restarts on a non-zero exit.
		os.Exit(1)
	}
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
