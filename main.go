// Command gnmi-proxy sits between a gNMI client and devices and adapts what
// the client sees: it renames strings both ways, answers some Get paths itself,
// filters replies, converts values and can inject errors, per device, from a
// YAML file that is reloaded live when it changes. See README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"syscall"
	"time"
)

func main() {
	cfgPath := flag.String("config", "gnmi-proxy.yaml", "config file")
	verbose := flag.Bool("v", false, "log every rule hit, conversion and forwarded request")
	check := flag.Bool("check", false, "load and validate the config, then exit")
	against := flag.String("against", "", "with -check: also list what changes compared to this (running) config file")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.StringVar(&jumpsFile, "jumps", "", "jumps file (SSH, SOCKS5, HTTP CONNECT) for dial.via, kept apart from the config")
	flag.Parse()

	if *showVersion {
		fmt.Println("gnmi-proxy", version)
		return
	}

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))

	if *check {
		os.Exit(runCheck(*cfgPath, *against))
	}

	s, err := newStore(*cfgPath)
	if err != nil {
		slog.Error("Could not load config", "error", err)
		os.Exit(1)
	}
	m, err := newManager(s)
	if err != nil {
		slog.Error("Could not set up TLS", "error", err)
		os.Exit(1)
	}
	registerMetrics(m)
	if err := m.reconcile(s.current(), true); err != nil {
		os.Exit(1)
	}
	a := &adminServer{store: s, mgr: m}
	// set before the admin API starts, so a POST /reload from it is applied
	warnSkip := func(old, c *compiled) {
		names := skipVerify(c)
		if len(names) > 0 && (old == nil || !slices.Equal(names, skipVerify(old))) {
			slog.Warn("These targets don't check the device's certificate (upstreamTLS skip-verify, the default): client logins they pass on could be read by a man in the middle; use verify outside a lab", "targets", names)
		}
	}
	s.apply = func(old, c *compiled) {
		_ = m.reconcile(c, false)
		a.reconcile(c)
		if old != c {
			warnSkip(old, c)
		}
	}
	a.reconcile(s.current())
	warnSkip(nil, s.current())
	slog.Info("Started", "version", version, "config", *cfgPath)

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go s.watch(3*time.Second, hup)
	// addresses that were busy (at start or on a reload) are tried again
	go func() {
		for range time.Tick(10 * time.Second) {
			if !m.ready() || !a.up() {
				s.retry()
			}
		}
	}()

	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, os.Interrupt)
	sig := <-term
	slog.Info("Shutting down", "signal", sig.String(), "drain", s.current().drain)
	m.shutdown(s.current().drain)
	a.close()
}

// debugOn reports whether -v is on; hot paths check it before building
// log arguments.
func debugOn() bool { return slog.Default().Enabled(context.Background(), slog.LevelDebug) }

// runCheck validates a config file and prints a summary (and, with against,
// the changes compared to that file). It returns the exit code.
func runCheck(path, against string) int {
	c, err := load(path, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	convs := 0
	for _, t := range c.targets {
		convs += len(t.convs)
	}
	fmt.Printf("%s: %d targets, %d profiles, %d maps, %d conversions (all targets), schema: %s: ok\n",
		path, len(c.targets), len(c.cfg.Profiles), len(c.maps), convs, c.schema.summary())
	if against == "" {
		return 0
	}
	old, err := parseConfig(against)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	changes := diffConfigs(old, c.cfg)
	if len(changes) == 0 {
		fmt.Printf("no changes compared to %s\n", filepath.Base(against))
	}
	for _, ch := range changes {
		fmt.Println("  " + ch)
	}
	return 0
}

// skipVerify lists the targets that use TLS to the device without checking
// its certificate, except devices on this host.
func skipVerify(c *compiled) []string {
	var out []string
	for _, name := range sortedKeys(c.targets) {
		t := c.targets[name]
		mode := t.UpstreamTLS
		if t.Target.Dial != nil && t.Target.Dial.TLS != "" {
			mode = t.Target.Dial.TLS
		}
		if (mode == "" || mode == "skip-verify") && !onHost(t) {
			out = append(out, name)
		}
	}
	return out
}

// onHost reports whether a target's device is on this host (a loopback
// upstream, no jump): no one can sit in the middle there.
func onHost(t *cTarget) bool {
	if t.Target.Dial != nil && t.Target.Dial.Via != "" {
		return false
	}
	host, _, err := net.SplitHostPort(t.Upstream)
	if err != nil {
		host = t.Upstream
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
