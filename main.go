// Command gnmi-proxy sits between a gNMI client and devices and adapts what
// the client sees: it renames strings both ways, answers some Get paths itself,
// filters replies, converts values and can inject errors, per device, from a
// YAML file that is reloaded live when it changes. See README.md.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	cfgPath := flag.String("config", "gnmi-proxy.yaml", "config file")
	verbose := flag.Bool("v", false, "log every rule hit, conversion and forwarded request")
	check := flag.Bool("check", false, "load and validate the config, then exit")
	against := flag.String("against", "", "with -check: also list what changes compared to this (running) config file")
	flag.Parse()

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
	if err := m.reconcile(s.current(), true); err != nil {
		os.Exit(1)
	}
	s.apply = func(_, c *compiled) { _ = m.reconcile(c, false) }

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go s.watch(3*time.Second, hup)

	term := make(chan os.Signal, 1)
	signal.Notify(term, syscall.SIGTERM, os.Interrupt)
	sig := <-term
	slog.Info("Shutting down", "signal", sig.String(), "drain", s.current().drain)
	m.shutdown(s.current().drain)
}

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
