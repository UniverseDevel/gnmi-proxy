package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"time"
)

func warnf(msg string, args ...any) { slog.Warn(msg, args...) }

// store holds the running config and reloads it when the file (or the TLS
// files it names) changes, or on demand (SIGHUP). A config is applied only
// if all of it compiles; otherwise the error is logged and the running one
// kept.
type store struct {
	path  string
	mu    sync.RWMutex
	cur   *compiled
	stamp string
	// apply is called after a new config replaced the old one.
	apply func(old, cur *compiled)
}

func newStore(path string) (*store, error) {
	c, err := load(path, nil)
	if err != nil {
		return nil, err
	}
	return &store{path: path, cur: c, stamp: fileStamp(path, c.cfg)}, nil
}

func (s *store) current() *compiled {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

func (s *store) target(name string) *cTarget {
	return s.current().targets[name]
}

// fileStamp sums up the modification times and sizes of the config file and
// the TLS files it names; a change means: reload.
func fileStamp(path string, cfg *Config) string {
	files := []string{path}
	if cfg != nil {
		dir := filepath.Dir(path)
		files = append(files, rel(dir, cfg.TLS.Cert), rel(dir, cfg.TLS.Key))
	}
	var st string
	for _, f := range files {
		if f == "" {
			continue
		}
		if fi, err := os.Stat(f); err == nil {
			st += fmt.Sprintf("%s|%d|%d;", f, fi.ModTime().UnixNano(), fi.Size())
		} else {
			st += f + "|missing;"
		}
	}
	return st
}

// reload loads the file if it changed (or always, if force is set) and
// applies it. It reports whether a new config was applied.
func (s *store) reload(force bool) bool {
	old := s.current()
	stamp := fileStamp(s.path, old.cfg)
	if !force && stamp == s.stamp {
		return false
	}
	s.stamp = stamp
	c, err := load(s.path, old)
	if err != nil {
		slog.Error("Config not reloaded, keeping the running one", "error", err)
		return false
	}
	// the new config may name other TLS files
	s.stamp = fileStamp(s.path, c.cfg)
	s.mu.Lock()
	s.cur = c
	s.mu.Unlock()
	changes := diffConfigs(old.cfg, c.cfg)
	if old.schema != c.schema {
		changes = append(changes, "schema reloaded: "+c.schema.summary())
	}
	if len(changes) == 0 {
		changes = []string{"no changes"}
	}
	slog.Info("Config reloaded", "path", s.path, "changes", changes)
	if s.apply != nil {
		s.apply(old, c)
	}
	return true
}

// watch checks the files every interval and reloads on a change, or at once
// when a signal arrives on hup.
func (s *store) watch(every time.Duration, hup <-chan os.Signal) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			s.reload(false)
		case <-hup:
			slog.Info("Reload requested by signal")
			s.reload(true)
		}
	}
}

// diffConfigs lists, in words, what changes from a to b.
func diffConfigs(a, b *Config) []string {
	var out []string
	at, bt := map[string]Target{}, map[string]Target{}
	for _, t := range a.Targets {
		at[t.Name] = t
	}
	for _, t := range b.Targets {
		bt[t.Name] = t
	}
	for _, name := range sortedKeys(at) {
		if _, ok := bt[name]; !ok {
			out = append(out, fmt.Sprintf("target %s removed", name))
		}
	}
	for _, name := range sortedKeys(bt) {
		n := bt[name]
		o, ok := at[name]
		if !ok {
			out = append(out, fmt.Sprintf("target %s added (listen %s, upstream %s)", name, n.Listen, n.Upstream))
			continue
		}
		var fields []string
		if o.Listen != n.Listen {
			fields = append(fields, fmt.Sprintf("listen %s -> %s", o.Listen, n.Listen))
		}
		if o.Upstream != n.Upstream {
			fields = append(fields, fmt.Sprintf("upstream %s -> %s", o.Upstream, n.Upstream))
		}
		if o.UpstreamTLS != n.UpstreamTLS {
			fields = append(fields, fmt.Sprintf("upstreamTLS %q -> %q", o.UpstreamTLS, n.UpstreamTLS))
		}
		if o.Profile != n.Profile {
			fields = append(fields, fmt.Sprintf("profile %q -> %q", o.Profile, n.Profile))
		}
		if !reflect.DeepEqual(o.Vars, n.Vars) {
			fields = append(fields, "vars")
		}
		if len(fields) > 0 {
			out = append(out, fmt.Sprintf("target %s changed: %v", name, fields))
		}
	}
	for _, name := range sortedKeys(a.Profiles) {
		if _, ok := b.Profiles[name]; !ok {
			out = append(out, fmt.Sprintf("profile %s removed", name))
		}
	}
	for _, name := range sortedKeys(b.Profiles) {
		o, ok := a.Profiles[name]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("profile %s added", name))
		case !jsonEqual(o, b.Profiles[name]):
			out = append(out, fmt.Sprintf("profile %s changed", name))
		}
	}
	if !jsonEqual(a.Maps, b.Maps) {
		out = append(out, "maps changed")
	}
	if a.TLS != b.TLS {
		out = append(out, "tls changed")
	}
	if !jsonEqual(a.Schema, b.Schema) {
		out = append(out, "schema settings changed")
	}
	if a.DrainTimeout != b.DrainTimeout {
		out = append(out, fmt.Sprintf("drainTimeout %q -> %q", a.DrainTimeout, b.DrainTimeout))
	}
	return out
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
