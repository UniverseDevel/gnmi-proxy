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
	"sync/atomic"
	"time"
)

func warnf(msg string, args ...any) { slog.Warn(msg, args...) }

// store holds the running config and reloads it when the file (or the TLS
// and token files it names) changes, on SIGHUP, or on POST /reload. A config is applied only if all of it compiles; otherwise the
// error is logged and the running one kept.
type store struct {
	path string
	cur  atomic.Pointer[compiled] // read on every message: no lock

	applyMu sync.Mutex // one reload at a time
	stamp   string

	gen      int       // generation of the running config; applyMu
	loadedAt time.Time // when it was applied; applyMu
	// apply is called after a new config replaced the old one.
	apply func(old, cur *compiled)
}

func newStore(path string) (*store, error) {
	c, err := load(path, nil)
	if err != nil {
		return nil, err
	}
	s := &store{path: path, stamp: fileStamp(path, c), gen: 1, loadedAt: time.Now()}
	s.cur.Store(c)
	mGeneration.Set(float64(s.gen))
	mLoaded.Set(float64(s.loadedAt.Unix()))
	return s, nil
}

func (s *store) current() *compiled { return s.cur.Load() }

func (s *store) target(name string) *cTarget {
	return s.current().targets[name]
}

// fileStamp sums up the modification times and sizes of the config file and
// the files it (and the jumps file) names whose change should reload it.
func fileStamp(path string, c *compiled) string {
	files := []string{path}
	if c != nil && c.cfg != nil {
		cfg := c.cfg
		dir := filepath.Dir(path)
		files = append(files, rel(dir, cfg.TLS.Cert), rel(dir, cfg.TLS.Key),
			rel(dir, cfg.Admin.TLS.Cert), rel(dir, cfg.Admin.TLS.Key))
		for _, hc := range cfg.TLS.Certs {
			files = append(files, rel(dir, hc.Cert), rel(dir, hc.Key))
		}
		for _, t := range cfg.Targets {
			files = append(files, dialFiles(dir, t)...)
		}
		files = append(files, c.jumpFiles...)
	}
	if jumpsFile != "" {
		files = append(files, jumpsFile)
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
func (s *store) reload(force bool, source string) bool {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	old := s.current()
	stamp := fileStamp(s.path, old)
	if !force && stamp == s.stamp {
		return false
	}
	s.stamp = stamp
	before := fileStamp(s.path, nil) // the file alone, to spot a write during the load
	c, err := load(s.path, old)
	if err != nil {
		// watch the files the new config names too, so it is tried again
		// when one that was missing (a new certificate, say) appears
		if cfg, perr := parseConfig(s.path); perr == nil {
			s.stamp = fileStamp(s.path, &compiled{cfg: cfg})
		}
		mReloads.WithLabelValues(source, "failed").Inc()
		slog.Error("Config not reloaded, keeping the running one", "source", source, "error", err)
		return false
	}
	s.swap(old, c, source)
	if fileStamp(s.path, nil) != before {
		s.stamp = "" // written while loading: load it again on the next check
	}
	return true
}

// swap makes c the running config; applyMu is held.
func (s *store) swap(old, c *compiled, source string) {
	s.stamp = fileStamp(s.path, c) // the new config may name other files
	s.cur.Store(c)
	// jumps that were replaced or removed: closed after the drain
	for name, j := range old.jumps {
		if c.jumps[name] != j {
			go func() {
				defer logPanic("close jump")
				time.Sleep(c.drain)
				j.close()
			}()
		}
	}
	s.gen++
	gen := s.gen
	s.loadedAt = time.Now()
	mGeneration.Set(float64(gen))
	mLoaded.Set(float64(s.loadedAt.Unix()))
	mReloads.WithLabelValues(source, "ok").Inc()
	changes := diffConfigs(old.cfg, c.cfg)
	if old.schema != c.schema {
		changes = append(changes, "schema reloaded: "+c.schema.summary())
	}
	if jumpsDiffer(old.jumps, c.jumps) {
		changes = append(changes, "jumps changed")
	}
	if len(changes) == 0 {
		changes = []string{"no changes"}
	}
	slog.Info("Config reloaded", "path", s.path, "source", source, "generation", gen, "changes", changes)
	if s.apply != nil {
		s.apply(old, c)
	}
}

// retry applies the running config again, so listeners whose address was
// busy at the last apply get another chance without a change to the file.
func (s *store) retry() {
	defer logPanic("retry")
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.apply != nil {
		c := s.current()
		s.apply(c, c)
	}
}

// safeReload is reload for the watcher: a panic (say, in a YANG parser) is
// logged and the running config kept.
func (s *store) safeReload(force bool, source string) {
	defer logPanic("reload")
	s.reload(force, source)
}

// watch checks the files every interval and reloads on a change, or at once
// when a signal arrives on hup.
func (s *store) watch(every time.Duration, hup <-chan os.Signal) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			s.safeReload(false, "file")
		case <-hup:
			slog.Info("Reload requested by signal")
			s.safeReload(true, "signal")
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
		if !reflect.DeepEqual(o.Hosts, n.Hosts) || o.KeepTarget != n.KeepTarget {
			fields = append(fields, "hosts")
		}
		if !jsonEqual(o.Dial, n.Dial) {
			fields = append(fields, "dial")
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
	for _, part := range []struct {
		name string
		a, b any
	}{
		{"maps", a.Maps, b.Maps}, {"pathSets", a.PathSets, b.PathSets}, {"pipelines", a.Pipelines, b.Pipelines},
		{"tls", a.TLS, b.TLS}, {"admin", a.Admin, b.Admin}, {"schema settings", a.Schema, b.Schema},
	} {
		if !jsonEqual(part.a, part.b) {
			out = append(out, part.name+" changed")
		}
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

func jumpsDiffer(a, b map[string]*jump) bool {
	if len(a) != len(b) {
		return true
	}
	for k, j := range a {
		if b[k] != j {
			return true
		}
	}
	return false
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
