package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

func warnf(msg string, args ...any) { slog.Warn(msg, args...) }

// store holds the running config and reloads it when the file (or the TLS
// and token files it names) changes, on SIGHUP, or when the config API
// pushes one. A config is applied only if all of it compiles; otherwise the
// error is logged and the running one kept.
type store struct {
	path string
	mu   sync.RWMutex
	cur  *compiled

	applyMu  sync.Mutex // one reload or push at a time
	stamp    string
	gen      int
	loadedAt time.Time
	lastErr  string
	// keepHistory saves every applied config for rollback (config API write).
	keepHistory bool
	// apply is called after a new config replaced the old one.
	apply func(old, cur *compiled)
}

func newStore(path string) (*store, error) {
	c, err := load(path, nil)
	if err != nil {
		return nil, err
	}
	s := &store{path: path, cur: c, stamp: fileStamp(path, c), gen: 1, loadedAt: time.Now()}
	mGeneration.Set(1)
	mLoaded.Set(float64(s.loadedAt.Unix()))
	return s, nil
}

func (s *store) current() *compiled {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

func (s *store) target(name string) *cTarget {
	return s.current().targets[name]
}

// status returns the generation, when it was applied and the last error.
func (s *store) status() (int, time.Time, string) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	return s.gen, s.loadedAt, s.lastErr
}

// fileStamp sums up the modification times and sizes of the config file and
// the files it (and the jumps file) names whose change should reload it.
func fileStamp(path string, c *compiled) string {
	files := []string{path}
	if c != nil && c.cfg != nil {
		cfg := c.cfg
		dir := filepath.Dir(path)
		files = append(files, rel(dir, cfg.TLS.Cert), rel(dir, cfg.TLS.Key),
			rel(dir, cfg.Admin.TLS.Cert), rel(dir, cfg.Admin.TLS.Key), rel(dir, cfg.Admin.ClientCA), rel(dir, cfg.Admin.TokenFile))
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
	c, err := load(s.path, old)
	if err != nil {
		s.lastErr = err.Error()
		mReloads.WithLabelValues(source, "failed").Inc()
		slog.Error("Config not reloaded, keeping the running one", "source", source, "error", err)
		return false
	}
	s.swap(old, c, source)
	return true
}

// push writes raw to the config file (temp file + rename) and applies c,
// compiled from raw. The caller checked c.
func (s *store) push(raw []byte, c *compiled, source string) ([]string, error) {
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if err := writeAtomic(s.path, raw); err != nil {
		return nil, err
	}
	old := s.current()
	changes := s.swap(old, c, source)
	return changes, nil
}

// swap makes c the running config; applyMu is held.
func (s *store) swap(old, c *compiled, source string) []string {
	s.stamp = fileStamp(s.path, c) // the new config may name other files
	s.mu.Lock()
	s.cur = c
	s.mu.Unlock()
	// jumps that were replaced or removed: closed after the drain
	for name, j := range old.jumps {
		if c.jumps[name] != j {
			go func() {
				time.Sleep(c.drain)
				j.close()
			}()
		}
	}
	s.gen++
	s.loadedAt = time.Now()
	s.lastErr = ""
	mGeneration.Set(float64(s.gen))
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
	slog.Info("Config reloaded", "path", s.path, "source", source, "generation", s.gen, "changes", changes)
	if s.keepHistory {
		if err := s.saveHistory(c); err != nil {
			slog.Warn("Config history not saved", "error", err)
		}
	}
	if s.apply != nil {
		s.apply(old, c)
	}
	return changes
}

func writeAtomic(path string, raw []byte) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), mode); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// historyDir holds applied configs as <generation>.yaml.
func (s *store) historyDir() string { return s.path + ".history" }

func (s *store) saveHistory(c *compiled) error {
	dir := s.historyDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%06d.yaml", s.gen)), c.raw, 0o600); err != nil {
		return err
	}
	keep := 20
	if c.admin != nil {
		keep = c.admin.History
	}
	entries := s.historyList()
	for i := 0; i < len(entries)-keep; i++ {
		_ = os.Remove(filepath.Join(dir, fmt.Sprintf("%06d.yaml", entries[i].Generation)))
	}
	return nil
}

type historyEntry struct {
	Generation int       `json:"generation"`
	Saved      time.Time `json:"saved"`
	Hash       string    `json:"hash"`
}

// historyList returns the saved configs, oldest first.
func (s *store) historyList() []historyEntry {
	files, _ := os.ReadDir(s.historyDir())
	var out []historyEntry
	for _, f := range files {
		g, err := strconv.Atoi(strings.TrimSuffix(f.Name(), ".yaml"))
		if err != nil || !strings.HasSuffix(f.Name(), ".yaml") {
			continue
		}
		e := historyEntry{Generation: g}
		if fi, err := f.Info(); err == nil {
			e.Saved = fi.ModTime()
		}
		if raw, err := os.ReadFile(filepath.Join(s.historyDir(), f.Name())); err == nil {
			e.Hash = rawHash(raw)
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Generation < out[j].Generation })
	return out
}

func (s *store) historyRaw(gen int) ([]byte, error) {
	return os.ReadFile(filepath.Join(s.historyDir(), fmt.Sprintf("%06d.yaml", gen)))
}

// watch checks the files every interval and reloads on a change, or at once
// when a signal arrives on hup.
func (s *store) watch(every time.Duration, hup <-chan os.Signal) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-tick.C:
			s.reload(false, "file")
		case <-hup:
			slog.Info("Reload requested by signal")
			s.reload(true, "signal")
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
