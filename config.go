package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"text/template"
	"time"

	"google.golang.org/grpc/codes"
	"sigs.k8s.io/yaml"
)

// Config is the proxy's YAML file. Targets are fixed at start (each is a
// listener); everything else (profiles, rules, rewrites, vars) is reloaded
// when the file changes.
type Config struct {
	// TLS is the certificate the proxy serves. Empty: a self-signed one is
	// generated at start (clients are expected to skip verification).
	TLS      TLSConfig          `json:"tls"`
	Targets  []Target           `json:"targets"`
	Profiles map[string]Profile `json:"profiles"`
}

type TLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// Target is one proxied device: the proxy listens on Listen and forwards to
// Upstream, applying the named profile.
type Target struct {
	Name     string `json:"name"`
	Listen   string `json:"listen"`
	Upstream string `json:"upstream"`
	// UpstreamTLS: "skip-verify" (default: TLS without checking the
	// certificate) or "insecure" (plaintext).
	UpstreamTLS string `json:"upstreamTLS"`
	Profile     string `json:"profile"`
	// Vars are available to respond templates as {{.vars.<key>}}.
	Vars map[string]string `json:"vars"`
}

// Profile is a set of rewrites and rules shared by targets.
type Profile struct {
	// Rewrites rename strings between the client's view and the device:
	// requests get Client replaced with Device, replies the reverse. They
	// apply to path element names and keys and to JSON and string values.
	Rewrites []Rewrite `json:"rewrites"`
	// Rules are checked in order; the first matching rule of a kind wins.
	Rules []Rule `json:"rules"`
}

type Rewrite struct {
	Device string `json:"device"`
	Client string `json:"client"`
}

// Rule acts on requests whose path (in the client's view, as
// "origin:elem/elem[key=value]") matches Path. Exactly one action is set.
type Rule struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Match: "prefix" (default) or "exact".
	Match string `json:"match"`
	// Ops the rule applies to: "get", "set". Default: get.
	Ops []string `json:"ops"`

	// Respond answers a Get with this JSON (a Go template; data: .target,
	// .vars) without asking the device.
	Respond string `json:"respond"`
	// Filter forwards a Get and drops list entries from the reply.
	Filter *Filter `json:"filter"`
	// Error fails the request with a gRPC status, e.g. to test error handling.
	Error *ErrorAction `json:"error"`
}

// Filter drops the entries of every JSON list named List whose Field matches
// the regular expression Drop.
type Filter struct {
	List  string `json:"list"`
	Field string `json:"field"`
	Drop  string `json:"drop"`
}

type ErrorAction struct {
	// Code is a gRPC code name, e.g. UNAVAILABLE or FAILED_PRECONDITION.
	Code    string `json:"code"`
	Message string `json:"message"`
}

// compiled is a validated Config, ready to use.
type compiled struct {
	cfg     *Config
	targets map[string]*cTarget
}

type cTarget struct {
	Target
	toDevice, toClient rewriter
	rules              []*cRule
}

type cRule struct {
	Rule
	ops  map[string]bool
	tmpl *template.Template
	drop *regexp.Regexp
	code codes.Code
}

func (r *cRule) matches(path, op string) bool {
	if !r.ops[op] {
		return false
	}
	if r.Match == "exact" {
		return path == r.Path
	}
	return strings.HasPrefix(path, r.Path)
}

// render executes a respond template for a target and checks it is JSON.
func (r *cRule) render(t *cTarget) ([]byte, error) {
	var b bytes.Buffer
	data := map[string]any{"target": t.Name, "vars": t.Vars}
	if err := r.tmpl.Execute(&b, data); err != nil {
		return nil, fmt.Errorf("rule %q: %w", r.Name, err)
	}
	if !json.Valid(b.Bytes()) {
		return nil, fmt.Errorf("rule %q: respond is not valid JSON: %s", r.Name, b.String())
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

func load(path string) (*compiled, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := new(Config)
	if err := yaml.UnmarshalStrict(raw, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return compile(cfg)
}

func compile(cfg *Config) (*compiled, error) {
	c := &compiled{cfg: cfg, targets: map[string]*cTarget{}}
	for _, t := range cfg.Targets {
		if t.Name == "" || t.Listen == "" || t.Upstream == "" {
			return nil, fmt.Errorf("target %q: name, listen and upstream are required", t.Name)
		}
		if _, dup := c.targets[t.Name]; dup {
			return nil, fmt.Errorf("target %q: defined twice", t.Name)
		}
		switch t.UpstreamTLS {
		case "", "skip-verify", "insecure":
		default:
			return nil, fmt.Errorf("target %q: upstreamTLS must be skip-verify or insecure", t.Name)
		}
		ct := &cTarget{Target: t}
		if t.Profile != "" {
			p, ok := cfg.Profiles[t.Profile]
			if !ok {
				return nil, fmt.Errorf("target %q: unknown profile %q", t.Name, t.Profile)
			}
			for _, rw := range p.Rewrites {
				if rw.Device == "" || rw.Client == "" {
					return nil, fmt.Errorf("profile %q: a rewrite needs device and client", t.Profile)
				}
				ct.toDevice = append(ct.toDevice, pair{rw.Client, rw.Device})
				ct.toClient = append(ct.toClient, pair{rw.Device, rw.Client})
			}
			for i := range p.Rules {
				r, err := compileRule(p.Rules[i])
				if err != nil {
					return nil, fmt.Errorf("profile %q: %w", t.Profile, err)
				}
				ct.rules = append(ct.rules, r)
			}
		}
		// check respond templates render for this target
		for _, r := range ct.rules {
			if r.tmpl != nil {
				if _, err := r.render(ct); err != nil {
					return nil, fmt.Errorf("target %q: %w", t.Name, err)
				}
			}
		}
		c.targets[t.Name] = ct
	}
	return c, nil
}

func compileRule(r Rule) (*cRule, error) {
	if r.Path == "" {
		return nil, fmt.Errorf("rule %q: path is required", r.Name)
	}
	if r.Name == "" {
		r.Name = r.Path
	}
	switch r.Match {
	case "", "prefix", "exact":
	default:
		return nil, fmt.Errorf("rule %q: match must be prefix or exact", r.Name)
	}
	cr := &cRule{Rule: r, ops: map[string]bool{}}
	if len(r.Ops) == 0 {
		cr.ops["get"] = true
	}
	for _, op := range r.Ops {
		if op != "get" && op != "set" {
			return nil, fmt.Errorf("rule %q: ops are get and set", r.Name)
		}
		cr.ops[op] = true
	}
	actions := 0
	if r.Respond != "" {
		actions++
		t, err := template.New(r.Name).Option("missingkey=error").Parse(r.Respond)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		cr.tmpl = t
	}
	if r.Filter != nil {
		actions++
		if r.Filter.List == "" || r.Filter.Field == "" || r.Filter.Drop == "" {
			return nil, fmt.Errorf("rule %q: filter needs list, field and drop", r.Name)
		}
		re, err := regexp.Compile(r.Filter.Drop)
		if err != nil {
			return nil, fmt.Errorf("rule %q: %w", r.Name, err)
		}
		cr.drop = re
	}
	if r.Error != nil {
		actions++
		if err := cr.code.UnmarshalJSON([]byte(`"` + strings.ToUpper(r.Error.Code) + `"`)); err != nil || cr.code == codes.OK {
			return nil, fmt.Errorf("rule %q: unknown error code %q", r.Name, r.Error.Code)
		}
	}
	if actions != 1 {
		return nil, fmt.Errorf("rule %q: set exactly one of respond, filter, error", r.Name)
	}
	if (cr.tmpl != nil || cr.drop != nil) && cr.ops["set"] {
		return nil, fmt.Errorf("rule %q: respond and filter only apply to get", r.Name)
	}
	return cr, nil
}

// store holds the current config and reloads it when the file changes.
type store struct {
	path string
	mu   sync.RWMutex
	cur  *compiled
	mod  time.Time
}

func newStore(path string) (*store, error) {
	c, err := load(path)
	if err != nil {
		return nil, err
	}
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	return &store{path: path, cur: c, mod: fi.ModTime()}, nil
}

func (s *store) target(name string) *cTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur.targets[name]
}

// watch reloads the file when its modification time changes. A broken file
// is logged and the previous config kept.
func (s *store) watch(every time.Duration) {
	for range time.Tick(every) {
		fi, err := os.Stat(s.path)
		if err != nil || fi.ModTime().Equal(s.mod) {
			continue
		}
		s.mod = fi.ModTime()
		c, err := load(s.path)
		if err != nil {
			slog.Error("Config not reloaded, keeping the previous one", "error", err)
			continue
		}
		s.mu.Lock()
		old := s.cur
		s.cur = c
		s.mu.Unlock()
		for name := range old.targets {
			if _, ok := c.targets[name]; !ok {
				slog.Warn("Target removed from the config; its listener keeps the last rules until restart", "target", name)
			}
		}
		for name, t := range c.targets {
			if o, ok := old.targets[name]; !ok || o.Listen != t.Listen || o.Upstream != t.Upstream || o.UpstreamTLS != t.UpstreamTLS {
				slog.Warn("Target listener or upstream changed; restart to apply", "target", name)
			}
		}
		slog.Info("Config reloaded", "path", s.path)
	}
}
