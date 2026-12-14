package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"

	"google.golang.org/grpc/codes"
	"sigs.k8s.io/yaml"
)

// Config is the proxy's YAML file. All of it is reloaded when the file
// changes: targets are added, changed and removed live (see manager.go).
type Config struct {
	// TLS is the certificate the proxy serves. Empty: a self-signed one is
	// generated at start (clients are expected to skip verification).
	TLS TLSConfig `json:"tls"`
	// DrainTimeout is how long a removed or changed listener or upstream
	// keeps serving open calls (Subscribe streams) before they are closed.
	// A Go duration; default 10s.
	DrainTimeout string `json:"drainTimeout"`
	// Schema gives the YANG models used to find list keys inside JSON values.
	Schema SchemaConfig `json:"schema"`
	// Maps are named value maps for conversions.
	Maps     map[string]MapDef  `json:"maps"`
	Targets  []Target           `json:"targets"`
	Profiles map[string]Profile `json:"profiles"`
}

type TLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
}

// SchemaConfig points at YANG models. Relative paths are relative to the
// config file.
type SchemaConfig struct {
	// Dirs are searched recursively for .yang files.
	Dirs []string `json:"dirs"`
	// Modules limits loading to these modules (and what they import).
	// Empty: every .yang file in Dirs.
	Modules []string `json:"modules"`
	// ListKeys sets the keys of lists, as "[module:]a/b/list": [key, ...].
	// It wins over the models and fills gaps in them.
	ListKeys map[string][]string `json:"listKeys"`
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
	// Vars are available to respond and format templates as {{.vars.<key>}}.
	Vars map[string]string `json:"vars"`
}

// Profile is a set of rewrites, rules and conversions shared by targets.
type Profile struct {
	// Rewrites rename strings between the client's view and the device:
	// requests get Client replaced with Device, replies the reverse. They
	// apply to path element names and keys and to JSON and string values.
	Rewrites []Rewrite `json:"rewrites"`
	// Rules are checked in order; the first matching rule of a kind wins.
	Rules []Rule `json:"rules"`
	// Conversions change leaf values in replies (and, with Reverse, in Set
	// requests). Every matching conversion applies, in order.
	Conversions []Conversion `json:"conversions"`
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
	dir     string // directory of the config file
	drain   time.Duration
	cert    *tls.Certificate // nil: self-signed
	schema  *schema
	maps    map[string]*cMap
	targets map[string]*cTarget
}

type cTarget struct {
	Target
	toDevice, toClient rewriter
	rules              []*cRule
	convs              []*cConv
	schema             *schema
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

// parseConfig reads and decodes a config file without compiling it.
func parseConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := new(Config)
	if err := yaml.UnmarshalStrict(raw, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// load reads and compiles a config file. prev, if set, is the running config:
// its YANG schema is reused when the models have not changed.
func load(path string, prev *compiled) (*compiled, error) {
	cfg, err := parseConfig(path)
	if err != nil {
		return nil, err
	}
	return compile(cfg, filepath.Dir(path), prev)
}

// rel resolves p relative to the config file's directory.
func rel(dir, p string) string {
	if p == "" || filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

func compile(cfg *Config, dir string, prev *compiled) (*compiled, error) {
	c := &compiled{cfg: cfg, dir: dir, drain: 10 * time.Second, targets: map[string]*cTarget{}}
	if cfg.DrainTimeout != "" {
		d, err := time.ParseDuration(cfg.DrainTimeout)
		if err != nil || d < 0 {
			return nil, fmt.Errorf("drainTimeout: %q is not a duration like 10s", cfg.DrainTimeout)
		}
		c.drain = d
	}
	if cfg.TLS.Cert != "" || cfg.TLS.Key != "" {
		cert, err := tls.LoadX509KeyPair(rel(dir, cfg.TLS.Cert), rel(dir, cfg.TLS.Key))
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		c.cert = &cert
	}
	var prevSchema *schema
	if prev != nil {
		prevSchema = prev.schema
	}
	s, err := loadSchema(cfg.Schema, dir, prevSchema)
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	c.schema = s

	maps, err := compileMaps(cfg.Maps)
	if err != nil {
		return nil, err
	}
	c.maps = maps
	usedMaps := map[string]bool{}

	listens := map[string]string{}
	for _, t := range cfg.Targets {
		if t.Name == "" || t.Listen == "" || t.Upstream == "" {
			return nil, fmt.Errorf("target %q: name, listen and upstream are required", t.Name)
		}
		if _, dup := c.targets[t.Name]; dup {
			return nil, fmt.Errorf("target %q: defined twice", t.Name)
		}
		if other, dup := listens[t.Listen]; dup && !strings.HasSuffix(t.Listen, ":0") {
			return nil, fmt.Errorf("target %q: listen %q is also used by %q", t.Name, t.Listen, other)
		}
		listens[t.Listen] = t.Name
		switch t.UpstreamTLS {
		case "", "skip-verify", "insecure":
		default:
			return nil, fmt.Errorf("target %q: upstreamTLS must be skip-verify or insecure", t.Name)
		}
		ct := &cTarget{Target: t, schema: s}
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
			for i := range p.Conversions {
				cv, err := compileConversion(p.Conversions[i], maps, usedMaps)
				if err != nil {
					return nil, fmt.Errorf("profile %q: %w", t.Profile, err)
				}
				ct.convs = append(ct.convs, cv)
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
	// profiles no target uses are still checked, so -check catches them
	for name, p := range cfg.Profiles {
		for i := range p.Rules {
			if _, err := compileRule(p.Rules[i]); err != nil {
				return nil, fmt.Errorf("profile %q: %w", name, err)
			}
		}
		for i := range p.Conversions {
			if _, err := compileConversion(p.Conversions[i], maps, usedMaps); err != nil {
				return nil, fmt.Errorf("profile %q: %w", name, err)
			}
		}
	}
	for name := range maps {
		if !usedMaps[name] {
			warnf("Map is not used by any conversion", "map", name)
		}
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
