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
	// Admin is the HTTP endpoint for health and metrics.
	Admin AdminConfig `json:"admin"`
	// Schema gives the YANG models used to find list keys (and leaf types)
	// inside JSON values.
	Schema SchemaConfig `json:"schema"`
	// Maps, PathSets and Pipelines are named parts that conversions and
	// sensitive sections refer to.
	Maps      map[string]MapDef   `json:"maps"`
	PathSets  map[string]Patterns `json:"pathSets"`
	Pipelines map[string][]Step   `json:"pipelines"`
	Targets   []Target            `json:"targets"`
	Profiles  map[string]Profile  `json:"profiles"`
}

type TLSConfig struct {
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// Certs are served instead of Cert to clients asking (TLS SNI) for one
	// of their hosts.
	Certs []HostCert `json:"certs"`
}

type HostCert struct {
	Hosts []string `json:"hosts"`
	Cert  string   `json:"cert"`
	Key   string   `json:"key"`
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
	// certificate), "insecure" (plaintext) or "verify" (check it; CA and
	// client certificate in dial). dial.tls says the same; set one of them.
	UpstreamTLS string `json:"upstreamTLS"`
	Profile     string `json:"profile"`
	// Vars are available to respond and format templates as {{.vars.<key>}}.
	Vars map[string]string `json:"vars"`
	// Hosts are the names clients use for this target when several targets
	// share Listen (gNMI target, :authority or TLS SNI); "*.suffix" allowed.
	// A target without hosts is the default for its address.
	Hosts []string `json:"hosts"`
	// KeepTarget forwards a gNMI target that was used for routing; by
	// default it is removed before the request goes to the device.
	KeepTarget bool `json:"keepTarget"`
	// Dial: the name sent upstream, TLS checking and a jump (see chain.go).
	Dial *Dial `json:"dial"`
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
	// Sensitive leaves are masked in everything a client receives, before
	// any conversion.
	Sensitive *Sensitive `json:"sensitive"`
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
	certs   []hostCert
	admin   *cAdmin
	schema  *schema
	maps    map[string]*cMap
	targets map[string]*cTarget
	// jumps from the -jumps file, and the files they read (watched)
	jumps     map[string]*jump
	jumpFiles []string
}

type hostCert struct {
	hosts []string
	cert  *tls.Certificate
}

type cTarget struct {
	Target
	toDevice, toClient rewriter
	rules              []*cRule
	convs              []*cConv
	sens               *cSens
	schema             *schema
	dial               cDial
	// responds holds each respond rule's answer for this target, rendered
	// once at compile (it depends only on the target's name and vars)
	responds  map[*cRule][]byte
	masked    *lazyCounter
	convCount map[*cConv][2]*lazyCounter // per conversion: skipped, applied
	// needShow: a format step reads .path or .keys, so positions in replies
	// need them even without debug logging
	needShow bool
}

// lazyShow reports whether positions in a reply may leave out the masked
// path and the keys (only debug logs and format steps read them).
func (t *cTarget) lazyShow() bool { return !t.needShow && !debugOn() }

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
	return pathHasPrefix(path, r.Path)
}

// pathHasPrefix reports whether path is pre or lies below it: "a/b" covers
// "a/b", "a/b/c" and "a/b[k=v]", not "a/bc".
func pathHasPrefix(path, pre string) bool {
	if !strings.HasPrefix(path, pre) {
		return false
	}
	if len(path) == len(pre) || strings.HasSuffix(pre, "/") || strings.HasSuffix(pre, "]") || strings.HasSuffix(pre, ":") {
		return true
	}
	c := path[len(pre)]
	return c == '/' || c == '['
}

// render executes a respond template for a target and checks it is JSON.
func (r *cRule) render(t *cTarget) ([]byte, error) {
	var b capped
	data := map[string]any{"target": t.Name, "vars": t.Vars}
	if err := r.tmpl.Execute(&b, data); err != nil {
		return nil, fmt.Errorf("rule %q: %w", r.Name, err)
	}
	if !json.Valid(b.Bytes()) {
		return nil, fmt.Errorf("rule %q: respond is not valid JSON: %s", r.Name, b.String())
	}
	return bytes.TrimSpace(b.Bytes()), nil
}

// parseBytes decodes a config without compiling it.
func parseBytes(raw []byte, name string) (*Config, error) {
	cfg := new(Config)
	if err := yaml.UnmarshalStrict(raw, cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return cfg, nil
}

// parseConfig reads and decodes a config file without compiling it.
func parseConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parseBytes(raw, path)
}

// load reads and compiles a config file. prev, if set, is the running config:
// its YANG schema is reused when the models have not changed.
func load(path string, prev *compiled) (*compiled, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := parseBytes(raw, path)
	if err != nil {
		return nil, err
	}
	c, err := compile(cfg, filepath.Dir(path), prev)
	if err != nil {
		return nil, err
	}
	return c, nil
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
	for i, hc := range cfg.TLS.Certs {
		if len(hc.Hosts) == 0 {
			return nil, fmt.Errorf("tls.certs[%d]: hosts is empty", i)
		}
		for _, h := range hc.Hosts {
			if err := checkHost(h); err != nil {
				return nil, fmt.Errorf("tls.certs[%d]: %w", i, err)
			}
		}
		cert, err := tls.LoadX509KeyPair(rel(dir, hc.Cert), rel(dir, hc.Key))
		if err != nil {
			return nil, fmt.Errorf("tls.certs[%d]: %w", i, err)
		}
		c.certs = append(c.certs, hostCert{hosts: lowerAll(hc.Hosts), cert: &cert})
	}
	admin, err := compileAdmin(cfg.Admin, dir)
	if err != nil {
		return nil, fmt.Errorf("admin: %w", err)
	}
	c.admin = admin

	var prevJumps map[string]*jump
	if prev != nil {
		prevJumps = prev.jumps
	}
	if c.jumps, c.jumpFiles, err = loadJumps(prevJumps); err != nil {
		return nil, err
	}

	var prevSchema *schema
	if prev != nil {
		prevSchema = prev.schema
	}
	s, err := loadSchema(cfg.Schema, dir, prevSchema, usesYangType(cfg))
	if err != nil {
		return nil, fmt.Errorf("schema: %w", err)
	}
	c.schema = s

	maps, err := compileMaps(cfg.Maps)
	if err != nil {
		return nil, err
	}
	c.maps = maps
	l := &lib{maps: maps, pathSets: cfg.PathSets, pipelines: cfg.Pipelines, used: map[string]bool{}, schema: s}
	for name, ps := range cfg.PathSets {
		if len(ps) == 0 {
			return nil, fmt.Errorf("pathSet %q is empty", name)
		}
		if _, err := l.regexes(Patterns{{Use: name}}, nil); err != nil {
			return nil, fmt.Errorf("pathSet %q: %w", name, err)
		}
	}
	for name, ss := range cfg.Pipelines {
		if len(ss) == 0 {
			return nil, fmt.Errorf("pipeline %q is empty", name)
		}
		if _, err := l.steps([]Step{{Op: "use", Arg: json.RawMessage(fmt.Sprintf("%q", name))}}, nil); err != nil {
			return nil, fmt.Errorf("pipeline %q: %w", name, err)
		}
	}

	if err := checkListens(cfg.Targets); err != nil {
		return nil, err
	}
	// each profile is compiled once; its targets share the result
	profiles := map[string]*cTarget{}
	for _, t := range cfg.Targets {
		if t.Name == "" || t.Listen == "" || t.Upstream == "" {
			return nil, fmt.Errorf("target %q: name, listen and upstream are required", t.Name)
		}
		if _, dup := c.targets[t.Name]; dup {
			return nil, fmt.Errorf("target %q: defined twice", t.Name)
		}
		switch t.UpstreamTLS {
		case "", "skip-verify", "insecure", "verify":
		default:
			return nil, fmt.Errorf("target %q: upstreamTLS must be skip-verify, insecure or verify", t.Name)
		}
		ct := &cTarget{Target: t, schema: s}
		if ct.dial, err = compileDial(t, dir, c.jumps); err != nil {
			return nil, fmt.Errorf("target %q: %w", t.Name, err)
		}
		if t.Profile != "" {
			p, ok := cfg.Profiles[t.Profile]
			if !ok {
				return nil, fmt.Errorf("target %q: unknown profile %q", t.Name, t.Profile)
			}
			pc, done := profiles[t.Profile]
			if !done {
				pc = &cTarget{schema: s}
				if err := compileProfile(pc, p, l); err != nil {
					return nil, fmt.Errorf("profile %q: %w", t.Profile, err)
				}
				profiles[t.Profile] = pc
			}
			ct.toDevice, ct.toClient, ct.rules, ct.convs, ct.sens = pc.toDevice, pc.toClient, pc.rules, pc.convs, pc.sens
		}
		// render respond templates for this target once (and check them)
		ct.responds = map[*cRule][]byte{}
		for _, r := range ct.rules {
			if r.tmpl != nil {
				b, err := r.render(ct)
				if err != nil {
					return nil, fmt.Errorf("target %q: %w", t.Name, err)
				}
				ct.responds[r] = b
			}
		}
		for _, cv := range ct.convs {
			for _, st := range cv.steps {
				ct.needShow = ct.needShow || st.op == "format"
			}
		}
		ct.masked = newLazy(mMasked, t.Name)
		ct.convCount = map[*cConv][2]*lazyCounter{}
		for _, cv := range ct.convs {
			ct.convCount[cv] = [2]*lazyCounter{newLazy(mConversions, t.Name, cv.Name, "skipped"), newLazy(mConversions, t.Name, cv.Name, "applied")}
		}
		c.targets[t.Name] = ct
	}
	// profiles no target uses are still checked, so -check catches them
	for name, p := range cfg.Profiles {
		if _, done := profiles[name]; done {
			continue
		}
		if err := compileProfile(&cTarget{schema: s}, p, l); err != nil {
			return nil, fmt.Errorf("profile %q: %w", name, err)
		}
	}
	for _, kind := range []struct {
		name string
		keys []string
	}{{"Map", sortedKeys(maps)}, {"PathSet", sortedKeys(cfg.PathSets)}, {"Pipeline", sortedKeys(cfg.Pipelines)}} {
		for _, k := range kind.keys {
			if !l.used[strings.ToLower(kind.name)+":"+k] {
				warnf(kind.name+" is not used by any conversion", "name", k)
			}
		}
	}
	return c, nil
}

func compileProfile(ct *cTarget, p Profile, l *lib) error {
	for _, rw := range p.Rewrites {
		if rw.Device == "" || rw.Client == "" {
			return fmt.Errorf("a rewrite needs device and client")
		}
		ct.toDevice = append(ct.toDevice, pair{rw.Client, rw.Device})
		ct.toClient = append(ct.toClient, pair{rw.Device, rw.Client})
	}
	for i := range p.Rules {
		r, err := compileRule(p.Rules[i])
		if err != nil {
			return err
		}
		ct.rules = append(ct.rules, r)
	}
	for i := range p.Conversions {
		cv, err := compileConversion(p.Conversions[i], l)
		if err != nil {
			return err
		}
		ct.convs = append(ct.convs, cv)
	}
	if p.Sensitive != nil {
		s, err := compileSensitive(*p.Sensitive, l)
		if err != nil {
			return fmt.Errorf("sensitive: %w", err)
		}
		ct.sens = s
	}
	return nil
}

// checkListens allows targets to share a listen address only when they
// can be told apart: at most one without hosts (the default), and no host
// on two targets of one address.
func checkListens(ts []Target) error {
	byListen := map[string][]Target{}
	for _, t := range ts {
		if t.KeepTarget && len(t.Hosts) == 0 {
			return fmt.Errorf("target %q: keepTarget needs hosts (it keeps the gNMI target a host was matched by)", t.Name)
		}
		if strings.HasSuffix(t.Listen, ":0") {
			continue // tests: every :0 is its own port
		}
		byListen[t.Listen] = append(byListen[t.Listen], t)
	}
	for listen, group := range byListen {
		def := ""
		hosts := map[string]string{}
		for _, t := range group {
			if len(t.Hosts) == 0 {
				if def != "" {
					return fmt.Errorf("targets %q and %q share listen %q without hosts; give them hosts (at most one may have none)", def, t.Name, listen)
				}
				def = t.Name
			}
			for _, h := range t.Hosts {
				if err := checkHost(h); err != nil {
					return fmt.Errorf("target %q: %w", t.Name, err)
				}
				h = strings.ToLower(h)
				if other, dup := hosts[h]; dup {
					return fmt.Errorf("targets %q and %q on listen %q both have host %q", other, t.Name, listen, h)
				}
				hosts[h] = t.Name
			}
		}
	}
	return nil
}

func checkHost(h string) error {
	n := strings.TrimPrefix(h, "*.")
	if n == "" || strings.ContainsAny(n, "*/:[] ") {
		return fmt.Errorf("host %q: a name or *.suffix, without port", h)
	}
	return nil
}

func lowerAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}

// hostMatches reports whether name matches the host pattern (exact or
// "*.suffix", both lower case).
func hostMatches(pattern, name string) bool {
	if suf, ok := strings.CutPrefix(pattern, "*."); ok {
		return strings.HasSuffix(name, "."+suf)
	}
	return pattern == name
}

func usesYangType(cfg *Config) bool {
	for _, p := range cfg.Profiles {
		for _, c := range p.Conversions {
			if len(c.YangType) > 0 {
				return true
			}
		}
	}
	return false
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
		t, err := parseTemplate(r.Name, r.Respond, "error")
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
