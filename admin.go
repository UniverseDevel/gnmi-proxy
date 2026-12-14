package main

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// AdminConfig is the HTTP endpoint for health, metrics and the config API.
// None of it can be changed through the API itself.
type AdminConfig struct {
	// Listen is a TCP address, e.g. "127.0.0.1:9090". Without TLS it only
	// serves /healthz, /readyz and /metrics.
	Listen string `json:"listen"`
	// Socket is a Unix socket path (mode 0600); the config API works over
	// it without TLS.
	Socket string `json:"socket"`
	// TLS makes Listen serve HTTPS; then the config API is available there.
	TLS TLSConfig `json:"tls"`
	// ClientCA verifies client certificates (mTLS); ClientScopes maps a
	// certificate's common name to its scopes.
	ClientCA     string              `json:"clientCA"`
	ClientScopes map[string][]string `json:"clientScopes"`
	// TokenFile has one token per line: "<name> <scope,scope> sha256:<hex>"
	// (gnmi-proxy -hash-token prints the hash).
	TokenFile string `json:"tokenFile"`
	// AllowedUpstreams (CIDRs, IPs, host names, *.suffix) and AllowedListen
	// (port or range "57600-57699") limit what a pushed config may set for
	// new or changed targets. Unset: a push can't change them at all.
	AllowedUpstreams []string `json:"allowedUpstreams"`
	AllowedListen    string   `json:"allowedListen"`
	// History is how many applied configs are kept for rollback (default
	// 20), next to the config file in <file>.history/.
	History int `json:"history"`
}

type token struct {
	name   string
	hash   [32]byte
	scopes map[string]bool
}

type cAdmin struct {
	AdminConfig
	cert       *tls.Certificate
	clientCAs  *x509.CertPool
	certScopes map[string]map[string]bool
	tokens     []token
	nets       []*net.IPNet
	hosts      []string
	portLo     int
	portHi     int
}

var scopeNames = map[string]bool{"read": true, "check": true, "write": true}

func compileAdmin(a AdminConfig, dir string) (*cAdmin, error) {
	if a.Listen == "" && a.Socket == "" {
		if a.TokenFile != "" || a.ClientCA != "" || a.TLS.Cert != "" {
			return nil, fmt.Errorf("set listen or socket")
		}
		return nil, nil
	}
	c := &cAdmin{AdminConfig: a, certScopes: map[string]map[string]bool{}}
	if c.History == 0 {
		c.History = 20
	}
	if c.History < 0 {
		return nil, fmt.Errorf("history must not be negative")
	}
	if len(a.TLS.Certs) > 0 {
		return nil, fmt.Errorf("tls.certs is for targets; admin takes cert and key")
	}
	if a.TLS.Cert != "" || a.TLS.Key != "" {
		cert, err := tls.LoadX509KeyPair(rel(dir, a.TLS.Cert), rel(dir, a.TLS.Key))
		if err != nil {
			return nil, fmt.Errorf("tls: %w", err)
		}
		c.cert = &cert
	}
	if a.ClientCA != "" {
		if c.cert == nil {
			return nil, fmt.Errorf("clientCA needs tls (client certificates are only checked over TLS)")
		}
		pem, err := os.ReadFile(rel(dir, a.ClientCA))
		if err != nil {
			return nil, fmt.Errorf("clientCA: %w", err)
		}
		c.clientCAs = x509.NewCertPool()
		if !c.clientCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("clientCA: no certificates in %s", a.ClientCA)
		}
	}
	for cn, scopes := range a.ClientScopes {
		if a.ClientCA == "" {
			return nil, fmt.Errorf("clientScopes needs clientCA")
		}
		set, err := scopeSet(scopes)
		if err != nil {
			return nil, fmt.Errorf("clientScopes %q: %w", cn, err)
		}
		c.certScopes[cn] = set
	}
	if a.TokenFile != "" {
		ts, err := readTokens(rel(dir, a.TokenFile))
		if err != nil {
			return nil, fmt.Errorf("tokenFile: %w", err)
		}
		c.tokens = ts
	}
	for _, u := range a.AllowedUpstreams {
		if _, n, err := net.ParseCIDR(u); err == nil {
			c.nets = append(c.nets, n)
			continue
		}
		if ip := net.ParseIP(u); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			c.nets = append(c.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		if err := checkHost(u); err != nil {
			return nil, fmt.Errorf("allowedUpstreams: %w", err)
		}
		c.hosts = append(c.hosts, strings.ToLower(u))
	}
	if a.AllowedListen != "" {
		lo, hi, ok := strings.Cut(a.AllowedListen, "-")
		if !ok {
			hi = lo
		}
		var err1, err2 error
		c.portLo, err1 = strconv.Atoi(strings.TrimSpace(lo))
		c.portHi, err2 = strconv.Atoi(strings.TrimSpace(hi))
		if err1 != nil || err2 != nil || c.portLo < 1 || c.portHi > 65535 || c.portLo > c.portHi {
			return nil, fmt.Errorf("allowedListen %q: a port or a range like 57600-57699", a.AllowedListen)
		}
	}
	return c, nil
}

func scopeSet(scopes []string) (map[string]bool, error) {
	set := map[string]bool{}
	for _, s := range scopes {
		if !scopeNames[s] {
			return nil, fmt.Errorf("scope %q: scopes are read, check, write", s)
		}
		set[s] = true
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("no scopes")
	}
	return set, nil
}

func readTokens(path string) ([]token, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []token
	names := map[string]bool{}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !strings.HasPrefix(fields[2], "sha256:") {
			return nil, fmt.Errorf("line %d: want \"<name> <scope,scope> sha256:<hex>\"", n)
		}
		raw, err := hex.DecodeString(strings.TrimPrefix(fields[2], "sha256:"))
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("line %d: bad sha256 hash", n)
		}
		set, err := scopeSet(strings.Split(fields[1], ","))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if names[fields[0]] {
			return nil, fmt.Errorf("line %d: name %q twice", n, fields[0])
		}
		names[fields[0]] = true
		t := token{name: fields[0], scopes: set}
		copy(t.hash[:], raw)
		out = append(out, t)
	}
	return out, sc.Err()
}

func hashToken(tok string) string { return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(tok))) }

// tokenScopes returns the name and scopes of a presented token. All entries
// are compared in constant time.
func (c *cAdmin) tokenScopes(tok string) (string, map[string]bool) {
	h := sha256.Sum256([]byte(tok))
	name, scopes := "", map[string]bool(nil)
	for _, t := range c.tokens {
		if subtle.ConstantTimeCompare(h[:], t.hash[:]) == 1 {
			name, scopes = t.name, t.scopes
		}
	}
	return name, scopes
}

// authConfigured reports whether the config API can be used at all.
func (c *cAdmin) authConfigured() bool {
	return c != nil && (len(c.tokens) > 0 || len(c.certScopes) > 0)
}

func (c *cAdmin) upstreamAllowed(upstream string) bool {
	host, _, err := net.SplitHostPort(upstream)
	if err != nil {
		host = upstream
	}
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range c.nets {
			if n.Contains(ip) {
				return true
			}
		}
		return false
	}
	host = strings.ToLower(host)
	for _, h := range c.hosts {
		if hostMatches(h, host) {
			return true
		}
	}
	return false
}

func (c *cAdmin) listenAllowed(listen string) bool {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(port)
	return err == nil && c.portHi > 0 && p >= c.portLo && p <= c.portHi
}

// pushRefusals lists why a pushed config may not replace cur: the admin
// and tls sections are fixed, new or changed upstreams and listen
// addresses must be allowed, and file paths must stay in the config dir.
func pushRefusals(cur, next *compiled) []string {
	var out []string
	if !jsonEqual(cur.cfg.Admin, next.cfg.Admin) {
		out = append(out, "admin can't be changed through the API")
	}
	if !jsonEqual(cur.cfg.TLS, next.cfg.TLS) {
		out = append(out, "tls can't be changed through the API")
	}
	a := cur.admin
	for _, t := range next.cfg.Targets {
		old, ok := cur.targets[t.Name]
		if !ok || old.Upstream != t.Upstream || old.UpstreamTLS != t.UpstreamTLS || !jsonEqual(old.Dial, t.Dial) {
			if !a.upstreamAllowed(t.Upstream) {
				out = append(out, fmt.Sprintf("target %s: upstream %s is not in admin.allowedUpstreams", t.Name, t.Upstream))
			}
		}
		for _, f := range []string{dialField(t, "ca"), dialField(t, "cert"), dialField(t, "key")} {
			if f != "" && !insideDir(f) {
				out = append(out, fmt.Sprintf("target %s: dial file %q must be inside the config directory", t.Name, f))
			}
		}
		if !ok || old.Listen != t.Listen {
			if !a.listenAllowed(t.Listen) {
				out = append(out, fmt.Sprintf("target %s: listen %s is not in admin.allowedListen", t.Name, t.Listen))
			}
		}
	}
	for _, d := range next.cfg.Schema.Dirs {
		if !insideDir(d) {
			out = append(out, fmt.Sprintf("schema dir %q must be inside the config directory", d))
		}
	}
	return out
}

// insideDir reports whether a relative path stays in the config directory.
func insideDir(p string) bool {
	clean := filepath.ToSlash(filepath.Clean(p))
	return !filepath.IsAbs(p) && !strings.HasPrefix(p, "/") && clean != ".." && !strings.HasPrefix(clean, "../")
}

func dialField(t Target, f string) string {
	if t.Dial == nil {
		return ""
	}
	switch f {
	case "ca":
		return t.Dial.CA
	case "cert":
		return t.Dial.Cert
	}
	return t.Dial.Key
}
