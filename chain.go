package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
	netproxy "golang.org/x/net/proxy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"sigs.k8s.io/yaml"
)

// Dial says how a target reaches its upstream: the name sent to it (for a
// next gnmi-proxy that routes by name), TLS checking, and an optional jump.
type Dial struct {
	// Name is sent as gNMI target, :authority and TLS server name; Target,
	// Authority and ServerName override one each. Templates: {{.name}},
	// {{.vars.x}}.
	Name       string `json:"name"`
	Target     string `json:"target"`
	Authority  string `json:"authority"`
	ServerName string `json:"serverName"`
	// TLS: verify, skip-verify (default) or insecure (plaintext). With
	// verify, CA (default: the system roots) checks the upstream's
	// certificate; Cert and Key are an optional client certificate.
	TLS  string `json:"tls"`
	CA   string `json:"ca"`
	Cert string `json:"cert"`
	Key  string `json:"key"`
	// Via is a jump from the jumps file (-jumps).
	Via string `json:"via"`
}

type cDial struct {
	target, authority string
	tls               *tls.Config // nil: plaintext
	via               *jump
	key               string // changes when anything about the dial changes
}

func renderName(text string, t Target) (string, error) {
	if text == "" || !strings.Contains(text, "{{") {
		return text, nil
	}
	tm, err := parseTemplate("dial", text, "error")
	if err != nil {
		return "", err
	}
	var b capped
	if err := tm.Execute(&b, map[string]any{"name": t.Name, "vars": t.Vars}); err != nil {
		return "", err
	}
	return b.String(), nil
}

func compileDial(t Target, dir string, jumps map[string]*jump) (cDial, error) {
	d := Dial{}
	if t.Dial != nil {
		d = *t.Dial
	}
	mode := d.TLS
	switch {
	case mode == "":
		mode = t.UpstreamTLS
	case t.UpstreamTLS != "" && t.UpstreamTLS != mode:
		return cDial{}, fmt.Errorf("upstreamTLS %q and dial.tls %q differ; set one", t.UpstreamTLS, mode)
	}
	if mode == "" {
		mode = "skip-verify"
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|", mode)
	var c cDial
	var serverName string
	for _, f := range []struct {
		label, text string
		out         *string
	}{{"target", d.Target, &c.target}, {"authority", d.Authority, &c.authority}, {"serverName", d.ServerName, &serverName}} {
		text := f.text
		if text == "" {
			text = d.Name
		}
		v, err := renderName(text, t)
		if err != nil {
			return cDial{}, fmt.Errorf("dial.%s: %w", f.label, err)
		}
		*f.out = v
		fmt.Fprintf(h, "%s=%s|", f.label, v)
	}
	if strings.ContainsAny(c.authority, "/ ") || strings.ContainsAny(serverName, "/: ") {
		return cDial{}, fmt.Errorf("dial: authority is host[:port], serverName a host name")
	}
	readFile := func(label, p string) ([]byte, error) {
		b, err := os.ReadFile(rel(dir, p))
		if err != nil {
			return nil, fmt.Errorf("dial.%s: %w", label, err)
		}
		h.Write(b)
		return b, nil
	}
	switch mode {
	case "insecure":
		if d.CA != "" || d.Cert != "" || d.Key != "" || d.ServerName != "" {
			return cDial{}, fmt.Errorf("dial: ca, cert, key and serverName need TLS (tls is insecure)")
		}
	case "skip-verify", "verify":
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: serverName}
		if mode == "skip-verify" {
			if d.CA != "" {
				return cDial{}, fmt.Errorf("dial.ca needs tls: verify")
			}
			cfg.InsecureSkipVerify = true //nolint:gosec // lab devices with self-signed certificates, by choice
		} else if d.CA != "" {
			pem, err := readFile("ca", d.CA)
			if err != nil {
				return cDial{}, err
			}
			cfg.RootCAs = x509.NewCertPool()
			if !cfg.RootCAs.AppendCertsFromPEM(pem) {
				return cDial{}, fmt.Errorf("dial.ca: no certificates in %s", d.CA)
			}
		}
		if (d.Cert == "") != (d.Key == "") {
			return cDial{}, fmt.Errorf("dial: cert and key go together")
		}
		if d.Cert != "" {
			cb, err := readFile("cert", d.Cert)
			if err != nil {
				return cDial{}, err
			}
			kb, err := readFile("key", d.Key)
			if err != nil {
				return cDial{}, err
			}
			cert, err := tls.X509KeyPair(cb, kb)
			if err != nil {
				return cDial{}, fmt.Errorf("dial: cert/key: %w", err)
			}
			cfg.Certificates = []tls.Certificate{cert}
		}
		c.tls = cfg
	default:
		return cDial{}, fmt.Errorf("dial.tls must be verify, skip-verify or insecure")
	}
	if d.Via != "" {
		j, ok := jumps[d.Via]
		if !ok {
			return cDial{}, fmt.Errorf("dial.via: jump %q is not in the jumps file (start flag -jumps)", d.Via)
		}
		c.via = j
		fmt.Fprintf(h, "via=%s", j.key)
	}
	c.key = hex.EncodeToString(h.Sum(nil))
	return c, nil
}

// dialFiles lists the files a target's dial names, for the file watch.
func dialFiles(dir string, t Target) []string {
	if t.Dial == nil {
		return nil
	}
	return []string{rel(dir, t.Dial.CA), rel(dir, t.Dial.Cert), rel(dir, t.Dial.Key)}
}

// withTarget returns p with its gNMI target set to target (a copy).
func withTarget(p *gnmipb.Path, target string) *gnmipb.Path {
	if target == "" {
		return p
	}
	if p == nil {
		return &gnmipb.Path{Target: target}
	}
	q := proto.Clone(p).(*gnmipb.Path)
	q.Target = target
	return q
}

// restoreTarget puts the client's gNMI target back where the upstream
// echoed the one the proxy sent.
func restoreTarget(p *gnmipb.Path, sent, orig string) {
	if sent != "" && p != nil && p.GetTarget() == sent {
		p.Target = orig
	}
}

// Loop guard: each proxied target adds its id to this metadata key. The id
// is per target (not per process), so chains inside one process are
// counted and checked too.
const (
	viaKey  = "x-gnmi-proxy-via"
	maxHops = 8
)

func newHopID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// hopsOut checks the hops a call already passed and returns the value to
// send on, with id added.
func hopsOut(in metadata.MD, id string) (string, error) {
	var hops []string
	for _, v := range in.Get(viaKey) {
		for _, h := range strings.Split(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	for _, h := range hops {
		if h == id {
			return "", status.Errorf(codes.Aborted, "gnmi-proxy: loop: this call already passed this proxy (%s)", strings.Join(hops, " > "))
		}
	}
	if len(hops) >= maxHops {
		return "", status.Errorf(codes.Aborted, "gnmi-proxy: more than %d proxies on the path", maxHops)
	}
	return strings.Join(append(hops, id), ","), nil
}

// ---- jumps ----

// jumpsFile is set by the start flag -jumps; the config file can't change
// it.
var jumpsFile string

type JumpsConfig struct {
	Jumps map[string]JumpDef `json:"jumps"`
}

// JumpDef is one way to reach devices: exactly one of SSH, SOCKS5 and
// HTTPConnect, itself reached through Via if set.
type JumpDef struct {
	SSH         *SSHJump   `json:"ssh"`
	SOCKS5      *ProxyJump `json:"socks5"`
	HTTPConnect *ProxyJump `json:"httpConnect"`
	Via         string     `json:"via"`
}

type SSHJump struct {
	Address string `json:"address"` // host:port (port default 22)
	User    string `json:"user"`
	// Key is a private key file without passphrase; Agent uses ssh-agent
	// (SSH_AUTH_SOCK). One of them.
	Key   string `json:"key"`
	Agent bool   `json:"agent"`
	// KnownHosts checks the jump's host key (default ~/.ssh/known_hosts);
	// InsecureIgnoreHostKey turns the check off.
	KnownHosts            string `json:"knownHosts"`
	InsecureIgnoreHostKey bool   `json:"insecureIgnoreHostKey"`
}

type ProxyJump struct {
	Address string `json:"address"`
	User    string `json:"user"`
	// PasswordFile holds the password (first line); never inline.
	PasswordFile string `json:"passwordFile"`
}

type jump struct {
	name, kind, addr, key string
	via                   *jump

	ssh   *ssh.ClientConfig
	agent bool // sign with the SSH agent (a connection to it per handshake)

	mu         sync.Mutex
	client     *ssh.Client
	connecting chan struct{} // closed when the running handshake ends
	closed     bool

	user, pass string
}

// loadJumps reads the jumps file (if any). Jumps whose definition and files
// did not change are taken over from prev, keeping their connections.
func loadJumps(prev map[string]*jump) (map[string]*jump, []string, error) {
	if jumpsFile == "" {
		return map[string]*jump{}, nil, nil
	}
	raw, err := os.ReadFile(jumpsFile)
	if err != nil {
		return nil, nil, fmt.Errorf("jumps: %w", err)
	}
	var jc JumpsConfig
	if err := yaml.UnmarshalStrict(raw, &jc); err != nil {
		return nil, nil, fmt.Errorf("jumps: %s: %w", jumpsFile, err)
	}
	dir := filepath.Dir(jumpsFile)
	out := map[string]*jump{}
	files := []string{jumpsFile}
	var build func(name string, seen map[string]bool) (*jump, error)
	build = func(name string, seen map[string]bool) (*jump, error) {
		if j, ok := out[name]; ok {
			return j, nil
		}
		def, ok := jc.Jumps[name]
		if !ok {
			return nil, fmt.Errorf("jump %q is not defined", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("jump %q: via loop", name)
		}
		seen[name] = true
		j, fs, err := compileJump(name, def, dir)
		if err != nil {
			return nil, fmt.Errorf("jump %q: %w", name, err)
		}
		files = append(files, fs...)
		if def.Via != "" {
			v, err := build(def.Via, seen)
			if err != nil {
				return nil, err
			}
			j.via = v
			j.key += "|via=" + v.key
		}
		if p, ok := prev[name]; ok && p.key == j.key {
			j = p
		}
		out[name] = j
		return j, nil
	}
	for _, name := range sortedKeys(jc.Jumps) {
		if _, err := build(name, map[string]bool{}); err != nil {
			return nil, nil, err
		}
	}
	return out, files, nil
}

func expandHome(p string) string {
	if rest, ok := strings.CutPrefix(p, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, rest)
		}
	}
	return p
}

func compileJump(name string, def JumpDef, dir string) (*jump, []string, error) {
	n := 0
	for _, set := range []bool{def.SSH != nil, def.SOCKS5 != nil, def.HTTPConnect != nil} {
		if set {
			n++
		}
	}
	if n != 1 {
		return nil, nil, fmt.Errorf("set exactly one of ssh, socks5 and httpConnect")
	}
	h := sha256.New()
	b, _ := json.Marshal(def)
	h.Write(b)
	path := func(p string) string { return rel(dir, expandHome(p)) }
	var files []string
	read := func(label, p string) ([]byte, error) {
		files = append(files, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", label, err)
		}
		h.Write(b)
		return b, nil
	}
	j := &jump{name: name}
	switch {
	case def.SSH != nil:
		s := def.SSH
		j.kind = "ssh"
		j.addr = s.Address
		if _, _, err := net.SplitHostPort(j.addr); err != nil {
			j.addr = net.JoinHostPort(s.Address, "22")
		}
		if s.User == "" {
			return nil, nil, fmt.Errorf("ssh.user is required")
		}
		cfg := &ssh.ClientConfig{User: s.User, Timeout: 15 * time.Second}
		switch {
		case s.Key != "" && s.Agent:
			return nil, nil, fmt.Errorf("ssh: set key or agent, not both")
		case s.Key != "":
			kb, err := read("ssh.key", path(s.Key))
			if err != nil {
				return nil, nil, err
			}
			signer, err := ssh.ParsePrivateKey(kb)
			var pm *ssh.PassphraseMissingError
			if errors.As(err, &pm) {
				return nil, nil, fmt.Errorf("ssh.key %s has a passphrase; use agent: true instead", s.Key)
			}
			if err != nil {
				return nil, nil, fmt.Errorf("ssh.key: %w", err)
			}
			cfg.Auth = []ssh.AuthMethod{ssh.PublicKeys(signer)}
		case s.Agent:
			j.agent = true
		default:
			return nil, nil, fmt.Errorf("ssh: set key (a private key file) or agent: true")
		}
		if s.InsecureIgnoreHostKey {
			if s.KnownHosts != "" {
				return nil, nil, fmt.Errorf("ssh: knownHosts and insecureIgnoreHostKey exclude each other")
			}
			slog.Warn("Jump host key is not checked (insecureIgnoreHostKey)", "jump", name, "address", j.addr)
			cfg.HostKeyCallback = func(string, net.Addr, ssh.PublicKey) error {
				slog.Warn("Connecting to a jump without checking its host key", "jump", name, "address", j.addr)
				return nil
			}
		} else {
			kh := s.KnownHosts
			if kh == "" {
				kh = "~/.ssh/known_hosts"
			}
			p := path(kh)
			if _, err := read("ssh.knownHosts", p); err != nil {
				return nil, nil, err
			}
			cb, err := knownhosts.New(p)
			if err != nil {
				return nil, nil, fmt.Errorf("ssh.knownHosts: %w", err)
			}
			cfg.HostKeyCallback = cb
		}
		j.ssh = cfg
	default:
		pj, kind := def.SOCKS5, "socks5"
		if def.HTTPConnect != nil {
			pj, kind = def.HTTPConnect, "httpConnect"
		}
		j.kind, j.addr, j.user = kind, pj.Address, pj.User
		if _, _, err := net.SplitHostPort(j.addr); err != nil {
			return nil, nil, fmt.Errorf("%s.address: host:port", kind)
		}
		if pj.PasswordFile != "" {
			if pj.User == "" {
				return nil, nil, fmt.Errorf("%s: passwordFile needs user", kind)
			}
			pb, err := read(kind+".passwordFile", path(pj.PasswordFile))
			if err != nil {
				return nil, nil, err
			}
			j.pass = strings.TrimRight(strings.SplitN(string(pb), "\n", 2)[0], "\r")
		}
	}
	j.key = hex.EncodeToString(h.Sum(nil))
	return j, files, nil
}

// agentConn connects to the SSH agent; the caller closes it after the
// handshake (the signers need it until then).
func agentConn() (net.Conn, ssh.AuthMethod, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, fmt.Errorf("agent: SSH_AUTH_SOCK is not set")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("agent: %w", err)
	}
	return conn, ssh.PublicKeysCallback(agent.NewClient(conn).Signers), nil
}

// parent dials through the jump's own via, or directly.
func (j *jump) parent(ctx context.Context, network, addr string) (net.Conn, error) {
	if j.via != nil {
		return j.via.DialContext(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

// DialContext opens a connection to addr through the jump.
func (j *jump) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	conn, err := j.dial(ctx, network, addr)
	result := "ok"
	if err != nil {
		result = "failed"
		slog.Warn("Dial through jump failed", "jump", j.name, "to", addr, "error", err)
		mJumpUp.WithLabelValues(j.name).Set(0)
	} else {
		mJumpUp.WithLabelValues(j.name).Set(1)
	}
	mJumpDials.WithLabelValues(j.name, result).Inc()
	return conn, err
}

func (j *jump) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	switch j.kind {
	case "ssh":
		for attempt := 0; ; attempt++ {
			cl, err := j.sshClient(ctx)
			if err != nil {
				return nil, err
			}
			conn, err := cl.DialContext(ctx, network, addr)
			if err != nil && ctx.Err() != nil {
				// timed out: the connection may be half-open; check it in
				// the background so the next dial gets a fresh one
				go func() {
					defer logPanic("jump probe")
					if probe(cl) != nil {
						j.drop(cl)
					}
				}()
			}
			if err == nil || attempt > 0 || ctx.Err() != nil {
				return conn, err
			}
			// the jump refused this one address (device down, port
			// closed): the SSH connection is fine and stays for the others
			var oce *ssh.OpenChannelError
			if errors.As(err, &oce) {
				return nil, err
			}
			// otherwise ask the jump whether the connection still lives;
			// only a dead one is dropped and dialled again (once)
			if probe(cl) == nil {
				return nil, err
			}
			j.drop(cl)
		}
	case "socks5":
		var auth *netproxy.Auth
		if j.user != "" {
			auth = &netproxy.Auth{User: j.user, Password: j.pass}
		}
		d, err := netproxy.SOCKS5("tcp", j.addr, auth, ctxDialer{j})
		if err != nil {
			return nil, err
		}
		return d.(netproxy.ContextDialer).DialContext(ctx, network, addr)
	default:
		return j.connect(ctx, addr)
	}
}

// ctxDialer lets x/net/proxy dial through the jump's parent.
type ctxDialer struct{ j *jump }

func (c ctxDialer) Dial(network, addr string) (net.Conn, error) {
	return c.j.parent(context.Background(), network, addr)
}

func (c ctxDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return c.j.parent(ctx, network, addr)
}

// sshClient returns the jump's SSH connection, connecting if needed. One
// connection serves all targets behind the jump. The lock is not held
// during the handshake: callers that come meanwhile wait for it (or for
// their own context), and drop and close don't block on a slow jump.
func (j *jump) sshClient(ctx context.Context) (*ssh.Client, error) {
	for {
		j.mu.Lock()
		if j.closed {
			j.mu.Unlock()
			return nil, fmt.Errorf("jump %s was removed", j.name)
		}
		if j.client != nil {
			cl := j.client
			j.mu.Unlock()
			return cl, nil
		}
		if wait := j.connecting; wait != nil {
			j.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		j.connecting = done
		j.mu.Unlock()

		cl, err := j.handshake(ctx)

		j.mu.Lock()
		j.connecting = nil
		close(done)
		if err == nil && j.closed {
			_ = cl.Close()
			err = fmt.Errorf("jump %s was removed", j.name)
		}
		if err != nil {
			j.mu.Unlock()
			return nil, err
		}
		j.client = cl
		j.mu.Unlock()
		slog.Info("Jump connected", "jump", j.name, "address", j.addr)
		go j.keepalive(cl)
		return cl, nil
	}
}

// handshake opens a new SSH connection to the jump.
func (j *jump) handshake(ctx context.Context) (*ssh.Client, error) {
	cfg := j.ssh
	if j.agent {
		ac, auth, err := agentConn()
		if err != nil {
			return nil, err
		}
		defer ac.Close()
		c := *j.ssh
		c.Auth = []ssh.AuthMethod{auth}
		cfg = &c
	}
	conn, err := j.parent(ctx, "tcp", j.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(cfg.Timeout))
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, j.addr, cfg)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("ssh %s: %w", j.addr, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func (j *jump) keepalive(cl *ssh.Client) {
	done := make(chan struct{})
	go func() {
		_ = cl.Wait()
		close(done)
	}()
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-done:
			j.drop(cl)
			return
		case <-tick.C:
			if err := probe(cl); err != nil {
				slog.Warn("Jump connection lost", "jump", j.name, "error", err)
				j.drop(cl)
				return
			}
		}
	}
}

// probeTimeout bounds a keepalive: a half-open connection never answers.
const probeTimeout = 10 * time.Second

// probe asks the jump whether the connection still lives.
func probe(cl *ssh.Client) error {
	errc := make(chan error, 1)
	go func() {
		_, _, err := cl.SendRequest("keepalive@openssh.com", true, nil)
		errc <- err
	}()
	select {
	case err := <-errc:
		return err
	case <-time.After(probeTimeout):
		return fmt.Errorf("no answer to a keepalive in %s", probeTimeout)
	}
}

func (j *jump) drop(cl *ssh.Client) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.client == cl {
		j.client = nil
		mJumpUp.WithLabelValues(j.name).Set(0)
	}
	_ = cl.Close()
}

func (j *jump) close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closed = true
	if j.client != nil {
		_ = j.client.Close()
		j.client = nil
	}
}

// connect opens an HTTP CONNECT tunnel to addr.
func (j *jump) connect(ctx context.Context, addr string) (net.Conn, error) {
	conn, err := j.parent(ctx, "tcp", j.addr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	head := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", addr, addr)
	if j.user != "" {
		head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(j.user+":"+j.pass)) + "\r\n"
	}
	if _, err := io.WriteString(conn, head+"\r\n"); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	res, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("httpConnect %s: %w", j.addr, err)
	}
	if res.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("httpConnect %s: %s", j.addr, res.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufConn{Conn: conn, r: br}, nil
}

// bufConn reads what the bufio.Reader already buffered first.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }
