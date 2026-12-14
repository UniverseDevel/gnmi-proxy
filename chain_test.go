package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// runProxy starts a proxy (store + manager) from config text written to
// dir/proxy.yaml and returns its manager.
func runProxy(t *testing.T, dir, config string) *manager {
	t.Helper()
	file := filepath.Join(dir, "proxy.yaml")
	if err := os.WriteFile(file, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := newStore(file)
	if err != nil {
		t.Fatal(err)
	}
	m, err := newManager(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.reconcile(s.current(), true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.shutdown(time.Second) })
	return m
}

func getValue(cl gnmipb.GNMIClient, target string) (*gnmipb.Notification, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	res, err := cl.Get(ctx, &gnmipb.GetRequest{Prefix: &gnmipb.Path{Target: target}, Path: []*gnmipb.Path{{Elem: []*gnmipb.PathElem{{Name: "x"}}}}})
	if err != nil {
		return nil, err
	}
	return res.GetNotification()[0], nil
}

func TestChainByName(t *testing.T) {
	devA, devB := &fakeDevice{val: `"A"`}, &fakeDevice{val: `"B"`}
	upA, upB := startDevice(t, devA), startDevice(t, devB)
	back := freePort(t)
	runProxy(t, t.TempDir(), fmt.Sprintf(`targets:
  - {name: a, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [r1.example.com]}
  - {name: b, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [r2.example.com], keepTarget: true}
`, back, upA, back, upB))
	front := runProxy(t, t.TempDir(), fmt.Sprintf(`targets:
  - {name: r2, listen: "127.0.0.1:0", upstream: %q, dial: {name: '{{.name}}.example.com'}}
`, back))
	n, err := getValue(proxyClient(t, addrOf(t, front, "r2")), "")
	if err != nil {
		t.Fatal(err)
	}
	if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); got != `"B"` {
		t.Errorf("got %s, want the value of r2", got)
	}
	if got := devB.lastGet.GetPrefix().GetTarget(); got != "r2.example.com" {
		t.Errorf("device behind the back proxy saw target %q (keepTarget)", got)
	}
	if got := n.GetPrefix().GetTarget(); got != "" {
		t.Errorf("client got prefix target %q, want its own (none)", got)
	}
	devB.mu.Lock()
	hops := devB.lastMD.Get(viaKey)
	devB.mu.Unlock()
	if len(hops) != 1 || len(strings.Split(hops[0], ",")) != 2 {
		t.Errorf("hops at the device: %v, want two ids (front and back proxy)", hops)
	}
}

func TestLoopGuard(t *testing.T) {
	port := freePort(t)
	m := runProxy(t, t.TempDir(), fmt.Sprintf("targets:\n  - {name: self, listen: %q, upstream: %q}\n", port, port))
	_, err := getValue(proxyClient(t, addrOf(t, m, "self")), "")
	if status.Code(err) != codes.Aborted || !strings.Contains(err.Error(), "loop") {
		t.Errorf("got %v, want Aborted (loop)", err)
	}
	md := metadata.MD{}
	md.Set(viaKey, strings.Repeat("x,", maxHops))
	if _, err := hopsOut(md, "me"); status.Code(err) != codes.Aborted {
		t.Errorf("%d hops: got %v, want Aborted", maxHops, err)
	}
	md.Set(viaKey, "a,b")
	if v, err := hopsOut(md, "me"); err != nil || v != "a,b,me" {
		t.Errorf("got %q %v", v, err)
	}
}

// writeCA writes ca.pem and a server certificate for host (srv.crt, srv.key)
// to dir.
func writeCA(t *testing.T, dir, host string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	for name, b := range map[string]*pem.Block{
		"ca.pem": {Type: "CERTIFICATE", Bytes: caDER}, "srv.crt": {Type: "CERTIFICATE", Bytes: der}, "srv.key": {Type: "EC PRIVATE KEY", Bytes: kb},
	} {
		if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDialVerify(t *testing.T) {
	up := startDevice(t, &fakeDevice{val: `"V"`})
	backDir := t.TempDir()
	writeCA(t, backDir, "r1.example.com")
	back := freePort(t)
	runProxy(t, backDir, fmt.Sprintf("tls: {cert: srv.crt, key: srv.key}\ntargets:\n  - {name: r1, listen: %q, upstream: %q, upstreamTLS: insecure}\n", back, up))
	frontDir := t.TempDir()
	ca, _ := os.ReadFile(filepath.Join(backDir, "ca.pem"))
	_ = os.WriteFile(filepath.Join(frontDir, "ca.pem"), ca, 0o600)
	front := runProxy(t, frontDir, fmt.Sprintf(`targets:
  - {name: good, listen: "127.0.0.1:0", upstream: %q, dial: {tls: verify, ca: ca.pem, name: r1.example.com}}
  - {name: bad, listen: "127.0.0.1:0", upstream: %q, dial: {tls: verify, ca: ca.pem, name: other.example.com}}
  - {name: noca, listen: "127.0.0.1:0", upstream: %q, dial: {tls: verify, name: r1.example.com}}
`, back, back, back))
	if _, err := getValue(proxyClient(t, addrOf(t, front, "good")), ""); err != nil {
		t.Errorf("verified with the right CA and name: %v", err)
	}
	for _, name := range []string{"bad", "noca"} {
		if _, err := getValue(proxyClient(t, addrOf(t, front, name)), ""); status.Code(err) != codes.Unavailable {
			t.Errorf("%s: got %v, want Unavailable (certificate not accepted)", name, err)
		}
	}
}

// ---- jump servers ----

func pipe(a, b net.Conn) {
	go func() { _, _ = io.Copy(a, b); a.Close() }()
	_, _ = io.Copy(b, a)
	b.Close()
}

// sshServer accepts the user "gnmi" with clientKey and forwards direct-tcpip
// channels. It returns its address and host key.
func sshServer(t *testing.T, clientKey ssh.PublicKey) (string, ssh.PublicKey) {
	t.Helper()
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPriv)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if c.User() == "gnmi" && bytes.Equal(k.Marshal(), clientKey.Marshal()) {
			return nil, nil
		}
		return nil, errors.New("denied")
	}}
	cfg.AddHostKey(host)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "direct-tcpip" {
						_ = nc.Reject(ssh.UnknownChannelType, "only direct-tcpip")
						continue
					}
					var p struct {
						Host     string
						Port     uint32
						OrigHost string
						OrigPort uint32
					}
					if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
						_ = nc.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					dst, err := net.Dial("tcp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.Port))))
					if err != nil {
						_ = nc.Reject(ssh.ConnectionFailed, err.Error())
						continue
					}
					ch, creqs, err := nc.Accept()
					if err != nil {
						dst.Close()
						continue
					}
					go ssh.DiscardRequests(creqs)
					go pipe(&chanConn{ch}, dst)
				}
			}()
		}
	}()
	return lis.Addr().String(), host.PublicKey()
}

// chanConn makes an ssh.Channel usable by pipe.
type chanConn struct{ ssh.Channel }

func (chanConn) LocalAddr() net.Addr              { return nil }
func (chanConn) RemoteAddr() net.Addr             { return nil }
func (chanConn) SetDeadline(time.Time) error      { return nil }
func (chanConn) SetReadDeadline(time.Time) error  { return nil }
func (chanConn) SetWriteDeadline(time.Time) error { return nil }

// socks5Server is a minimal SOCKS5 server (no auth, CONNECT only).
func socks5Server(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				r := bufio.NewReader(c)
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(r, hdr); err != nil {
					c.Close()
					return
				}
				_, _ = io.ReadFull(r, make([]byte, hdr[1]))
				_, _ = c.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, err := io.ReadFull(r, req); err != nil {
					c.Close()
					return
				}
				var host string
				switch req[3] {
				case 1:
					ip := make([]byte, 4)
					_, _ = io.ReadFull(r, ip)
					host = net.IP(ip).String()
				case 3:
					n, _ := r.ReadByte()
					name := make([]byte, n)
					_, _ = io.ReadFull(r, name)
					host = string(name)
				}
				pb := make([]byte, 2)
				_, _ = io.ReadFull(r, pb)
				dst, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb)))))
				if err != nil {
					_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					c.Close()
					return
				}
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				pipe(c, dst)
			}()
		}
	}()
	return lis.Addr().String()
}

// connectServer is a minimal HTTP CONNECT proxy that wants basic auth user:pw.
func connectServer(t *testing.T) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lis.Close() })
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("user:pw"))
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			go func() {
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil || req.Method != http.MethodConnect {
					c.Close()
					return
				}
				if req.Header.Get("Proxy-Authorization") != want {
					_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					c.Close()
					return
				}
				dst, err := net.Dial("tcp", req.Host)
				if err != nil {
					_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					c.Close()
					return
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				pipe(c, dst)
			}()
		}
	}()
	return lis.Addr().String()
}

func useJumps(t *testing.T, dir, text string) {
	t.Helper()
	f := filepath.Join(dir, "jumps.yaml")
	if err := os.WriteFile(f, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	jumpsFile = f
	t.Cleanup(func() { jumpsFile = "" })
}

func TestJumps(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(dir, "client.key"), pem.EncodeToMemory(block), 0o600)
	sshAddr, hostKey := sshServer(t, sshPub)
	_ = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(knownhosts.Line([]string{sshAddr}, hostKey)+"\n"), 0o600)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)
	_ = os.WriteFile(filepath.Join(dir, "wrong_hosts"), []byte(knownhosts.Line([]string{sshAddr}, otherSigner.PublicKey())+"\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "pw"), []byte("pw\n"), 0o600)

	useJumps(t, dir, fmt.Sprintf(`jumps:
  bastion: {ssh: {address: %q, user: gnmi, key: client.key, knownHosts: known_hosts}}
  inner:   {ssh: {address: %q, user: gnmi, key: client.key, knownHosts: known_hosts}, via: bastion}
  wrong:   {ssh: {address: %q, user: gnmi, key: client.key, knownHosts: wrong_hosts}}
  ignore:  {ssh: {address: %q, user: gnmi, key: client.key, insecureIgnoreHostKey: true}}
  socks:   {socks5: {address: %q}}
  web:     {httpConnect: {address: %q, user: user, passwordFile: pw}}
  webbad:  {httpConnect: {address: %q}}
`, sshAddr, sshAddr, sshAddr, sshAddr, socks5Server(t), connectServer(t), connectServer(t)))

	for via, ok := range map[string]bool{"bastion": true, "inner": true, "wrong": false, "ignore": true, "socks": true, "web": true, "webbad": false} {
		dev := &fakeDevice{val: `"J"`}
		cl := setupWith(t, fmt.Sprintf("targets:\n  - {name: r1, listen: \"127.0.0.1:0\", upstream: X, upstreamTLS: insecure, dial: {via: %s}}\n", via), dev)
		_, err := getValue(cl, "")
		if ok && err != nil {
			t.Errorf("via %s: %v", via, err)
		}
		if !ok && status.Code(err) != codes.Unavailable {
			t.Errorf("via %s: got %v, want Unavailable", via, err)
		}
	}

	// a device the jump can't reach leaves the shared SSH connection up
	jumps, _, err := loadJumps(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := jumps["bastion"]
	defer j.close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	up := startDevice(t, &fakeDevice{})
	c1, err := j.DialContext(ctx, "tcp", up)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	before := j.client
	closed := lis0(t)
	if _, err := j.DialContext(ctx, "tcp", closed); err == nil {
		t.Fatal("dial of a closed port worked")
	}
	if j.client != before || before == nil {
		t.Errorf("SSH connection replaced after one refused dial")
	}
}

// lis0 returns an address where nothing listens.
func lis0(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func TestChainCompileErrors(t *testing.T) {
	dir := t.TempDir()
	useJumps(t, dir, `jumps:
  a: {socks5: {address: "127.0.0.1:1080"}}
`)
	head := "targets:\n  - {name: r, listen: x, upstream: y, "
	for name, tgt := range map[string]string{
		"unknown jump":      "dial: {via: nope}}",
		"tls conflict":      "upstreamTLS: insecure, dial: {tls: verify}}",
		"insecure with ca":  "dial: {tls: insecure, ca: ca.pem}}",
		"ca without verify": "dial: {ca: ca.pem}}",
		"cert without key":  "dial: {tls: verify, cert: c.pem}}",
		"missing ca":        "dial: {tls: verify, ca: /nonexistent/ca.pem}}",
		"bad template":      "dial: {name: '{{.vars.nope}}'}}",
		"bad tls":           "dial: {tls: maybe}}",
		"name with port":    "dial: {serverName: 'a:1'}}",
	} {
		if _, err := compileText(t, head+tgt); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}
	if _, err := compileText(t, head+"dial: {via: a}}"); err != nil {
		t.Errorf("known jump: %v", err)
	}
	for name, jumps := range map[string]string{
		"via loop":        "jumps: {a: {socks5: {address: \"h:1\"}, via: b}, b: {socks5: {address: \"h:1\"}, via: a}}",
		"two kinds":       "jumps: {a: {socks5: {address: \"h:1\"}, httpConnect: {address: \"h:1\"}}}",
		"no user":         "jumps: {a: {ssh: {address: h, key: k}}}",
		"key and agent":   "jumps: {a: {ssh: {address: h, user: u, key: k, agent: true}}}",
		"no auth":         "jumps: {a: {ssh: {address: h, user: u}}}",
		"missing known":   "jumps: {a: {ssh: {address: h, user: u, agent: true, knownHosts: /nonexistent}}}",
		"both host opts":  "jumps: {a: {ssh: {address: h, user: u, agent: true, knownHosts: k, insecureIgnoreHostKey: true}}}",
		"unknown via":     "jumps: {a: {socks5: {address: \"h:1\"}, via: z}}",
		"pw without user": "jumps: {a: {socks5: {address: \"h:1\", passwordFile: p}}}",
	} {
		useJumps(t, dir, jumps)
		if _, err := compileText(t, "targets: [{name: r, listen: x, upstream: y}]"); err == nil {
			t.Errorf("jumps %s: compiled, want an error", name)
		}
	}
}

func TestMixedPaths(t *testing.T) {
	dir := t.TempDir()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	block, _ := ssh.MarshalPrivateKey(priv, "")
	_ = os.WriteFile(filepath.Join(dir, "client.key"), pem.EncodeToMemory(block), 0o600)
	sshAddr, hostKey := sshServer(t, sshPub)
	_ = os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(knownhosts.Line([]string{sshAddr}, hostKey)+"\n"), 0o600)
	useJumps(t, dir, fmt.Sprintf(`jumps:
  site-b: {ssh: {address: %q, user: gnmi, key: client.key, knownHosts: known_hosts}}
  site-c: {socks5: {address: %q}}
`, sshAddr, socks5Server(t)))

	dev := func(v string) string { return startDevice(t, &fakeDevice{val: `"` + v + `"`}) }
	local, b1, b2, c1 := dev("local"), dev("b1"), dev("b2"), dev("c1")
	backB, backC := freePort(t), freePort(t)
	runProxy(t, t.TempDir(), fmt.Sprintf(`targets:
  - {name: b1, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [b1.site-b.example.com]}
  - {name: b2, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [b2.site-b.example.com]}
`, backB, b1, backB, b2))
	runProxy(t, t.TempDir(), fmt.Sprintf("targets:\n  - {name: c1, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [c1.site-c.example.com]}\n", backC, c1))
	shared := freePort(t)
	front := runProxy(t, dir, fmt.Sprintf(`targets:
  - {name: local, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [local.example.com]}
  - {name: b1, listen: %q, upstream: %q, hosts: [b1.example.com], dial: {via: site-b, name: b1.site-b.example.com}}
  - {name: b2, listen: %q, upstream: %q, hosts: [b2.example.com], dial: {via: site-b, name: b2.site-b.example.com}}
  - {name: c1, listen: %q, upstream: %q, hosts: [c1.example.com], dial: {via: site-c, name: c1.site-c.example.com}}
`, shared, local, shared, backB, shared, backB, shared, backC))
	cl := proxyClient(t, addrOf(t, front, "local"))
	for name, want := range map[string]string{"local": "local", "b1": "b1", "b2": "b2", "c1": "c1"} {
		n, err := getValue(cl, name+".example.com")
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); got != `"`+want+`"` {
			t.Errorf("%s: got %s", name, got)
		}
	}
}
