package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/yaml"
)

func getJSON(t *testing.T, cl gnmipb.GNMIClient, p string) map[string]any {
	t.Helper()
	res, err := cl.Get(context.Background(), &gnmipb.GetRequest{Encoding: gnmipb.Encoding_JSON_IETF, Path: []*gnmipb.Path{path(t, p)}})
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(res.GetNotification()[0].GetUpdate()[0].GetVal().GetJsonIetfVal(), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func compileText(t *testing.T, text string) (*compiled, error) {
	t.Helper()
	cfg := new(Config)
	if err := yaml.UnmarshalStrict([]byte(text), cfg); err != nil {
		return nil, err
	}
	return compile(cfg, ".", nil)
}

func TestReuse(t *testing.T) {
	dev := &fakeDevice{val: `{"a":"UP","b":"DOWN","c":"UP","d":"Up"}`}
	cl := setupWith(t, `
pathSets:
  status: ['/a$', {use: more}]
  more: ['/b$']
pipelines:
  updown: [upper, {map: {values: {UP: 1, DOWN: 0}}}]
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    conversions:
      - {path: '/d$', paths: [{use: status}], steps: [{use: updown}]}
`, dev)
	got := getJSON(t, cl, "x")
	want := map[string]any{"a": 1.0, "b": 0.0, "c": "UP", "d": 1.0}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	head := "targets: [{name: a, listen: x, upstream: y, profile: p}]\n"
	for name, cfg := range map[string]string{
		"pathSet loop":     "pathSets: {a: [{use: b}], b: [{use: a}]}\nprofiles: {p: {conversions: [{paths: [{use: a}], steps: [upper]}]}}",
		"unknown pathSet":  "profiles: {p: {conversions: [{paths: [{use: nope}], steps: [upper]}]}}",
		"pipeline loop":    "pipelines: {a: [{use: b}], b: [{use: a}]}\nprofiles: {p: {conversions: [{path: x, steps: [{use: a}]}]}}",
		"unknown pipeline": "profiles: {p: {conversions: [{path: x, steps: [{use: nope}]}]}}",
		"no path at all":   "profiles: {p: {conversions: [{steps: [upper]}]}}",
	} {
		if _, err := compileText(t, head+cfg); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}
}

const sensConfig = `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    sensitive:
      paths: ['/(password|pin|empty|none|flag)$']
      exclude: ['(^|/)x/pin$']
    conversions:
      - {path: '/password$', as: '{{.name}}-len', steps: [upper]}
`

func TestSensitiveGet(t *testing.T) {
	dev := &fakeDevice{val: `{"password":"secret","pin":1234,"empty":"","none":null,"flag":true,"other":"x"}`}
	cl := setupWith(t, sensConfig, dev)
	got := getJSON(t, cl, "y")
	want := map[string]any{"password": "***", "pin": "***", "empty": "", "none": nil, "flag": "***", "other": "x"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	// excluded path: shown as it is
	if got := getJSON(t, cl, "x")["pin"]; got != 1234.0 {
		t.Errorf("excluded pin: got %v", got)
	}
}

func TestSensitiveSet(t *testing.T) {
	dev := &fakeDevice{}
	cl := setupWith(t, sensConfig, dev)
	jv := func(s string) *gnmipb.TypedValue {
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(s)}}
	}
	// update: the masked leaf is left out, the rest goes on
	if _, err := cl.Set(context.Background(), &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jv(`{"password":"***","other":"z"}`)}}}); err != nil {
		t.Fatal(err)
	}
	if got := string(dev.lastSet.GetUpdate()[0].GetVal().GetJsonIetfVal()); got != `{"other":"z"}` {
		t.Errorf("update sent %s", got)
	}
	// a real value goes through
	if _, err := cl.Set(context.Background(), &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jv(`{"password":"new"}`)}}}); err != nil {
		t.Fatal(err)
	}
	if got := string(dev.lastSet.GetUpdate()[0].GetVal().GetJsonIetfVal()); got != `{"password":"new"}` {
		t.Errorf("update sent %s", got)
	}
	// only a masked leaf: nothing reaches the device
	dev.lastSet = nil
	if _, err := cl.Set(context.Background(), &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y/password"), Val: jv(`"***"`)}}}); err != nil {
		t.Fatal(err)
	}
	if dev.lastSet != nil {
		t.Errorf("device got a Set for a masked value: %v", dev.lastSet)
	}
	// replace: refused
	_, err := cl.Set(context.Background(), &gnmipb.SetRequest{Replace: []*gnmipb.Update{{Path: path(t, "y"), Val: jv(`{"password":"***"}`)}}})
	if status.Code(err) != codes.FailedPrecondition {
		t.Errorf("replace with a mask: got %v, want FailedPrecondition", err)
	}
}

func TestMaskValue(t *testing.T) {
	s := &cSens{mask: "<hidden>"}
	for _, tc := range []struct{ in, want any }{
		{nil, nil}, {"", ""}, {"abc", "<hidden>"}, {42.0, "<hidden>"}, {false, "<hidden>"},
	} {
		if got := s.maskValue(tc.in); got != tc.want {
			t.Errorf("%v: got %v, want %v", tc.in, got, tc.want)
		}
	}
	if !s.isMask("<hidden>#2") || s.isMask("x<hidden>") {
		t.Errorf("isMask")
	}
}

func freePort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func TestSharedPort(t *testing.T) {
	devA, devB := &fakeDevice{val: `"A"`}, &fakeDevice{val: `"B"`}
	upA, upB := startDevice(t, devA), startDevice(t, devB)
	listen := freePort(t)
	file := filepath.Join(t.TempDir(), "proxy.yaml")
	cfg := fmt.Sprintf(`drainTimeout: 100ms
targets:
  - {name: a, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [a.example.com]}
  - {name: b, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: ["*.b.example.com"], keepTarget: true}
`, listen, upA, listen, upB)
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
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

	dialWith := func(opts ...grpc.DialOption) gnmipb.GNMIClient {
		conn, err := grpc.NewClient(listen, opts...)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return gnmipb.NewGNMIClient(conn)
	}
	tlsTo := func(sni string) grpc.DialOption {
		return grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true, ServerName: sni})) //nolint:gosec // test
	}
	value := func(cl gnmipb.GNMIClient, target string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, err := cl.Get(ctx, &gnmipb.GetRequest{Prefix: &gnmipb.Path{Target: target}, Path: []*gnmipb.Path{path(t, "x")}})
		if err != nil {
			return "", err
		}
		return string(res.GetNotification()[0].GetUpdate()[0].GetVal().GetJsonIetfVal()), nil
	}

	plain := dialWith(tlsTo(""))
	for _, tc := range []struct {
		name   string
		cl     gnmipb.GNMIClient
		target string
		want   string
	}{
		{"gNMI target", plain, "a.example.com", `"A"`},
		{"gNMI target, wildcard", plain, "r9.b.example.com", `"B"`},
		{"authority", dialWith(tlsTo(""), grpc.WithAuthority("a.example.com")), "", `"A"`},
		{"SNI", dialWith(tlsTo("x.b.example.com")), "", `"B"`},
	} {
		got, err := value(tc.cl, tc.target)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %s %v, want %s", tc.name, got, err, tc.want)
		}
		switch tc.name {
		case "gNMI target":
			if got := devA.lastGet.GetPrefix().GetTarget(); got != "" {
				t.Errorf("target a: device saw prefix target %q, want it stripped", got)
			}
		case "gNMI target, wildcard":
			if got := devB.lastGet.GetPrefix().GetTarget(); got != "r9.b.example.com" {
				t.Errorf("target b (keepTarget): device saw prefix target %q", got)
			}
		}
	}
	if _, err := value(plain, "nope.example.com"); status.Code(err) != codes.NotFound {
		t.Errorf("unknown name: got %v, want NotFound", err)
	}

	// SNI picks the per-name certificate, else the default one
	hc := []hostCert{{hosts: []string{"a.example.com"}, cert: m.self}}
	m.certs.Store(&hc)
	if c, _ := m.certificate(&tls.ClientHelloInfo{ServerName: "A.example.com"}); c != m.self {
		t.Errorf("per-name certificate not used")
	}

	// a's name is removed: routed until the drain ends, then NOT_FOUND
	cfg2 := fmt.Sprintf("drainTimeout: 300ms\ntargets:\n  - {name: b, listen: %q, upstream: %q, upstreamTLS: insecure, hosts: [\"*.b.example.com\"]}\n", listen, upB)
	if err := os.WriteFile(file, []byte(cfg2), 0o600); err != nil {
		t.Fatal(err)
	}
	s.apply = func(_, c *compiled) { _ = m.reconcile(c, false) }
	if !s.reload(true, "test") {
		t.Fatal("reload failed")
	}
	if _, err := value(plain, "a.example.com"); err != nil {
		t.Errorf("draining name: %v", err)
	}
	time.Sleep(400 * time.Millisecond)
	if _, err := value(plain, "a.example.com"); status.Code(err) == codes.OK {
		t.Errorf("drained name still routed")
	}
}

func TestListenChecks(t *testing.T) {
	for name, cfg := range map[string]string{
		"two defaults":   `{targets: [{name: a, listen: "127.0.0.1:1", upstream: y}, {name: b, listen: "127.0.0.1:1", upstream: y}]}`,
		"same host":      `{targets: [{name: a, listen: "127.0.0.1:1", upstream: y, hosts: [h.example.com]}, {name: b, listen: "127.0.0.1:1", upstream: y, hosts: [H.example.com]}]}`,
		"bad host":       `{targets: [{name: a, listen: "127.0.0.1:1", upstream: y, hosts: ["a b"]}]}`,
		"keep, no hosts": `{targets: [{name: a, listen: "127.0.0.1:1", upstream: y, keepTarget: true}]}`,
	} {
		if _, err := compileText(t, cfg); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}
	if _, err := compileText(t, `{targets: [{name: a, listen: "127.0.0.1:1", upstream: y, hosts: [a.example.com]}, {name: b, listen: "127.0.0.1:1", upstream: y}]}`); err != nil {
		t.Errorf("one named, one default: %v", err)
	}
}

// adminFixture runs the admin handler on a test server whose transport is
// kind ("socket" or "plain") with tokens reader/writer.
func adminFixture(t *testing.T, kind string, write bool, extra string) (*adminServer, *httptest.Server, string) {
	t.Helper()
	dir := t.TempDir()
	tokens := fmt.Sprintf("# test tokens\nreader read %s\nwriter read,check,write %s\n", hashToken("reader-token-0123456789"), hashToken("writer-token-0123456789"))
	if err := os.WriteFile(filepath.Join(dir, "tokens"), []byte(tokens), 0o600); err != nil {
		t.Fatal(err)
	}
	up := startDevice(t, &fakeDevice{})
	file := filepath.Join(dir, "proxy.yaml")
	cfg := fmt.Sprintf("admin: {socket: %q, tokenFile: tokens, allowedUpstreams: [192.0.2.0/24]%s}\ntargets:\n  - {name: r1, listen: \"127.0.0.1:0\", upstream: %q, upstreamTLS: insecure}\n",
		filepath.Join(dir, "admin.sock"), extra, up)
	if err := os.WriteFile(file, []byte(cfg), 0o600); err != nil {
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
	s.apply = func(_, c *compiled) { _ = m.reconcile(c, false) }
	s.keepHistory = write
	if err := s.saveHistory(s.current()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.shutdown(time.Second) })
	a := &adminServer{store: s, mgr: m, write: write}
	srv := httptest.NewUnstartedServer(a.handler())
	srv.Config.BaseContext = func(net.Listener) context.Context {
		return context.WithValue(context.Background(), transportKey{}, kind)
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return a, srv, file
}

func call(t *testing.T, srv *httptest.Server, method, p, token string, body string, hdr ...string) (int, http.Header, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, srv.URL+p, r)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, string(b)
}

func TestAdminAPI(t *testing.T) {
	const reader, writer = "reader-token-0123456789", "writer-token-0123456789"
	a, srv, file := adminFixture(t, "socket", true, "")

	if code, _, _ := call(t, srv, "GET", "/healthz", "", ""); code != 200 {
		t.Errorf("healthz: %d", code)
	}
	if code, _, _ := call(t, srv, "GET", "/readyz", "", ""); code != 200 {
		t.Errorf("readyz: %d", code)
	}
	if code, _, _ := call(t, srv, "GET", "/metrics", "", ""); code != 200 {
		t.Errorf("metrics: %d", code)
	}
	if code, _, _ := call(t, srv, "GET", "/config", "", ""); code != 401 {
		t.Errorf("no token: %d, want 401", code)
	}
	if code, _, _ := call(t, srv, "GET", "/config", "wrong-token-0123456789", ""); code != 401 {
		t.Errorf("wrong token: %d, want 401", code)
	}
	code, hdr, raw := call(t, srv, "GET", "/config", reader, "")
	if code != 200 || !strings.Contains(raw, "targets:") {
		t.Fatalf("read: %d %s", code, raw)
	}
	etag := hdr.Get("ETag")
	if code, _, _ := call(t, srv, "GET", "/config?format=json", reader, ""); code != 200 {
		t.Errorf("read json: %d", code)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", reader, raw, "If-Match", etag); code != 403 {
		t.Errorf("reader push: %d, want 403", code)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", writer, raw); code != 428 {
		t.Errorf("push without If-Match: %d, want 428", code)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", writer, raw, "If-Match", `"stale"`); code != 412 {
		t.Errorf("stale push: %d, want 412", code)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", writer, "targets: [{name: r1", "If-Match", etag); code != 422 {
		t.Errorf("broken push: %d, want 422", code)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", writer, strings.Replace(raw, "tokenFile: tokens", "tokenFile: tokens, history: 3", 1), "If-Match", etag); code != 403 {
		t.Errorf("admin change: %d, want 403", code)
	}
	moved := strings.Replace(raw, "upstreamTLS: insecure", "upstreamTLS: insecure, profile: p", 1) + "profiles: {p: {}}\n"
	if code, _, body := call(t, srv, "POST", "/config/check", writer, moved); code != 200 || !strings.Contains(body, "profile") {
		t.Errorf("check: %d %s", code, body)
	}
	if code, _, body := call(t, srv, "PUT", "/config", writer, moved, "If-Match", etag); code != 200 {
		t.Fatalf("push: %d %s", code, body)
	}
	if b, _ := os.ReadFile(file); string(b) != moved {
		t.Errorf("file not written")
	}
	if gen, _, _ := a.store.status(); gen != 2 {
		t.Errorf("generation %d, want 2", gen)
	}
	foreign := strings.Replace(moved, a.store.current().targets["r1"].Upstream, "198.51.100.1:57400", 1)
	_, hdr, _ = call(t, srv, "GET", "/config", reader, "")
	if code, _, body := call(t, srv, "PUT", "/config", writer, foreign, "If-Match", hdr.Get("ETag")); code != 403 || !strings.Contains(body, "allowedUpstreams") {
		t.Errorf("foreign upstream: %d %s", code, body)
	}
	if code, _, body := call(t, srv, "GET", "/config/history", reader, ""); code != 200 || !strings.Contains(body, `"generation":2`) {
		t.Errorf("history: %d %s", code, body)
	}
	if code, _, body := call(t, srv, "POST", "/config/rollback?to=1", writer, ""); code != 200 {
		t.Errorf("rollback: %d %s", code, body)
	}
	if b, _ := os.ReadFile(file); string(b) != raw {
		t.Errorf("rollback did not restore the file")
	}
	if code, _, body := call(t, srv, "GET", "/status", reader, ""); code != 200 || !strings.Contains(body, `"generation":3`) {
		t.Errorf("status: %d %s", code, body)
	}
	// confirm-or-revert
	_, hdr, _ = call(t, srv, "GET", "/config", reader, "")
	if code, _, body := call(t, srv, "PUT", "/config?confirm=5s", writer, moved, "If-Match", hdr.Get("ETag")); code != 200 {
		t.Fatalf("push with confirm: %d %s", code, body)
	}
	if code, _, _ := call(t, srv, "PUT", "/config", writer, raw, "If-Match", a.store.current().hash); code != 409 {
		t.Errorf("push while one waits: %d, want 409", code)
	}
	a.pushMu.Lock()
	p := a.pending
	a.pushMu.Unlock()
	p.timer.Stop()
	a.revert(p) // as if the time ran out
	if b, _ := os.ReadFile(file); string(b) != raw {
		t.Errorf("unconfirmed push not reverted")
	}
}

func TestAdminAPIGuards(t *testing.T) {
	const writer = "writer-token-0123456789"
	_, plain, _ := adminFixture(t, "plain", true, "")
	if code, _, _ := call(t, plain, "GET", "/config", writer, ""); code != 403 {
		t.Errorf("plain transport: %d, want 403", code)
	}
	if code, _, _ := call(t, plain, "GET", "/healthz", "", ""); code != 200 {
		t.Errorf("plain healthz: %d", code)
	}
	a, ro, _ := adminFixture(t, "socket", false, "")
	if code, _, body := call(t, ro, "PUT", "/config", writer, string(a.store.current().raw), "If-Match", a.store.current().hash); code != 403 || !strings.Contains(body, "-admin-write") {
		t.Errorf("write off: %d %s", code, body)
	}
	for i := 0; i < 5; i++ {
		call(t, ro, "GET", "/config", "bad-token-0123456789", "")
	}
	if code, _, _ := call(t, ro, "GET", "/config", writer, ""); code != 429 {
		t.Errorf("after 5 failed logins: %d, want 429", code)
	}
}

func TestAdminCompileErrors(t *testing.T) {
	head := "targets: [{name: a, listen: x, upstream: y}]\n"
	for name, cfg := range map[string]string{
		"token without listen": "admin: {tokenFile: t}",
		"clientCA without tls": "admin: {listen: \"127.0.0.1:1\", clientCA: ca.pem}",
		"scopes without CA":    "admin: {listen: \"127.0.0.1:1\", clientScopes: {ops: [read]}}",
		"bad allowedListen":    "admin: {listen: \"127.0.0.1:1\", allowedListen: \"9-1\"}",
		"negative history":     "admin: {listen: \"127.0.0.1:1\", history: -1}",
		"missing token file":   "admin: {listen: \"127.0.0.1:1\", tokenFile: /nonexistent/tokens}",
		"bad allowed upstream": "admin: {listen: \"127.0.0.1:1\", allowedUpstreams: [\"a b\"]}",
		"tls.certs for admin":  "admin: {listen: \"127.0.0.1:1\", tls: {certs: [{hosts: [a], cert: c, key: k}]}}",
	} {
		if _, err := compileText(t, head+cfg); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}
	dir := t.TempDir()
	for name, line := range map[string]string{
		"bad scope": "ops admin " + hashToken("x"),
		"bad hash":  "ops read sha256:1234",
		"two parts": "ops read",
	} {
		f := filepath.Join(dir, "tokens")
		_ = os.WriteFile(f, []byte(line+"\n"), 0o600)
		if _, err := readTokens(f); err == nil {
			t.Errorf("token file %s: read, want an error", name)
		}
	}
}

func TestPushLimits(t *testing.T) {
	cur, err := compileText(t, `{admin: {socket: /tmp/x.sock, allowedUpstreams: [192.0.2.0/24, "*.example.com"], allowedListen: "57600-57699"}, targets: [{name: a, listen: ":57000", upstream: "203.0.113.5:57400"}]}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		cfg  string
		want int
	}{
		{`{targets: [{name: a, listen: ":57000", upstream: "203.0.113.5:57400", profile: ""}]}`, 0},
		{`{targets: [{name: a, listen: ":57000", upstream: "203.0.113.5:57400"}, {name: b, listen: ":57601", upstream: "192.0.2.7:57400"}]}`, 0},
		{`{targets: [{name: b, listen: ":57601", upstream: "r1.example.com:57400"}]}`, 0},
		{`{targets: [{name: b, listen: ":58000", upstream: "198.51.100.1:57400"}]}`, 2},
		{`{targets: [{name: a, listen: ":57000", upstream: "203.0.113.6:57400"}]}`, 1},
		{`{targets: [{name: a, listen: ":57000", upstream: "203.0.113.5:57400"}], schema: {dirs: [../yang]}}`, 1},
	} {
		next, err := compileText(t, `admin: {socket: /tmp/x.sock, allowedUpstreams: [192.0.2.0/24, "*.example.com"], allowedListen: "57600-57699"}`+"\n"+strings.TrimPrefix(strings.TrimSuffix(tc.cfg, "}"), "{")+"\n")
		if err != nil {
			// the schema dir does not exist; check the limits on the parsed config only
			cfg := new(Config)
			_ = yaml.Unmarshal([]byte(tc.cfg), cfg)
			next = &compiled{cfg: cfg, targets: map[string]*cTarget{}}
			cfg.Admin = cur.cfg.Admin
		}
		if got := pushRefusals(cur, next); len(got) != tc.want {
			t.Errorf("%s: got %v, want %d refusals", tc.cfg, got, tc.want)
		}
	}
}

// Every example config (and the Kubernetes one) must load.
func TestExamples(t *testing.T) {
	files := []string{filepath.Join("deploy", "kubernetes", "proxy.yaml")}
	_ = filepath.WalkDir("examples", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".clab.yaml") {
			files = append(files, p)
		}
		return nil
	})
	if len(files) < 6 {
		t.Fatalf("found only %v", files)
	}
	for _, f := range files {
		// an example with a jumps.yml next to it runs with -jumps
		jumpsFile = ""
		if j := filepath.Join(filepath.Dir(f), "jumps.yml"); fileExists(j) {
			jumpsFile = j
		}
		if _, err := load(f, nil); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	jumpsFile = ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func TestYangTypeFilter(t *testing.T) {
	dir := t.TempDir()
	mod := `module test-c {
  namespace "urn:test-c";
  prefix c;
  typedef label { type string; }
  container stats {
    leaf in-octets { type uint64; }
    leaf name { type label; }
    leaf descr { type string; }
    leaf up { type boolean; }
  }
}
`
	if err := os.WriteFile(filepath.Join(dir, "test-c.yang"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	dev := &fakeDevice{val: `{"in-octets":"10","name":"a","descr":"b","up":true}`}
	cl := setupWith(t, fmt.Sprintf(`
schema: {dirs: [%q]}
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    conversions:
      - {path: 'stats/', exclude: '/descr$', yangType: [string], steps: [upper]}
`, dir), dev)
	got := getJSON(t, cl, "test-c:stats")
	want := map[string]any{"in-octets": "10", "name": "A", "descr": "b", "up": true}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, err := compileText(t, "targets: [{name: a, listen: x, upstream: y, profile: p}]\nprofiles: {p: {conversions: [{path: x, yangType: [string], steps: [upper]}]}}"); err == nil {
		t.Errorf("yangType without schema.dirs compiled")
	}
}
