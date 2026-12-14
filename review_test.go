package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

// sensTarget is a target with sensitive paths and no conversions.
func sensTarget(t *testing.T) *cTarget {
	t.Helper()
	c, err := compileText(t, sensConfig)
	if err != nil {
		t.Fatal(err)
	}
	return c.targets["r1"]
}

// Values masking can't look into fail closed.
func TestMaskFailsClosed(t *testing.T) {
	ct := sensTarget(t)
	masked := func(n *gnmipb.Notification) string {
		return ct.convertNotification(n).GetUpdate()[0].GetVal().GetStringVal()
	}
	at := func(p string, v *gnmipb.TypedValue) *gnmipb.Notification {
		return &gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, p), Val: v}}}
	}
	for name, n := range map[string]*gnmipb.Notification{
		"bytes at a sensitive leaf":   at("y/password", &gnmipb.TypedValue{Value: &gnmipb.TypedValue_BytesVal{BytesVal: []byte("secret")}}),
		"decimal at a sensitive leaf": at("y/pin", &gnmipb.TypedValue{Value: &gnmipb.TypedValue_DecimalVal{DecimalVal: &gnmipb.Decimal64{Digits: 1234}}}), //nolint:staticcheck
		"proto bytes anywhere":        at("y", &gnmipb.TypedValue{Value: &gnmipb.TypedValue_ProtoBytes{ProtoBytes: []byte("password: secret")}}),
		"broken JSON anywhere":        at("y", &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"password":"secret"`)}}),
		"deprecated value field":      {Update: []*gnmipb.Update{{Path: path(t, "y"), Value: &gnmipb.Value{Value: []byte(`{"password":"secret"}`)}}}}, //nolint:staticcheck
	} {
		got := ct.convertNotification(n)
		u := got.GetUpdate()[0]
		if s := u.GetVal().GetStringVal(); s != "***" && string(u.GetVal().GetJsonIetfVal()) != `"***"` {
			t.Errorf("%s: got %v, want the mask", name, u)
		}
		if u.GetValue() != nil { //nolint:staticcheck
			t.Errorf("%s: the deprecated value field still goes out", name)
		}
	}
	// a bytes value elsewhere is left alone
	if got := masked(at("y/other", &gnmipb.TypedValue{Value: &gnmipb.TypedValue_BytesVal{BytesVal: []byte("x")}})); got == "***" {
		t.Errorf("bytes at a plain leaf masked")
	}
}

// Many entries whose keys mask the same, and keys that really are "***",
// end without a loop.
func TestDedupe(t *testing.T) {
	c, err := compileText(t, `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    sensitive: {paths: ['(^|/)user\[[^\]]*\]/name$']}
`)
	if err != nil {
		t.Fatal(err)
	}
	ct := c.targets["r1"]
	n := &gnmipb.Notification{}
	for _, name := range []string{"a", "***", "b", "***", "c"} {
		n.Update = append(n.Update, &gnmipb.Update{Path: path(t, "user[name="+name+"]/x"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "v"}}})
	}
	for i := 0; i < 2000; i++ {
		n.Update = append(n.Update, &gnmipb.Update{Path: path(t, "user[name=u"+strings.Repeat("x", i%7)+string(rune('a'+i%26))+"]/x"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "v"}}})
	}
	done := make(chan *gnmipb.Notification, 1)
	go func() { done <- ct.convertNotification(n) }()
	select {
	case got := <-done:
		names := map[string]bool{}
		for _, u := range got.GetUpdate() {
			names[u.GetPath().GetElem()[0].GetKey()["name"]] = true
		}
		for _, want := range []string{"***", "***#2", "***#3"} {
			if !names[want] {
				t.Errorf("no entry %q in %d names", want, len(names))
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("dedupe did not finish")
	}
}

// Paths with the deprecated element field are refused, not passed by the rules.
func TestElementRefused(t *testing.T) {
	cl := setupWith(t, `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    rules: [{path: secret, error: {code: PERMISSION_DENIED}}]
`, &fakeDevice{val: `"x"`})
	p := &gnmipb.Path{Element: []string{"secret"}} //nolint:staticcheck
	_, err := cl.Get(context.Background(), &gnmipb.GetRequest{Path: []*gnmipb.Path{p}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("Get with element: %v, want InvalidArgument", err)
	}
	_, err = cl.Set(context.Background(), &gnmipb.SetRequest{Delete: []*gnmipb.Path{p}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("Set with element: %v, want InvalidArgument", err)
	}
}

func TestRulePrefixBoundary(t *testing.T) {
	for _, tc := range []struct {
		path, pre string
		want      bool
	}{
		{"a/b", "a/b", true}, {"a/b/c", "a/b", true}, {"a/b[k=v]", "a/b", true},
		{"a/bc", "a/b", false}, {"a/bc", "a/", true}, {"ab", "a", false}, {"a/b/c", "a/", true},
		{"m:a", "m:", true}, {"a/b[k=v]/c", "a/b[k=v]", true},
	} {
		if got := pathHasPrefix(tc.path, tc.pre); got != tc.want {
			t.Errorf("pathHasPrefix(%q, %q) = %v, want %v", tc.path, tc.pre, got, tc.want)
		}
	}
}

func TestTemplateLimits(t *testing.T) {
	for _, bad := range []string{
		`{{range 1000000000}}x{{end}}`,
		`{{range $i := 99999999}}{{end}}`,
		`{{range .vars}}{{range $.vars}}x{{end}}{{end}}`,
		`{{define "a"}}{{template "a"}}{{end}}{{template "a"}}`,
		`{{range (len .vars)}}{{end}}`,
		`{{with 1000000000}}{{range .}}{{end}}{{end}}`,
	} {
		if _, err := parseTemplate("t", bad, "error"); err == nil {
			t.Errorf("%s: parsed, want an error", bad)
		}
	}
	for _, good := range []string{`{{.target}}`, `{{range $k, $v := .vars}}{{$k}}={{$v}} {{end}}`, `{{if .vars}}{{.vars.serial}}{{end}}`} {
		if _, err := parseTemplate("t", good, "error"); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	var b capped
	if _, err := b.Write(make([]byte, maxTemplateOut+1)); err == nil {
		t.Errorf("output over the cap accepted")
	}
}

func TestNumberLimits(t *testing.T) {
	for _, bad := range []string{"1e999999999", "1E-500", "0x1p99999", strings.Repeat("9", 500)} {
		if _, err := ratOf(bad); err == nil {
			t.Errorf("%.20s: accepted", bad)
		}
	}
	for _, good := range []string{"1e10", "0x1e", "-3.5", "1/3", "12345678901234567890"} {
		if _, err := ratOf(good); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}

func TestSchemaWarnedBounded(t *testing.T) {
	s := &schema{warned: map[string]bool{}}
	for i := 0; i < 3*maxWarned; i++ {
		s.listKeys("m", []string{"x", strings.Repeat("y", i%50), string(rune('a' + i%26)), time.Duration(i).String()})
	}
	if len(s.warned) > maxWarned+1 {
		t.Errorf("warned holds %d paths, limit %d", len(s.warned), maxWarned)
	}
}

func TestMaskingRound2(t *testing.T) {
	ct := sensTarget(t)
	str := func(s string) *gnmipb.TypedValue {
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: s}}
	}
	// a module prefix on the leaf doesn't get past '/password$'
	n := ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y/m:password"), Val: str("secret")}}})
	if got := n.GetUpdate()[0].GetVal().GetStringVal(); got != "***" {
		t.Errorf("m:password: %q", got)
	}
	// a second JSON document after the first
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"a":1} {"password":"s"}`)}}}}})
	if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); got != `"***"` {
		t.Errorf("trailing JSON: %s", got)
	}
	// element paths in a reply: everything masked
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: &gnmipb.Path{Element: []string{"y", "password"}}, Val: str("secret")}}}) //nolint:staticcheck
	if got := n.GetUpdate()[0].GetVal().GetStringVal(); got != "***" {
		t.Errorf("element path: %q", got)
	}
	// Val and the deprecated Value both set: Value is not passed on
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y/other"), Val: str("x"), Value: &gnmipb.Value{Value: []byte("secret")}}}}) //nolint:staticcheck
	if n.GetUpdate()[0].GetValue() != nil {                                                                                                                              //nolint:staticcheck
		t.Errorf("Value passed on")
	}
	// opaque elements in a leaf-list
	ll := &gnmipb.TypedValue{Value: &gnmipb.TypedValue_LeaflistVal{LeaflistVal: &gnmipb.ScalarArray{Element: []*gnmipb.TypedValue{{Value: &gnmipb.TypedValue_ProtoBytes{ProtoBytes: []byte("password")}}}}}}
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y/other"), Val: ll}}})
	if got := n.GetUpdate()[0].GetVal().GetStringVal(); got != "***" {
		t.Errorf("leaf-list with proto bytes: %v", n.GetUpdate()[0].GetVal())
	}
	// scalars in a list of entries are walked
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"password":["s",{"a":1}]}`)}}}}})
	if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); strings.Contains(got, `"s"`) {
		t.Errorf("mixed list: %s", got)
	}
}

// All leaves of one masked entry get the same number, also across the
// notifications of a stream.
func TestDedupePerEntry(t *testing.T) {
	c, err := compileText(t, `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    sensitive: {paths: ['(^|/)user\[[^\]]*\]/name$']}
`)
	if err != nil {
		t.Fatal(err)
	}
	ct := c.targets["r1"]
	up := func(user, leaf string) *gnmipb.Update {
		return &gnmipb.Update{Path: path(t, "user[name="+user+"]/"+leaf), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "v"}}}
	}
	key := func(u *gnmipb.Update) string { return u.GetPath().GetElem()[0].GetKey()["name"] }
	st := newMaskState()
	n := ct.convertNotificationState(&gnmipb.Notification{Update: []*gnmipb.Update{up("a", "x"), up("b", "x"), up("c", "x"), up("c", "y")}}, st)
	u := n.GetUpdate()
	if key(u[2]) != key(u[3]) || key(u[2]) == key(u[0]) || key(u[1]) == key(u[0]) {
		t.Errorf("keys %q %q %q %q", key(u[0]), key(u[1]), key(u[2]), key(u[3]))
	}
	n2 := ct.convertNotificationState(&gnmipb.Notification{Update: []*gnmipb.Update{up("c", "z")}}, st)
	if key(n2.GetUpdate()[0]) != key(u[2]) {
		t.Errorf("entry c: %q in the first notification, %q in the next", key(u[2]), key(n2.GetUpdate()[0]))
	}
}

func TestLimitKey(t *testing.T) {
	if limitKey("2001:db8::1") != limitKey("2001:db8::ffff") || limitKey("192.0.2.1") == limitKey("192.0.2.2") {
		t.Errorf("IPv6 not keyed by /64, or IPv4 merged")
	}
}

func TestPrintfLimit(t *testing.T) {
	tm, err := parseTemplate("t", `{{printf "%01000000d" 1}}`, "error")
	if err != nil {
		t.Fatal(err)
	}
	var b capped
	if err := tm.Execute(&b, nil); err == nil {
		t.Errorf("huge printf width ran")
	}
	tm, _ = parseTemplate("t", `{{printf "%05d" 1}}`, "error")
	b.Reset()
	if err := tm.Execute(&b, nil); err != nil || b.String() != "00001" {
		t.Errorf("small printf: %q %v", b.String(), err)
	}
}

// Round 3: limits on what one config or one client can make the proxy build.
func TestUseDiamond(t *testing.T) {
	var b strings.Builder
	b.WriteString("pathSets:\n  s0: ['/a$']\n")
	for i := 1; i <= 40; i++ {
		fmt.Fprintf(&b, "  s%d: [{use: s%d}, {use: s%d}]\n", i, i-1, i-1)
	}
	// every pipeline is checked, used or not: levels sets how many exist
	pipelines := func(levels int) string {
		var p strings.Builder
		p.WriteString("pipelines:\n  p0: [trim]\n")
		for i := 1; i <= levels; i++ {
			fmt.Fprintf(&p, "  p%d: [{use: p%d}, {use: p%d}]\n", i, i-1, i-1)
		}
		return p.String()
	}
	sets := b.String()
	tail := "targets: [{name: a, listen: x, upstream: y, profile: p}]\n"
	done := make(chan error, 1)
	go func() {
		_, err := compileText(t, sets+pipelines(9)+tail+"profiles: {p: {conversions: [{paths: [{use: s40}], steps: [{use: p9}]}]}}")
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("40 levels of sets, 512 steps: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a set used twice per level was expanded 2^40 times")
	}
	if _, err := compileText(t, sets+pipelines(11)+tail+"profiles: {p: {conversions: [{path: x, steps: [{use: p11}]}]}}"); err == nil || !strings.Contains(err.Error(), "steps") {
		t.Errorf("2048 steps: %v, want an error", err)
	}
}

func TestTemplateGrowth(t *testing.T) {
	big := map[string]any{"target": strings.Repeat("x", 4096)}
	for name, text := range map[string]string{
		"doubling variable": `{{$a := .target}}` + strings.Repeat(`{{$a = print $a $a}}`, 30) + `{{len $a}}`,
		"repeated argument": `{{printf "` + strings.Repeat(`%[1]s`, 100) + `" .target}}`,
		"nested calls":      `{{len (print (print .target .target .target .target .target) (print .target .target .target .target .target) (print .target .target .target .target .target) (print .target .target .target .target .target))}}`,
		"escaping":          `{{html (print .target .target .target)}}`,
	} {
		tm, err := parseTemplate("t", text, "error")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var out capped
		if err := tm.Execute(&out, big); err == nil {
			t.Errorf("%s: ran, want the size error", name)
		}
	}
	tm, _ := parseTemplate("t", `{{$a := .target}}{{$a = print $a "-" $a}}{{html $a}}`, "error")
	var out capped
	if err := tm.Execute(&out, map[string]any{"target": "r1"}); err != nil || out.String() != "r1-r1" {
		t.Errorf("small: %q %v", out.String(), err)
	}
}

func TestReplaceGrowth(t *testing.T) {
	arg := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	rep, err := compileStep(Step{Op: "replace", Arg: arg(map[string]string{"from": "a", "to": strings.Repeat("b", 1000)})}, &lib{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rep.fwd(strings.Repeat("a", 2000), nil); err == nil {
		t.Errorf("replace grew 2 KB to 2 MB")
	}
	if got, err := rep.fwd("xax", nil); err != nil || len(got.(string)) != 1002 {
		t.Errorf("small replace: %v", err)
	}
	re, err := compileStep(Step{Op: "regexReplace", Arg: arg(map[string]string{"pattern": ".", "with": "${0}${0}${0}"})}, &lib{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := re.fwd(strings.Repeat("a", 600<<10), nil); err == nil {
		t.Errorf("regexReplace grew 600 KB past 1 MiB")
	}
	if _, err := compileStep(Step{Op: "scale", Arg: arg(map[string]string{"multiply": "1e99999"})}, &lib{}); err == nil {
		t.Errorf("scale by 1e99999 accepted")
	}
}

const keyedSens = `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    sensitive: {paths: ['(^|/)user\[[^\]]*\]/name$', '/password$']}
    rules:
      - {name: canned, path: "canned", match: exact, respond: '{"a":1}'}
`

func TestSensitiveRequests(t *testing.T) {
	dev := &fakeDevice{val: `"x"`}
	cl := setupWith(t, keyedSens, dev)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		req  *gnmipb.GetRequest
		code codes.Code
	}{
		"ascii":       {&gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "y")}, Encoding: gnmipb.Encoding_ASCII}, codes.InvalidArgument},
		"bytes":       {&gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "y")}, Encoding: gnmipb.Encoding_BYTES}, codes.InvalidArgument},
		"cli":         {&gnmipb.GetRequest{Path: []*gnmipb.Path{{Origin: "cli", Elem: []*gnmipb.PathElem{{Name: "show run"}}}}}, codes.InvalidArgument},
		"key guess":   {&gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "user[name=admin]/x")}}, codes.PermissionDenied},
		"key in pre":  {&gnmipb.GetRequest{Prefix: path(t, "user[name=admin]")}, codes.PermissionDenied},
		"all entries": {&gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "user[name=*]/x")}}, codes.OK},
		"json":        {&gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "y")}, Encoding: gnmipb.Encoding_JSON_IETF}, codes.OK},
	} {
		if _, err := cl.Get(ctx, tc.req); status.Code(err) != tc.code {
			t.Errorf("%s: %v, want %s", name, err, tc.code)
		}
	}
	many := &gnmipb.GetRequest{}
	for i := 0; i <= maxGetPaths; i++ {
		many.Path = append(many.Path, &gnmipb.Path{Elem: []*gnmipb.PathElem{{Name: "y"}}})
	}
	if _, err := cl.Get(ctx, many); status.Code(err) != codes.InvalidArgument {
		t.Errorf("%d paths: %v", len(many.Path), err)
	}
	// a Get with only a prefix is answered by a respond rule on it
	before := dev.gets.Load()
	res, err := cl.Get(ctx, &gnmipb.GetRequest{Prefix: path(t, "canned")})
	if err != nil || len(res.GetNotification()) != 1 || dev.gets.Load() != before {
		t.Errorf("prefix-only Get with a respond rule: %v %v (device asked %d times)", res, err, dev.gets.Load()-before)
	}
	// device errors: the code goes back, the text doesn't
	dev.mu.Lock()
	dev.fail = status.Error(codes.InvalidArgument, "bad value 'hunter2'")
	dev.mu.Unlock()
	_, err = cl.Get(ctx, &gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "y")}})
	if status.Code(err) != codes.InvalidArgument || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("device error: %v", err)
	}
}

func TestMaskingRound3(t *testing.T) {
	ct := sensTarget(t)
	// a container the pattern names is masked whole
	n := ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"password":{"type":"md5","value":"s3cret"},"other":"x"}`)}}}}})
	if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); strings.Contains(got, "s3cret") || !strings.Contains(got, `"other":"x"`) {
		t.Errorf("container: %s", got)
	}
	// ascii is a text blob
	n = ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_AsciiVal{AsciiVal: "password s3cret"}}}}})
	if got := n.GetUpdate()[0].GetVal().GetStringVal(); got != "***" {
		t.Errorf("ascii: %v", n.GetUpdate()[0].GetVal())
	}
	// a field this version doesn't know (an alias, say): everything masked
	u := &gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y/other"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "s3cret"}}}}}
	u.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 99, protowire.BytesType), "alias"))
	n = ct.convertNotification(u)
	if got := n.GetUpdate()[0].GetVal().GetStringVal(); got != "***" {
		t.Errorf("unknown field: %v", n.GetUpdate()[0].GetVal())
	}
}

func TestPrefixNumbered(t *testing.T) {
	c, err := compileText(t, keyedSens)
	if err != nil {
		t.Fatal(err)
	}
	ct := c.targets["r1"]
	st := newMaskState()
	key := func(user string) string {
		n := ct.convertNotificationState(&gnmipb.Notification{Prefix: path(t, "user[name="+user+"]"), Update: []*gnmipb.Update{{Path: path(t, "x"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "v"}}}}}, st)
		return n.GetPrefix().GetElem()[0].GetKey()["name"]
	}
	a, b, a2 := key("a"), key("b"), key("a")
	if a != "***" || b != "***#2" || a2 != a {
		t.Errorf("prefix keys %q %q %q, want *** ***#2 ***", a, b, a2)
	}
	// a full state numbers no new entries, and keeps the old numbers
	for i := 0; len(st.seen) < maxMaskState; i++ {
		st.seen[fmt.Sprint("x", i)] = fmt.Sprint("y", i)
	}
	if got := key("c"); got != "***" {
		t.Errorf("new entry in a full state: %q", got)
	}
	if got := key("b"); got != "***#2" {
		t.Errorf("old entry in a full state: %q", got)
	}
}

func TestPerSource(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	lis := &perSource{Listener: inner, n: map[string]int{}}
	defer lis.Close()
	accepted := make(chan net.Conn, maxPerSource+10)
	go func() {
		for {
			c, err := lis.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var clients []net.Conn
	defer func() {
		for _, c := range clients {
			c.Close()
		}
	}()
	dial := func() {
		c, err := net.Dial("tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		clients = append(clients, c)
	}
	for i := 0; i < maxPerSource+5; i++ {
		dial()
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(accepted); n != maxPerSource {
		t.Fatalf("accepted %d connections from one address, want %d", n, maxPerSource)
	}
	// one closes: the next one gets in
	(<-accepted).Close()
	dial()
	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		t.Errorf("no room after a connection closed")
	}
}

// A Subscribe that never sends its request is ended, not kept open.
func TestSubscribeFirstMessage(t *testing.T) {
	old := firstMsgAfter
	firstMsgAfter = 200 * time.Millisecond
	t.Cleanup(func() { firstMsgAfter = old })
	up := startDevice(t, &fakeDevice{})
	listen := freePort(t)
	file := filepath.Join(t.TempDir(), "proxy.yaml")
	cfg := fmt.Sprintf("targets:\n  - {name: r1, listen: %q, upstream: %q, upstreamTLS: insecure}\n", listen, up)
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
	conn, err := grpc.NewClient(listen, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true}))) //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := gnmipb.NewGNMIClient(conn).Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := stream.Recv(); status.Code(err) != codes.DeadlineExceeded || time.Since(start) > 3*time.Second {
		t.Errorf("silent Subscribe: %v after %s, want DeadlineExceeded after about %s", err, time.Since(start).Round(time.Millisecond), firstMsgAfter)
	}
	// one that sends its request in time goes on
	stream, err = gnmipb.NewGNMIClient(conn).Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := stream.Send(&gnmipb.SubscribeRequest{Request: &gnmipb.SubscribeRequest_Subscribe{Subscribe: &gnmipb.SubscriptionList{Subscription: []*gnmipb.Subscription{{Path: path(t, "x")}}}}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * firstMsgAfter)
	if _, err := stream.Recv(); err != nil {
		t.Errorf("Subscribe with a request: %v", err)
	}
}

// Without -v and format steps, reply positions build no masked path or keys.
func TestLazyShow(t *testing.T) {
	ct := sensTarget(t)
	if !ct.lazyShow() {
		t.Fatalf("lazy off without debug and format steps")
	}
	at := posMasked(nil, path(t, "y"), nil, path(t, "y"), ct.sens, true)
	c := at.child("a").entry(map[string]any{"k": "v"}, []string{"k"}).child("b")
	if !strings.HasSuffix(c.path, "y/a[k=v]/b") || c.show != "" || c.keys != nil {
		t.Errorf("lazy position: path %q show %q keys %v", c.path, c.show, c.keys)
	}
	c = posMasked(nil, path(t, "y"), nil, path(t, "y"), ct.sens, false).child("a").entry(map[string]any{"k": "v"}, []string{"k"})
	if !strings.HasSuffix(c.show, "y/a[k=v]") || c.keys["k"] != "v" {
		t.Errorf("full position: show %q keys %v", c.show, c.keys)
	}
	cf, err := compileText(t, "targets: [{name: r1, listen: x, upstream: y, profile: p}]\nprofiles: {p: {conversions: [{path: '/a$', steps: [{format: '{{.path}}'}]}]}}")
	if err != nil {
		t.Fatal(err)
	}
	if cf.targets["r1"].lazyShow() {
		t.Errorf("lazy on with a format step")
	}
}
