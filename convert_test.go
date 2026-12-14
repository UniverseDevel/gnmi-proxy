package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"sigs.k8s.io/yaml"
)

const testMaps = `
oper:
  values: {UP: 1, DOWN: 0}
  default: -1
  ignoreCase: true
loose:
  values: {UP: 1, DOWN: 0}
`

// target compiles conversions (YAML list) with testMaps and optional
// listKeys into a target.
func target(t *testing.T, convs string, listKeys map[string][]string) *cTarget {
	t.Helper()
	var defs map[string]MapDef
	if err := yaml.UnmarshalStrict([]byte(testMaps), &defs); err != nil {
		t.Fatal(err)
	}
	maps, err := compileMaps(defs)
	if err != nil {
		t.Fatal(err)
	}
	var cs []Conversion
	if err := yaml.UnmarshalStrict([]byte(convs), &cs); err != nil {
		t.Fatal(err)
	}
	s, err := loadSchema(SchemaConfig{ListKeys: listKeys}, ".", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	ct := &cTarget{Target: Target{Name: "r1", Vars: map[string]string{"site": "lab"}}, schema: s}
	for _, c := range cs {
		cc, err := compileConversion(c, &lib{maps: maps, used: map[string]bool{}, schema: s})
		if err != nil {
			t.Fatal(err)
		}
		ct.convs = append(ct.convs, cc)
	}
	return ct
}

func TestSteps(t *testing.T) {
	for _, tc := range []struct {
		steps string
		in    any
		want  any
	}{
		{`[upper]`, "up", "UP"},
		{`[lower]`, "UP", "up"},
		{`[trim]`, "  a ", "a"},
		{`[{substr: {start: 0, length: 3}}]`, "Hundred", "Hun"},
		{`[{substr: {start: -3}}]`, "Hundred", "red"},
		{`[{substr: {start: 1, end: -1}}]`, "abcd", "bc"},
		{`[{substr: {start: 2, length: 99}}]`, "abc", "c"},
		{`[{replace: {from: "_", to: "-"}}]`, "a_b_c", "a-b-c"},
		{`[{regexReplace: {pattern: '^([a-z]+)(\d)$', with: '${2}-${1}'}}]`, "abc5", "5-abc"},
		{`[{prepend: "x-"}, {append: "-y"}]`, "v", "x-v-y"},
		{`[{map: oper}]`, "up", json.Number("1")},
		{`[{map: oper}]`, "TESTING", json.Number("-1")},
		{`[{map: loose}]`, "TESTING", "TESTING"},
		{`[{map: {values: {"true": 1, "false": 0}}}]`, true, json.Number("1")},
		{`[{map: {values: {"1": "yes"}}}]`, json.Number("1"), "yes"},
		{`[{scale: {multiply: 8}}]`, "1000", json.Number("8000")},
		{`[{scale: {divide: 1000}}]`, json.Number("1500"), json.Number("1.5")},
		{`[{scale: {multiply: 1}}]`, "18446744073709551615", json.Number("18446744073709551615")},
		{`[toInt]`, "12.7", json.Number("12")},
		{`[toInt]`, true, json.Number("1")},
		{`[toFloat]`, "3", json.Number("3")},
		{`[toString]`, json.Number("5"), "5"},
		{`[toBool]`, "1", true},
		{`[{format: '{{.value}}%'}]`, "5", "5%"},
		{`[{format: '{{.keys.name}}@{{.vars.site}}:{{.value}}'}]`, "UP", "Eth1@lab:UP"},
		{`[trim, upper, {map: oper}]`, " up ", json.Number("1")},
	} {
		ct := target(t, `[{path: "leaf$", steps: `+tc.steps+`}]`, nil)
		got, _, _ := ct.convertLeaf(&env{t: ct, pos: pos{path: "/x/leaf", show: "/x/leaf", name: "leaf", keys: map[string]string{"name": "Eth1"}}}, tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s on %#v: got %#v, want %#v", tc.steps, tc.in, got, tc.want)
		}
	}
}

func TestLeafSelection(t *testing.T) {
	ct := target(t, `[{path: "oper-status$", exclude: "Mgmt", value: "^[A-Z]", steps: [{map: oper}]}]`, nil)
	for _, tc := range []struct {
		path string
		in   any
		want any
	}{
		{"/interface[name=Eth1]/oper-status", "UP", json.Number("1")},
		{"/interface[name=Mgmt0]/oper-status", "UP", "UP"}, // excluded
		{"/interface[name=Eth1]/oper-status", "up", "up"},  // value regex
		{"/interface[name=Eth1]/admin-status", "UP", "UP"}, // path
	} {
		got, _, _ := ct.convertLeaf(&env{t: ct, pos: pos{path: tc.path, show: tc.path, name: "oper-status"}}, tc.in)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %v: got %#v, want %#v", tc.path, tc.in, got, tc.want)
		}
	}
	// a failing step keeps the value
	ct = target(t, `[{path: "x$", steps: [toInt]}]`, nil)
	if got, changed, _ := ct.convertLeaf(&env{t: ct, pos: pos{path: "/x", show: "/x"}}, "abc"); got != "abc" || changed {
		t.Errorf("failed cast: got %#v changed=%v, want the value kept", got, changed)
	}
}

func decoded(t *testing.T, s string) any {
	t.Helper()
	v, err := decodeJSON([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestJSONConversion(t *testing.T) {
	ct := target(t, `
- {path: 'interface\[name=[^\]]+\]/state/oper-status$', exclude: 'Mgmt', steps: [{map: oper}]}
- {path: '/state/enabled$', as: '{{.name}}-num', steps: [{map: {values: {"true": 1, "false": 0}}}]}
- {path: '/subinterface\[index=0\]/state/name$', steps: [upper]}
`, map[string][]string{
		"openconfig-interfaces:interfaces/interface":      {"name"},
		"interfaces/interface/subinterfaces/subinterface": {"index"},
	})
	in := `{"openconfig-interfaces:interface":[
	  {"name":"Eth1","state":{"oper-status":"UP","enabled":true,"counters":{"in-octets":"18446744073709551615","x":18446744073709551615}},
	   "subinterfaces":{"subinterface":[{"index":0,"state":{"name":"eth1.0"}},{"index":1,"state":{"name":"eth1.1"}}]}},
	  {"name":"Mgmt0","state":{"oper-status":"DOWN","enabled":false}}]}`
	want := `{"openconfig-interfaces:interface":[
	  {"name":"Eth1","state":{"oper-status":1,"enabled":true,"enabled-num":1,"counters":{"in-octets":"18446744073709551615","x":18446744073709551615}},
	   "subinterfaces":{"subinterface":[{"index":0,"state":{"name":"ETH1.0"}},{"index":1,"state":{"name":"eth1.1"}}]}},
	  {"name":"Mgmt0","state":{"oper-status":"DOWN","enabled":false,"enabled-num":0}}]}`
	n := &gnmipb.Notification{Update: []*gnmipb.Update{{
		Path: path(t, "openconfig-interfaces:interfaces"),
		Val:  &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(in)}},
	}}}
	got := ct.convertNotification(n).GetUpdate()[0].GetVal().GetJsonIetfVal()
	if !reflect.DeepEqual(decoded(t, string(got)), decoded(t, want)) {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if !strings.Contains(string(got), "18446744073709551615") || strings.Contains(string(got), "e+19") {
		t.Errorf("counter lost precision: %s", got)
	}
}

func TestScalarUpdatesAndCopies(t *testing.T) {
	ct := target(t, `[{path: '/state/oper-status$', as: '{{.name}}-value', steps: [{map: oper}]}]`, nil)
	n := &gnmipb.Notification{
		Prefix: path(t, "openconfig-interfaces:interfaces/interface[name=Eth1]/state"),
		Update: []*gnmipb.Update{{Path: path(t, "oper-status"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "UP"}}}},
		Delete: []*gnmipb.Path{path(t, "oper-status")},
	}
	got := ct.convertNotification(n)
	if len(got.GetUpdate()) != 2 {
		t.Fatalf("updates: got %v", got.GetUpdate())
	}
	if u := got.GetUpdate()[0]; u.GetVal().GetStringVal() != "UP" {
		t.Errorf("original changed: %v", u)
	}
	if u := got.GetUpdate()[1]; u.GetPath().GetElem()[0].GetName() != "oper-status-value" || u.GetVal().GetIntVal() != 1 {
		t.Errorf("copy: got %v", u)
	}
	if len(got.GetDelete()) != 2 || got.GetDelete()[1].GetElem()[0].GetName() != "oper-status-value" {
		t.Errorf("deletes: got %v", got.GetDelete())
	}
	if len(n.GetUpdate()) != 1 {
		t.Errorf("input notification was modified")
	}
}

func TestReverse(t *testing.T) {
	ct := target(t, `
- {path: '/state/oper-status$', as: '{{.name}}-value', reverse: true, steps: [{map: loose}]}
- {path: '/mtu$', reverse: true, deviceType: int, steps: [{scale: {divide: 1000}}]}
- {path: '/descr$', steps: [upper]}
`, nil)
	pre := path(t, "openconfig-interfaces:interfaces/interface[name=Eth1]")
	// a converted copy set by the client goes to the original leaf
	u := ct.reverseUpdate(pre, &gnmipb.Update{Path: path(t, "state/oper-status-value"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_IntVal{IntVal: 0}}})
	if got := u.GetPath().GetElem()[1].GetName(); got != "oper-status" {
		t.Errorf("leaf: got %s, want oper-status", got)
	}
	if got := u.GetVal().GetStringVal(); got != "DOWN" {
		t.Errorf("value: got %v, want DOWN", u.GetVal())
	}
	// in place, inside JSON; descr has no reverse and stays
	u = ct.reverseUpdate(pre, &gnmipb.Update{Path: path(t, "config"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"mtu":1.5,"descr":"X"}`)}}})
	if got := string(u.GetVal().GetJsonIetfVal()); got != `{"descr":"X","mtu":1500}` {
		t.Errorf("json: got %s", got)
	}
	if d := ct.reverseDelete(pre, path(t, "state/oper-status-value")); d.GetElem()[1].GetName() != "oper-status" {
		t.Errorf("delete: got %v", d)
	}
}

func TestConversionErrors(t *testing.T) {
	maps := map[string]*cMap{}
	m, _ := compileMap(MapDef{Values: map[string]any{"a": 1.0, "b": 1.0}})
	maps["dup"] = m
	for name, c := range map[string]string{
		"no steps":        `{path: x}`,
		"bad regex":       `{path: "(", steps: [upper]}`,
		"unknown step":    `{path: x, steps: [shout]}`,
		"unknown map":     `{path: x, steps: [{map: nope}]}`,
		"arg on upper":    `{path: x, steps: [{upper: 3}]}`,
		"substr both":     `{path: x, steps: [{substr: {start: 0, length: 1, end: 2}}]}`,
		"scale zero":      `{path: x, steps: [{scale: {divide: 0}}]}`,
		"scale both":      `{path: x, steps: [{scale: {divide: 2, multiply: 2}}]}`,
		"reverse upper":   `{path: x, reverse: true, steps: [upper]}`,
		"reverse dup map": `{path: x, reverse: true, steps: [{map: dup}]}`,
		"reverse literal": `{path: x, reverse: true, as: copy, steps: [{map: {values: {a: 1}}}]}`,
		"as twice":        `{path: x, as: "{{.name}}{{.name}}", steps: [upper]}`,
		"as itself":       `{path: x, as: "{{.name}}", steps: [upper]}`,
		"type no reverse": `{path: x, deviceType: int, steps: [toInt]}`,
		"bad device type": `{path: x, reverse: true, deviceType: long, steps: [toInt]}`,
	} {
		var cv Conversion
		if err := yaml.UnmarshalStrict([]byte(c), &cv); err != nil {
			continue // rejected while decoding: fine too
		}
		if _, err := compileConversion(cv, &lib{maps: maps, used: map[string]bool{}, schema: &schema{}}); err == nil {
			t.Errorf("%s: compiled, want an error", name)
		}
	}
}

// The YAML library reads unquoted on/off/yes/no as booleans, so such map
// keys become "true"/"false". README and examples say to quote them.
func TestYAMLBoolKeys(t *testing.T) {
	var d MapDef
	if err := yaml.UnmarshalStrict([]byte(`values: {on: 1, "off": 0}`), &d); err != nil {
		t.Fatal(err)
	}
	if _, ok := d.Values["true"]; !ok {
		t.Errorf("unquoted on: got keys %v; update the README if this changed", d.Values)
	}
	if _, ok := d.Values["off"]; !ok {
		t.Errorf("quoted off: got keys %v", d.Values)
	}
}

func TestGetConvertedCopy(t *testing.T) {
	dev := &fakeDevice{val: `"UP"`}
	cl := setupWith(t, `
maps:
  oper: {values: {UP: 1, DOWN: 0}}
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    conversions:
      - {path: '/state/oper-status$', as: '{{.name}}-value', steps: [{map: oper}]}
`, dev)
	res, err := cl.Get(context.Background(), &gnmipb.GetRequest{Encoding: gnmipb.Encoding_JSON_IETF, Path: []*gnmipb.Path{
		path(t, "openconfig-interfaces:interfaces/interface[name=Eth1]/state/oper-status-value"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := dev.lastGet.GetPath()[0].GetElem()[3].GetName(); got != "oper-status" {
		t.Errorf("device asked for %s, want oper-status", got)
	}
	ups := res.GetNotification()[0].GetUpdate()
	if len(ups) != 1 || ups[0].GetPath().GetElem()[3].GetName() != "oper-status-value" || string(ups[0].GetVal().GetJsonIetfVal()) != "1" {
		t.Errorf("got %v, want only oper-status-value = 1", ups)
	}
}

func TestSchemaFromYANG(t *testing.T) {
	dir := t.TempDir()
	mod := `module test-if {
  namespace "urn:test-if";
  prefix t;
  container interfaces {
    list interface {
      key "name";
      leaf name { type string; }
      container subinterfaces {
        list subinterface { key "index"; leaf index { type uint32; } }
      }
      choice c { case a { list alist { key "id k2"; leaf id { type string; } leaf k2 { type string; } } } }
    }
  }
}
`
	file := filepath.Join(dir, "test-if.yang")
	if err := os.WriteFile(file, []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	sc := SchemaConfig{Dirs: []string{dir}}
	s, err := loadSchema(sc, ".", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		module string
		names  string
		want   []string
	}{
		{"test-if", "interfaces/interface", []string{"name"}},
		{"", "interfaces/interface/subinterfaces/subinterface", []string{"index"}},
		{"test-if", "interfaces/interface/alist", []string{"id", "k2"}},
	} {
		if got := s.listKeys(tc.module, strings.Split(tc.names, "/")); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %s: got %v, want %v", tc.module, tc.names, got, tc.want)
		}
	}
	if again, _ := loadSchema(sc, ".", s, false); again != s {
		t.Errorf("unchanged models were loaded again")
	}
	if err := os.WriteFile(file, []byte(strings.Replace(mod, `key "index"`, `key "idx"; leaf idx { type uint32; }`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	s2, err := loadSchema(sc, ".", s, false)
	if err != nil {
		t.Fatal(err)
	}
	if s2 == s {
		t.Errorf("changed models were not reloaded")
	}
}
