package main

import (
	"context"
	"strings"
	"testing"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func strVal(s string) *gnmipb.TypedValue {
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: s}}
}

const treeSens = `
targets:
  - {name: r1, listen: "127.0.0.1:0", upstream: X, upstreamTLS: insecure, profile: p}
profiles:
  p:
    sensitive:
      paths: ['/password$', '/user$', '(^|/)system$']
      exclude: ['(^|/)system/hostname$']
`

// Below a container or list a pattern names, everything is sensitive, also
// when it arrives leaf by leaf or a client asks below it.
func TestSensitiveBelow(t *testing.T) {
	c, err := compileText(t, treeSens)
	if err != nil {
		t.Fatal(err)
	}
	ct := c.targets["r1"]
	one := func(prefix, p string, v *gnmipb.TypedValue) *gnmipb.Update {
		n := &gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, p), Val: v}}}
		if prefix != "" {
			n.Prefix = path(t, prefix)
		}
		return ct.convertNotification(n).GetUpdate()[0]
	}
	for name, tc := range map[string]struct {
		prefix, path string
		val          *gnmipb.TypedValue
	}{
		"leaf below":           {"", "y/password/value", strVal("s3cret")},
		"leaf below, prefix":   {"y/password", "value", strVal("s3cret")},
		"JSON below":           {"", "y/password/config", jsonVal(`{"value":"s3cret"}`)},
		"list entry leaf":      {"", "a/user[name=alice]/config/secret", strVal("s3cret")},
		"list entry as prefix": {"a/user[name=alice]", "config/secret", strVal("s3cret")},
		"entry itself":         {"", "a/user[name=alice]", jsonVal(`{"secret":"s3cret"}`)},
	} {
		u := one(tc.prefix, tc.path, tc.val)
		if strings.Contains(u.String(), "s3cret") {
			t.Errorf("%s: %v", name, u)
		}
	}
	// the list's keys are masked in paths
	if u := one("", "a/user[name=alice]/config/uid", strVal("7")); strings.Contains(u.GetPath().String(), "alice") {
		t.Errorf("key below a sensitive list: %v", u.GetPath())
	}
	// exclude names a leaf below: it is shown
	if u := one("", "system/hostname", strVal("r1")); u.GetVal().GetStringVal() != "r1" {
		t.Errorf("excluded leaf below a sensitive container: %v", u.GetVal())
	}
	if u := one("", "system/secret", strVal("s3cret")); u.GetVal().GetStringVal() != "***" {
		t.Errorf("leaf below system: %v", u.GetVal())
	}
	// null and "" stay
	if u := one("", "y/password/value", strVal("")); u.GetVal().GetStringVal() != "" {
		t.Errorf("empty value: %v", u.GetVal())
	}
	// a leaf merely starting like a sensitive one is not below it
	if u := one("", "y/password-policy/length", strVal("8")); u.GetVal().GetStringVal() != "8" {
		t.Errorf("password-policy masked: %v", u.GetVal())
	}
	// asking for an entry of a sensitive list by value is refused
	if err := ct.sens.checkQuery(nil, path(t, "a/user[name=guess]/config")); status.Code(err) != codes.PermissionDenied || strings.Contains(err.Error(), "guess") {
		t.Errorf("key guess below a sensitive list: %v", err)
	}
	if err := ct.sens.checkQuery(nil, path(t, "a/user[name=*]/config")); err != nil {
		t.Errorf("all entries: %v", err)
	}
}

func TestSensitiveBelowGetSet(t *testing.T) {
	dev := &fakeDevice{val: `"s3cret"`}
	cl := setupWith(t, treeSens, dev)
	ctx := context.Background()
	res, err := cl.Get(ctx, &gnmipb.GetRequest{Path: []*gnmipb.Path{path(t, "y/password/value")}, Encoding: gnmipb.Encoding_JSON_IETF})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.String(), "s3cret") {
		t.Errorf("Get below a sensitive container: %v", res)
	}
	// writing the mask back below it doesn't reach the device
	_, err = cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y/password/value"), Val: strVal("***")}}})
	if err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent := dev.lastSet
	dev.lastSet = nil
	dev.mu.Unlock()
	if sent != nil {
		t.Errorf("masked value below a sensitive container sent: %v", sent)
	}
	_, err = cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y/password"), Val: jsonVal(`{"config":{"value":"***","type":"md5"}}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent = dev.lastSet
	dev.lastSet = nil
	dev.mu.Unlock()
	if sent == nil || strings.Contains(sent.String(), "***") || !strings.Contains(sent.String(), "md5") {
		t.Errorf("masked leaf inside a sensitive container: %v", sent)
	}
	// the same with the container inside the JSON
	_, err = cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jsonVal(`{"password":{"config":{"value":"***","type":"md5"}},"other":"x"}`)}}})
	if err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent = dev.lastSet
	dev.lastSet = nil
	dev.mu.Unlock()
	if sent == nil || strings.Contains(sent.String(), "***") || !strings.Contains(sent.String(), "md5") {
		t.Errorf("masked leaf inside a sensitive container in JSON: %v", sent)
	}
	if _, err := cl.Set(ctx, &gnmipb.SetRequest{Replace: []*gnmipb.Update{{Path: path(t, "y/password/value"), Val: strVal("***")}}}); status.Code(err) != codes.FailedPrecondition {
		t.Errorf("replace with the mask below a sensitive container: %v", err)
	}
	// a real value goes through
	if _, err := cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y/password/value"), Val: strVal("new")}}}); err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent = dev.lastSet
	dev.mu.Unlock()
	if sent == nil || !strings.Contains(sent.String(), "new") {
		t.Errorf("real value not sent: %v", sent)
	}
	// the deprecated value field can't be checked for masks: refused
	_, err = cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y"), Value: &gnmipb.Value{Value: []byte(`{"password":"***"}`), Type: gnmipb.Encoding_JSON}}}}) //nolint:staticcheck
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("Set with the deprecated value field: %v", err)
	}
}
