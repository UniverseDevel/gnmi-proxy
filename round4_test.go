package main

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protowire"
)

func jsonVal(s string) *gnmipb.TypedValue {
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(s)}}
}

// JSON nested deeper than maxJSONDepth is masked in replies and refused in
// a Set.
func TestDeepJSON(t *testing.T) {
	deep := strings.Repeat(`{"a":`, maxJSONDepth+10) + `{"password":"s3cret"}` + strings.Repeat("}", maxJSONDepth+10)
	if _, err := decodeJSON([]byte(deep)); err != errTooDeep {
		t.Errorf("decode: %v, want errTooDeep", err)
	}
	ct := sensTarget(t)
	n := ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jsonVal(deep)}}})
	if got := n.GetUpdate()[0].GetVal(); strings.Contains(got.String(), "s3cret") {
		t.Errorf("deep reply not masked: %v", got)
	}
	cl := setupWith(t, sensConfig, &fakeDevice{})
	_, err := cl.Set(context.Background(), &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jsonVal(deep)}}})
	if status.Code(err) != codes.InvalidArgument {
		t.Errorf("deep Set: %v, want InvalidArgument", err)
	}
}

// A notification masked as a whole keeps nothing the proxy can't look into.
func TestMaskAllClean(t *testing.T) {
	ct := sensTarget(t)
	n := &gnmipb.Notification{
		Prefix: path(t, "y"),
		Update: []*gnmipb.Update{
			{Path: &gnmipb.Path{Element: []string{"password"}}, Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "s3cret"}}}, //nolint:staticcheck
		},
	}
	n.ProtoReflect().SetUnknown(protowire.AppendString(protowire.AppendTag(nil, 99, protowire.BytesType), "s3cret"))
	got := ct.convertNotification(n)
	if len(got.ProtoReflect().GetUnknown()) != 0 {
		t.Errorf("unknown fields passed on")
	}
	for _, u := range got.GetUpdate() {
		if len(u.GetPath().GetElement()) != 0 { //nolint:staticcheck
			t.Errorf("element path passed on: %v", u.GetPath())
		}
	}
	if strings.Contains(got.String(), "s3cret") {
		t.Errorf("value passed on: %v", got)
	}
}

// Objects inside nested arrays are walked like any other.
func TestNestedArrays(t *testing.T) {
	ct := sensTarget(t)
	n := ct.convertNotification(&gnmipb.Notification{Update: []*gnmipb.Update{{Path: path(t, "y"), Val: jsonVal(`{"x":[[{"password":"s3cret"}]],"other":"x"}`)}}})
	if got := string(n.GetUpdate()[0].GetVal().GetJsonIetfVal()); strings.Contains(got, "s3cret") || !strings.Contains(got, `"other":"x"`) {
		t.Errorf("nested arrays: %s", got)
	}
}

func TestIsMask(t *testing.T) {
	s := sensTarget(t).sens
	for v, want := range map[string]bool{"***": true, "***#2": true, "***#10": true, "***#": false, "***#x": false, "***2": false, "x***": false} {
		if got := s.isMask(v); got != want {
			t.Errorf("isMask(%q) = %v, want %v", v, got, want)
		}
	}
}

// An empty Set (a commit confirm through an extension, say) reaches the
// device; one that masking emptied doesn't, and still gets its results.
func TestEmptySet(t *testing.T) {
	dev := &fakeDevice{}
	cl := setupWith(t, sensConfig, dev)
	ctx := context.Background()
	if _, err := cl.Set(ctx, &gnmipb.SetRequest{}); err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent := dev.lastSet != nil
	dev.lastSet = nil
	dev.mu.Unlock()
	if !sent {
		t.Errorf("empty Set not sent to the device")
	}
	res, err := cl.Set(ctx, &gnmipb.SetRequest{Update: []*gnmipb.Update{{Path: path(t, "y/password"), Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "***"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	dev.mu.Lock()
	sent = dev.lastSet != nil
	dev.mu.Unlock()
	if sent {
		t.Errorf("Set of masked values only reached the device")
	}
	if len(res.GetResponse()) != 1 || res.GetResponse()[0].GetOp() != gnmipb.UpdateResult_UPDATE {
		t.Errorf("results: %v, want one UPDATE", res.GetResponse())
	}
}

func TestCallLimits(t *testing.T) {
	// a client deadline beyond callTimeout is cut to it
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	cctx, ccancel := withCallTimeout(ctx)
	defer ccancel()
	if d, _ := cctx.Deadline(); time.Until(d) > callTimeout {
		t.Errorf("deadline %s away, want at most %s", time.Until(d), callTimeout)
	}
	// slots: waiting ends with the context
	slots := make(chan struct{}, 1)
	release, err := acquire(context.Background(), slots)
	if err != nil {
		t.Fatal(err)
	}
	short, scancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer scancel()
	if _, err := acquire(short, slots); status.Code(err) != codes.DeadlineExceeded {
		t.Errorf("full slots: %v, want DeadlineExceeded", err)
	}
	release()
	if len(slots) != 0 {
		t.Errorf("slot not given back")
	}
	// too many waiting: refused at once
	waiting.Add(maxWaiting)
	_, err = acquire(context.Background(), slots)
	waiting.Add(-maxWaiting)
	if status.Code(err) != codes.ResourceExhausted {
		t.Errorf("too many waiting: %v, want ResourceExhausted", err)
	}
	// the byte budget waits for bytes to come back
	b := newBudget(100)
	give, err := b.take(context.Background(), 80)
	if err != nil {
		t.Fatal(err)
	}
	short2, cancel2 := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel2()
	if _, err := b.take(short2, 50); err == nil {
		t.Errorf("budget over-committed")
	}
	done := make(chan error, 1)
	go func() {
		g, err := b.take(context.Background(), 1000) // more than the whole budget: takes all of it
		if err == nil {
			g()
		}
		done <- err
	}()
	give()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("take after give: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Errorf("take not woken by give")
	}
}

// Error text from the device: hidden in the deprecated fields for a target
// with sensitive values; an Unavailable error never shows the upstream.
func TestDeviceErrorText(t *testing.T) {
	ct := sensTarget(t)
	e := ct.deviceErrField(&gnmipb.Error{Code: 3, Message: "bad value hunter2"}) //nolint:staticcheck
	if e.GetCode() != 3 || strings.Contains(e.GetMessage(), "hunter2") {
		t.Errorf("deprecated error: %v", e)
	}
	plain := &cTarget{Target: Target{Name: "r2"}}
	err := plain.deviceErr(status.Error(codes.Unavailable, "dial tcp 192.0.2.1:57400: connection refused"))
	if status.Code(err) != codes.Unavailable || strings.Contains(err.Error(), "192.0.2.1") {
		t.Errorf("unavailable: %v", err)
	}
	if err := plain.deviceErr(status.Error(codes.NotFound, "no such path")); !strings.Contains(err.Error(), "no such path") {
		t.Errorf("plain target lost the device's message: %v", err)
	}
}

func TestPathIndex(t *testing.T) {
	asked := []string{"a/b", "a/c[k=1]", "x", "oc:"}
	x := newPathIndex([]int{0, 1, 2, 3}, asked)
	for _, tc := range []struct {
		fulls []string
		want  []int
	}{
		{[]string{"a/b/c"}, []int{0}},
		{[]string{"a/b"}, []int{0}},
		{[]string{"a"}, []int{0, 1}},
		{[]string{"a/c[k=1]/d"}, []int{1}},
		{[]string{"a/bb"}, []int{}},
		{[]string{"x/y", "a/b"}, []int{0, 2}},
		{[]string{"oc:z"}, []int{3}},
	} {
		got := x.owners(tc.fulls)
		if !reflect.DeepEqual(got, tc.want) && !(len(got) == 0 && len(tc.want) == 0) {
			t.Errorf("owners(%v) = %v, want %v", tc.fulls, got, tc.want)
		}
		// same answer as comparing every pair
		var all []int
		for i := range asked {
			if under(tc.fulls, asked[i]) {
				all = append(all, i)
			}
		}
		if !reflect.DeepEqual(got, all) && !(len(got) == 0 && len(all) == 0) {
			t.Errorf("owners(%v) = %v, pairwise %v", tc.fulls, got, all)
		}
	}
}

func TestSkipVerifyWarning(t *testing.T) {
	c, err := compileText(t, `
targets:
  - {name: local, listen: ":1", upstream: "127.0.0.1:57400"}
  - {name: local6, listen: ":2", upstream: "[::1]:57400"}
  - {name: remote, listen: ":3", upstream: "192.0.2.1:57400"}
  - {name: plain, listen: ":4", upstream: "192.0.2.2:57400", upstreamTLS: insecure}
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := skipVerify(c); !reflect.DeepEqual(got, []string{"remote"}) {
		t.Errorf("skipVerify = %v, want [remote]", got)
	}
}
