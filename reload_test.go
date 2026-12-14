package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// proxyClient connects to a proxy listener (TLS, self-signed).
func proxyClient(t *testing.T, addr string) gnmipb.GNMIClient {
	t.Helper()
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{InsecureSkipVerify: true}))) //nolint:gosec // test
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return gnmipb.NewGNMIClient(conn)
}

func addrOf(t *testing.T, m *manager, name string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.running[name]
	if !ok {
		t.Fatalf("target %s not running", name)
	}
	return l.addr.String()
}

func get(cl gnmipb.GNMIClient) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := cl.Get(ctx, &gnmipb.GetRequest{Path: []*gnmipb.Path{{Elem: []*gnmipb.PathElem{{Name: "x"}}}}})
	return err
}

func TestLiveReload(t *testing.T) {
	devA, devB, devC := &fakeDevice{}, &fakeDevice{}, &fakeDevice{}
	upA, upB, upC := startDevice(t, devA), startDevice(t, devB), startDevice(t, devC)

	file := filepath.Join(t.TempDir(), "proxy.yaml")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(file, []byte("drainTimeout: 200ms\n"+body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	target := func(name, listen, up string) string {
		return fmt.Sprintf("  - {name: %s, listen: %q, upstream: %q, upstreamTLS: insecure}\n", name, listen, up)
	}
	write("targets:\n" + target("a", "127.0.0.1:0", upA) + target("b", "127.0.0.1:0", upB))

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
	t.Cleanup(func() { m.shutdown(time.Second) })

	addrA, addrB := addrOf(t, m, "a"), addrOf(t, m, "b")
	clA, clB := proxyClient(t, addrA), proxyClient(t, addrB)

	// b is used all the time: a Get loop and a Subscribe stream
	var getErrs atomic.Int64
	stop := make(chan struct{})
	loop := make(chan struct{})
	go func() {
		defer close(loop)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := get(clB); err != nil {
				getErrs.Add(1)
				t.Logf("get on b: %v", err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sub, err := clB.Subscribe(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.Send(&gnmipb.SubscribeRequest{Request: &gnmipb.SubscribeRequest_Subscribe{Subscribe: &gnmipb.SubscriptionList{}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := sub.Recv(); err != nil {
		t.Fatal(err)
	}

	// 1: a's upstream moves to device C, target c is added
	write("targets:\n" + target("a", "127.0.0.1:0", upC) + target("b", "127.0.0.1:0", upB) + target("c", "127.0.0.1:0", upA))
	if !s.reload(true) {
		t.Fatal("reload 1 not applied")
	}
	before := devC.gets.Load()
	if err := get(clA); err != nil {
		t.Fatalf("get on a after upstream change: %v", err)
	}
	if devC.gets.Load() != before+1 {
		t.Errorf("a still forwards to its old device")
	}
	if addrOf(t, m, "a") != addrA {
		t.Errorf("a's listener was replaced, should stay")
	}
	if err := get(proxyClient(t, addrOf(t, m, "c"))); err != nil {
		t.Errorf("get on added c: %v", err)
	}

	// 2: a removed, c moves to another listen address
	write("targets:\n" + target("b", "127.0.0.1:0", upB) + target("c", "localhost:0", upA))
	if !s.reload(true) {
		t.Fatal("reload 2 not applied")
	}
	if err := get(proxyClient(t, addrOf(t, m, "c"))); err != nil {
		t.Errorf("get on moved c: %v", err)
	}
	time.Sleep(400 * time.Millisecond) // past drainTimeout
	if err := get(clA); err == nil {
		t.Errorf("removed a still answers")
	}

	// 3: a broken file keeps the running config
	if err := os.WriteFile(file, []byte("targets: [oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	cur := s.current()
	if s.reload(true) || s.current() != cur {
		t.Errorf("broken config was applied")
	}

	// b saw no errors and its stream is still open
	for range 3 {
		if _, err := sub.Recv(); err != nil {
			t.Fatalf("b's Subscribe broke: %v", err)
		}
	}
	close(stop)
	<-loop
	if n := getErrs.Load(); n > 0 {
		t.Errorf("b had %d failed Gets during reloads", n)
	}
}

func TestDiffConfigs(t *testing.T) {
	a := &Config{Targets: []Target{{Name: "x", Listen: ":1", Upstream: "u"}, {Name: "y", Listen: ":2", Upstream: "u"}}}
	b := &Config{Targets: []Target{{Name: "x", Listen: ":3", Upstream: "u"}, {Name: "z", Listen: ":4", Upstream: "u"}}, DrainTimeout: "1s"}
	got := fmt.Sprint(diffConfigs(a, b))
	want := `[target y removed target x changed: [listen :1 -> :3] target z added (listen :4, upstream u) drainTimeout "" -> "1s"]`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}
