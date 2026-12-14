package main

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"github.com/openconfig/ygot/ygot"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"sigs.k8s.io/yaml"
)

// fakeDevice answers every Get path with val (default: a fixed interface
// list), streams an update every 20ms to subscribers, and records the last
// Get and Set and the caller's username.
type fakeDevice struct {
	gnmipb.UnimplementedGNMIServer
	val      string
	mu       sync.Mutex
	lastGet  *gnmipb.GetRequest
	lastSet  *gnmipb.SetRequest
	lastUser string
	lastMD   metadata.MD
	gets     atomic.Int64
	fail     error // returned by Get, if set
}

const ifConfigs = `{"interface-configuration":[{"interface-name":"MgmtEth0/RP0/CPU0/0"},{"interface-name":"GigabitEthernet0/0/0/0"},{"interface-name":"GigabitEthernet0/0/0/1"}]}`

func (f *fakeDevice) Get(ctx context.Context, req *gnmipb.GetRequest) (*gnmipb.GetResponse, error) {
	f.gets.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastGet = req
	if f.fail != nil {
		return nil, f.fail
	}
	md, _ := metadata.FromIncomingContext(ctx)
	f.lastMD = md
	if u := md.Get("username"); len(u) > 0 {
		f.lastUser = u[0]
	}
	val := f.val
	if val == "" {
		val = ifConfigs
	}
	res := &gnmipb.GetResponse{}
	for _, p := range req.GetPath() {
		res.Notification = append(res.Notification, &gnmipb.Notification{Prefix: req.GetPrefix(), Update: []*gnmipb.Update{{
			Path: p, Val: &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(val)}},
		}}})
	}
	return res, nil
}

func (f *fakeDevice) Subscribe(st gnmipb.GNMI_SubscribeServer) error {
	if _, err := st.Recv(); err != nil {
		return err
	}
	tk := time.NewTicker(20 * time.Millisecond)
	defer tk.Stop()
	for {
		select {
		case <-st.Context().Done():
			return nil
		case <-tk.C:
			n := &gnmipb.Notification{Update: []*gnmipb.Update{{
				Path: &gnmipb.Path{Elem: []*gnmipb.PathElem{{Name: "x"}}},
				Val:  &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: "v"}},
			}}}
			if err := st.Send(&gnmipb.SubscribeResponse{Response: &gnmipb.SubscribeResponse_Update{Update: n}}); err != nil {
				return err
			}
		}
	}
}

func (f *fakeDevice) Set(_ context.Context, req *gnmipb.SetRequest) (*gnmipb.SetResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSet = req
	return &gnmipb.SetResponse{}, nil
}

const testConfig = `
targets:
  - name: r1
    listen: "127.0.0.1:0"
    upstream: UPSTREAM
    upstreamTLS: insecure
    profile: xrd
    vars: {serial: SN-R1}
profiles:
  xrd:
    rewrites:
      - device: GigabitEthernet
        client: HundredGigE
    rules:
      - name: inventory
        path: "Cisco-IOS-XR-platform-inventory-oper:platform-inventory/racks/rack[name=0]/attributes/basic-info"
        match: exact
        respond: '{"model-name":"XRD","serial-number":"{{.vars.serial}}","firmware-version":"24.4.2"}'
      - name: no mgmt
        path: "Cisco-IOS-XR-ifmgr-cfg:interface-configurations"
        filter: {list: interface-configuration, field: interface-name, drop: "^MgmtEth"}
      - name: broken
        path: "Cisco-IOS-XR-ipv4-bgp-cfg:"
        ops: [get, set]
        error: {code: unavailable, message: injected}
`

func setup(t *testing.T) (*fakeDevice, gnmipb.GNMIClient) {
	t.Helper()
	dev := &fakeDevice{}
	return dev, setupWith(t, testConfig, dev)
}

// startDevice serves dev on a free local port and returns its address.
func startDevice(t *testing.T, dev *fakeDevice) string {
	t.Helper()
	devLis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	devSrv := grpc.NewServer()
	gnmipb.RegisterGNMIServer(devSrv, dev)
	go devSrv.Serve(devLis) //nolint:errcheck
	t.Cleanup(devSrv.Stop)
	return devLis.Addr().String()
}

// setupWith runs the proxy for target r1 of config (its upstream replaced
// with dev) and returns a client for it.
func setupWith(t *testing.T, config string, dev *fakeDevice) gnmipb.GNMIClient {
	t.Helper()
	cfg := new(Config)
	if err := yaml.UnmarshalStrict([]byte(config), cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Targets[0].Upstream = startDevice(t, dev)
	c, err := compile(cfg, ".", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &store{}
	s.cur.Store(c)
	p, err := newProxy("r1", s, c.targets["r1"])
	if err != nil {
		t.Fatal(err)
	}
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	gnmipb.RegisterGNMIServer(srv, p)
	go srv.Serve(lis) //nolint:errcheck
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return gnmipb.NewGNMIClient(conn)
}

func path(t *testing.T, s string) *gnmipb.Path {
	t.Helper()
	p, err := ygot.StringToStructuredPath(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGet(t *testing.T) {
	dev, cl := setup(t)
	ctx := metadata.AppendToOutgoingContext(context.Background(), "username", "clab")
	res, err := cl.Get(ctx, &gnmipb.GetRequest{Encoding: gnmipb.Encoding_JSON_IETF, Path: []*gnmipb.Path{
		path(t, "Cisco-IOS-XR-platform-inventory-oper:platform-inventory/racks/rack[name=0]/attributes/basic-info"),
		path(t, "Cisco-IOS-XR-ifmgr-cfg:interface-configurations"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := len(res.GetNotification()); got != 2 {
		t.Fatalf("notifications: got %d, want 2", got)
	}
	inv := string(res.GetNotification()[0].GetUpdate()[0].GetVal().GetJsonIetfVal())
	if want := `{"model-name":"XRD","serial-number":"SN-R1","firmware-version":"24.4.2"}`; inv != want {
		t.Errorf("inventory: got %s, want %s", inv, want)
	}
	ifs := string(res.GetNotification()[1].GetUpdate()[0].GetVal().GetJsonIetfVal())
	if want := `{"interface-configuration":[{"interface-name":"HundredGigE0/0/0/0"},{"interface-name":"HundredGigE0/0/0/1"}]}`; ifs != want {
		t.Errorf("interfaces: got %s, want %s", ifs, want)
	}
	if dev.gets.Load() != 1 {
		t.Errorf("device Gets: got %d, want 1 (inventory answered by the proxy)", dev.gets.Load())
	}
	if dev.lastUser != "clab" {
		t.Errorf("username not forwarded: got %q", dev.lastUser)
	}
}

func TestSetRewrite(t *testing.T) {
	dev, cl := setup(t)
	_, err := cl.Set(context.Background(), &gnmipb.SetRequest{Update: []*gnmipb.Update{{
		Path: path(t, "Cisco-IOS-XR-ifmgr-cfg:interface-configurations/interface-configuration[active=act][interface-name=HundredGigE0/0/0/1]"),
		Val:  &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: []byte(`{"interface-name":"HundredGigE0/0/0/1","description":"x"}`)}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	u := dev.lastSet.GetUpdate()[0]
	if got := u.GetPath().GetElem()[1].GetKey()["interface-name"]; got != "GigabitEthernet0/0/0/1" {
		t.Errorf("path key: got %q", got)
	}
	if got := string(u.GetVal().GetJsonIetfVal()); got != `{"interface-name":"GigabitEthernet0/0/0/1","description":"x"}` {
		t.Errorf("value: got %s", got)
	}
}

func TestErrorRule(t *testing.T) {
	_, cl := setup(t)
	_, err := cl.Set(context.Background(), &gnmipb.SetRequest{Delete: []*gnmipb.Path{path(t, "Cisco-IOS-XR-ipv4-bgp-cfg:bgp")}})
	if status.Code(err) != codes.Unavailable {
		t.Errorf("got %v, want Unavailable", err)
	}
}

func TestCompileErrors(t *testing.T) {
	for name, cfg := range map[string]string{
		"two actions":     `{targets: [{name: a, listen: x, upstream: y, profile: p}], profiles: {p: {rules: [{path: a, respond: "{}", error: {code: unavailable}}]}}}`,
		"bad json":        `{targets: [{name: a, listen: x, upstream: y, profile: p}], profiles: {p: {rules: [{path: a, respond: "{"}]}}}`,
		"missing var":     `{targets: [{name: a, listen: x, upstream: y, profile: p}], profiles: {p: {rules: [{path: a, respond: "\"{{.vars.nope}}\""}]}}}`,
		"filter on set":   `{targets: [{name: a, listen: x, upstream: y, profile: p}], profiles: {p: {rules: [{path: a, ops: [set], filter: {list: l, field: f, drop: x}}]}}}`,
		"unknown profile": `{targets: [{name: a, listen: x, upstream: y, profile: nope}]}`,
		"unknown code":    `{targets: [{name: a, listen: x, upstream: y, profile: p}], profiles: {p: {rules: [{path: a, error: {code: nope}}]}}}`,
	} {
		c := new(Config)
		if err := yaml.UnmarshalStrict([]byte(cfg), c); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := compile(c, ".", nil); err == nil {
			t.Errorf("%s: compile succeeded, want an error", name)
		}
	}
}
