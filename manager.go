package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// manager runs one gRPC listener per listen address and keeps them in line
// with the config. Several targets may share an address; a router picks the
// target per call by the name the client used. On reload it starts new
// addresses, drains unused ones, swaps routing tables and device
// connections. Targets that did not change are not touched.
type manager struct {
	store *store
	creds credentials.TransportCredentials
	cert  atomic.Pointer[tls.Certificate] // default certificate
	certs atomic.Pointer[[]hostCert]      // per name (SNI)
	self  *tls.Certificate                // generated once, used while no cert is configured

	mu        sync.Mutex
	proxies   map[string]*proxy    // by target name
	listeners map[string]*listener // by listen key
}

type listener struct {
	listen string
	addr   net.Addr
	srv    *grpc.Server
	router *router
}

// listenKey groups targets by address; every ":0" (tests) is its own port.
func listenKey(t Target) string {
	if strings.HasSuffix(t.Listen, ":0") {
		return t.Listen + "#" + t.Name
	}
	return t.Listen
}

func newManager(s *store) (*manager, error) {
	m := &manager{store: s, proxies: map[string]*proxy{}, listeners: map[string]*listener{}}
	self, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	m.self = &self
	m.certs.Store(&[]hostCert{})
	m.creds = credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12,
		// read per handshake, so a reloaded certificate applies to new
		// connections while open ones keep theirs
		GetCertificate: m.certificate,
	})
	return m, nil
}

func (m *manager) certificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.ToLower(hello.ServerName)
	if name != "" {
		certs := *m.certs.Load()
		for _, hc := range certs {
			for _, h := range hc.hosts {
				if h == name {
					return hc.cert, nil
				}
			}
		}
		for _, hc := range certs {
			for _, h := range hc.hosts {
				if hostMatches(h, name) {
					return hc.cert, nil
				}
			}
		}
	}
	return m.cert.Load(), nil
}

// reconcile brings proxies and listeners in line with c. With strict set
// (at start) the first error is returned; on reload errors are logged per
// address and the rest still applies.
func (m *manager) reconcile(c *compiled, strict bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.cert != nil {
		m.cert.Store(c.cert)
	} else {
		m.cert.Store(m.self)
	}
	certs := c.certs
	m.certs.Store(&certs)

	// proxies: new ones dialled, changed upstreams switched
	for _, name := range sortedKeys(c.targets) {
		t := c.targets[name]
		if p, ok := m.proxies[name]; ok {
			if err := p.setUpstream(t, c.drain); err != nil {
				slog.Error("Could not switch upstream, keeping the old one", "target", name, "error", err)
			}
			continue
		}
		p, err := newProxy(name, m.store, t)
		if err != nil {
			slog.Error("Could not set up target", "target", name, "error", err)
			if strict {
				return err
			}
			continue
		}
		m.proxies[name] = p
	}

	// routing tables per address
	groups := map[string][]*cTarget{}
	for _, t := range c.cfg.Targets {
		if _, ok := m.proxies[t.Name]; ok {
			groups[listenKey(t)] = append(groups[listenKey(t)], c.targets[t.Name])
		}
	}
	now := time.Now()
	var gone []*listener
	for key, l := range m.listeners {
		if _, ok := groups[key]; !ok {
			gone = append(gone, l)
			delete(m.listeners, key)
		}
	}
	var failed []string
	errs := map[string]error{}
	for _, key := range sortedKeys(groups) {
		ts := groups[key]
		l, ok := m.listeners[key]
		var old *table
		if ok {
			old = l.router.tab.Load()
		}
		tab := m.buildTable(ts, old, now, c.drain)
		if ok {
			l.router.tab.Store(tab)
			continue
		}
		r := &router{listen: ts[0].Listen}
		r.tab.Store(tab)
		nl, err := m.serve(ts[0].Listen, r)
		if err != nil {
			failed = append(failed, key)
			errs[key] = err
			continue
		}
		m.listeners[key] = nl
		for _, t := range ts {
			slog.Info("Proxying", "target", t.Name, "listen", t.Listen, "addr", nl.addr.String(), "upstream", t.Upstream, "profile", t.Profile, "hosts", t.Hosts)
		}
	}
	// a new address may be busy because an address going away holds the
	// port (same port, other IP): stop those first, then try again
	if len(failed) > 0 && len(gone) > 0 {
		for _, l := range gone {
			stopServer(l.srv, c.drain)
		}
		gone = nil
		var still []string
		for _, key := range failed {
			ts := groups[key]
			r := &router{listen: ts[0].Listen}
			r.tab.Store(m.buildTable(ts, nil, now, c.drain))
			nl, err := m.serve(ts[0].Listen, r)
			if err != nil {
				still = append(still, key)
				errs[key] = err
				continue
			}
			m.listeners[key] = nl
		}
		failed = still
	}
	for _, key := range failed {
		slog.Error("Could not listen; the next reload tries again", "listen", groups[key][0].Listen, "error", errs[key])
		if strict {
			return errors.New("could not listen on " + groups[key][0].Listen)
		}
	}
	for _, l := range gone {
		slog.Info("Stopping unused listener", "listen", l.listen, "drain", c.drain)
		go stopServer(l.srv, c.drain)
	}

	// proxies of removed targets: closed after the drain
	for name, p := range m.proxies {
		if _, ok := c.targets[name]; !ok {
			slog.Info("Stopping removed target", "target", name, "drain", c.drain)
			delete(m.proxies, name)
			go func() {
				time.Sleep(c.drain)
				p.close()
			}()
		}
	}
	return nil
}

// buildTable makes the routing table for the targets of one address. Names
// that were routed before but are gone keep their route until the drain
// ends, so open clients aren't cut off at once.
func (m *manager) buildTable(ts []*cTarget, old *table, now time.Time, drain time.Duration) *table {
	tab := &table{exact: map[string]*route{}}
	for _, t := range ts {
		r := &route{p: m.proxies[t.Name], keep: t.KeepTarget}
		if len(t.Hosts) == 0 {
			tab.def = r
		}
		for _, h := range lowerAll(t.Hosts) {
			if strings.HasPrefix(h, "*.") {
				tab.wild = append(tab.wild, wildRoute{h, r})
			} else {
				tab.exact[h] = r
			}
		}
	}
	if old == nil {
		return tab
	}
	until := now.Add(drain)
	keepOld := func(r *route) *route {
		if !r.until.IsZero() && !now.Before(r.until) {
			return nil
		}
		c := *r
		if c.until.IsZero() {
			c.until = until
		}
		return &c
	}
	for h, r := range old.exact {
		if _, ok := tab.exact[h]; !ok {
			if k := keepOld(r); k != nil {
				tab.exact[h] = k
			}
		}
	}
	for _, w := range old.wild {
		found := false
		for _, n := range tab.wild {
			found = found || n.pattern == w.pattern
		}
		if !found {
			if k := keepOld(w.r); k != nil {
				tab.wild = append(tab.wild, wildRoute{w.pattern, k})
			}
		}
	}
	if tab.def == nil && old.def != nil {
		tab.def = keepOld(old.def)
	}
	return tab
}

// serve starts a listener for r on listen.
func (m *manager) serve(listen string, r *router) (*listener, error) {
	lis, err := net.Listen("tcp", listen)
	if err != nil {
		return nil, err
	}
	srv := grpc.NewServer(grpc.Creds(m.creds))
	gnmipb.RegisterGNMIServer(srv, r)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			slog.Error("Listener stopped", "listen", listen, "error", err)
		}
	}()
	return &listener{listen: listen, addr: lis.Addr(), srv: srv, router: r}, nil
}

// addrOf returns the address target name listens on.
func (m *manager) addrOf(name string) (string, bool) {
	t := m.store.current().targets[name]
	if t == nil {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	l, ok := m.listeners[listenKey(t.Target)]
	if !ok {
		return "", false
	}
	return l.addr.String(), true
}

// ready reports whether every target of the running config has a listener.
func (m *manager) ready() bool {
	c := m.store.current()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range c.targets {
		if _, ok := m.listeners[listenKey(t.Target)]; !ok {
			return false
		}
	}
	return true
}

func (m *manager) proxiesSnapshot() map[string]*proxy {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]*proxy, len(m.proxies))
	for k, v := range m.proxies {
		out[k] = v
	}
	return out
}

// shutdown drains all listeners in parallel.
func (m *manager) shutdown(drain time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var wg sync.WaitGroup
	for _, l := range m.listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stopServer(l.srv, drain)
		}()
	}
	wg.Wait()
	for _, p := range m.proxies {
		p.close()
	}
}

// stopServer stops taking new calls and waits up to drain for open ones,
// then closes what is left (Subscribe streams never end on their own).
func stopServer(srv *grpc.Server, drain time.Duration) {
	done := make(chan struct{})
	go func() {
		srv.GracefulStop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(drain):
		srv.Stop()
	}
}

// route sends calls for a name to a target; until is set while a removed
// name drains.
type route struct {
	p     *proxy
	keep  bool
	until time.Time
}

type wildRoute struct {
	pattern string // "*.suffix"
	r       *route
}

type table struct {
	exact map[string]*route
	wild  []wildRoute
	def   *route
}

func (r *route) alive(now time.Time) bool {
	return r != nil && (r.until.IsZero() || now.Before(r.until))
}

func (tab *table) match(name string, now time.Time) *route {
	if name == "" {
		return nil
	}
	name = strings.ToLower(name)
	if r := tab.exact[name]; r.alive(now) {
		return r
	}
	for _, w := range tab.wild {
		if hostMatches(w.pattern, name) && w.r.alive(now) {
			return w.r
		}
	}
	return nil
}

// router serves gNMI on one address and hands each call to the target the
// client asked for: by the gNMI target in the prefix, the :authority it
// dialled, or its TLS server name (SNI), else the address's default.
type router struct {
	gnmipb.UnimplementedGNMIServer
	listen string
	tab    atomic.Pointer[table]
}

func (r *router) pick(ctx context.Context, gnmiTarget string) (*proxy, bool, error) {
	tab, now := r.tab.Load(), time.Now()
	found := func(rt *route, source string, strip bool) (*proxy, bool, error) {
		mRouted.WithLabelValues(rt.p.name, source).Inc()
		return rt.p, strip, nil
	}
	if rt := tab.match(gnmiTarget, now); rt != nil {
		return found(rt, "target", !rt.keep)
	}
	if md, ok := metadata.FromIncomingContext(ctx); ok {
		if a := md.Get(":authority"); len(a) > 0 {
			host := a[0]
			if h, _, err := net.SplitHostPort(host); err == nil {
				host = h
			}
			if rt := tab.match(host, now); rt != nil {
				return found(rt, "authority", false)
			}
		}
	}
	if pr, ok := peer.FromContext(ctx); ok {
		if ti, ok := pr.AuthInfo.(credentials.TLSInfo); ok {
			if rt := tab.match(ti.State.ServerName, now); rt != nil {
				return found(rt, "sni", false)
			}
		}
	}
	if tab.def.alive(now) {
		return found(tab.def, "default", false)
	}
	return nil, false, status.Errorf(codes.NotFound, "gnmi-proxy: no target on %s for this name; use one of its hosts", r.listen)
}

func withoutTarget(p *gnmipb.Path) *gnmipb.Path {
	q := proto.Clone(p).(*gnmipb.Path)
	q.Target = ""
	return q
}

func (r *router) Capabilities(ctx context.Context, req *gnmipb.CapabilityRequest) (*gnmipb.CapabilityResponse, error) {
	p, _, err := r.pick(ctx, "")
	if err != nil {
		return nil, err
	}
	return p.Capabilities(ctx, req)
}

func (r *router) Get(ctx context.Context, req *gnmipb.GetRequest) (*gnmipb.GetResponse, error) {
	p, strip, err := r.pick(ctx, req.GetPrefix().GetTarget())
	if err != nil {
		return nil, err
	}
	if strip {
		req = proto.Clone(req).(*gnmipb.GetRequest)
		req.Prefix = withoutTarget(req.GetPrefix())
	}
	return p.Get(ctx, req)
}

func (r *router) Set(ctx context.Context, req *gnmipb.SetRequest) (*gnmipb.SetResponse, error) {
	p, strip, err := r.pick(ctx, req.GetPrefix().GetTarget())
	if err != nil {
		return nil, err
	}
	if strip {
		req = proto.Clone(req).(*gnmipb.SetRequest)
		req.Prefix = withoutTarget(req.GetPrefix())
	}
	return p.Set(ctx, req)
}

func (r *router) Subscribe(stream gnmipb.GNMI_SubscribeServer) error {
	first, err := stream.Recv()
	if err != nil {
		return err
	}
	p, strip, err := r.pick(stream.Context(), first.GetSubscribe().GetPrefix().GetTarget())
	if err != nil {
		return err
	}
	if strip && first.GetSubscribe() != nil {
		first.GetSubscribe().Prefix = withoutTarget(first.GetSubscribe().GetPrefix())
	}
	return p.subscribe(stream, first)
}
