package main

import (
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// manager runs one gRPC listener per target and keeps them in line with the
// config: on reload it starts added targets, drains removed ones, and swaps
// listeners and device connections that changed. Targets that did not change
// are not touched.
type manager struct {
	store *store
	creds credentials.TransportCredentials
	cert  atomic.Pointer[tls.Certificate]
	self  *tls.Certificate // generated once, used while no cert is configured

	mu      sync.Mutex
	running map[string]*listener
}

type listener struct {
	listen string
	addr   net.Addr
	srv    *grpc.Server
	p      *proxy
}

func newManager(s *store) (*manager, error) {
	m := &manager{store: s, running: map[string]*listener{}}
	self, err := selfSignedCert()
	if err != nil {
		return nil, err
	}
	m.self = &self
	m.creds = credentials.NewTLS(&tls.Config{
		MinVersion: tls.VersionTLS12,
		// read per handshake, so a reloaded certificate applies to new
		// connections while open ones keep theirs
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return m.cert.Load(), nil },
	})
	return m, nil
}

// reconcile brings the listeners in line with c. With strict set (at start)
// the first error is returned; on reload errors are logged per target and
// the other targets still apply.
func (m *manager) reconcile(c *compiled, strict bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c.cert != nil {
		m.cert.Store(c.cert)
	} else {
		m.cert.Store(m.self)
	}
	for name, l := range m.running {
		if _, ok := c.targets[name]; !ok {
			slog.Info("Stopping removed target", "target", name, "drain", c.drain)
			delete(m.running, name)
			go func() {
				stopServer(l.srv, c.drain)
				l.p.close()
			}()
		}
	}
	for _, name := range sortedKeys(c.targets) {
		t := c.targets[name]
		l, ok := m.running[name]
		if !ok {
			p, err := newProxy(name, m.store, t)
			if err == nil {
				l, err = m.serve(p, t)
			}
			if err != nil {
				slog.Error("Could not start target", "target", name, "listen", t.Listen, "error", err)
				if strict {
					return err
				}
				continue
			}
			m.running[name] = l
			slog.Info("Proxying", "target", name, "listen", t.Listen, "upstream", t.Upstream, "profile", t.Profile)
			continue
		}
		if err := l.p.setUpstream(t, c.drain); err != nil {
			slog.Error("Could not switch upstream, keeping the old one", "target", name, "error", err)
		}
		if l.listen != t.Listen {
			nl, err := m.moveListener(l, t, c.drain)
			if err != nil {
				slog.Error("Could not move listener", "target", name, "listen", t.Listen, "error", err)
			}
			if nl != nil {
				m.running[name] = nl
			} else {
				// down; the next reload tries to start it again
				delete(m.running, name)
			}
		}
	}
	return nil
}

// serve starts a listener for p on t.Listen.
func (m *manager) serve(p *proxy, t *cTarget) (*listener, error) {
	lis, err := net.Listen("tcp", t.Listen)
	if err != nil {
		return nil, err
	}
	srv := grpc.NewServer(grpc.Creds(m.creds))
	gnmipb.RegisterGNMIServer(srv, p)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			slog.Error("Listener stopped", "target", t.Name, "listen", t.Listen, "error", err)
		}
	}()
	return &listener{listen: t.Listen, addr: lis.Addr(), srv: srv, p: p}, nil
}

// moveListener opens the new address first, then drains the old one, so the
// target stays reachable. If the new address can't be bound while the old
// one is open (same port on another IP), the old one is stopped first.
func (m *manager) moveListener(l *listener, t *cTarget, drain time.Duration) (*listener, error) {
	nl, err := m.serve(l.p, t)
	if err == nil {
		slog.Info("Listener moved", "target", t.Name, "from", l.listen, "to", t.Listen)
		go stopServer(l.srv, drain)
		return nl, nil
	}
	slog.Warn("New address busy; stopping the old listener first", "target", t.Name, "listen", t.Listen, "error", err)
	stopServer(l.srv, drain)
	nl, err = m.serve(l.p, t)
	if err != nil {
		// bring the old address back rather than leaving the target down
		if back, berr := m.serve(l.p, &cTarget{Target: Target{Name: t.Name, Listen: l.listen}}); berr == nil {
			slog.Warn("Kept the old listener", "target", t.Name, "listen", l.listen)
			return back, err
		}
		return nil, err
	}
	return nl, nil
}

// shutdown drains all listeners in parallel.
func (m *manager) shutdown(drain time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var wg sync.WaitGroup
	for _, l := range m.running {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stopServer(l.srv, drain)
			l.p.close()
		}()
	}
	wg.Wait()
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
