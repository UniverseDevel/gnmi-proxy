package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// adminServer serves /healthz, /readyz and /metrics. Nothing here reads or
// changes the config.
type adminServer struct {
	store *store
	mgr   *manager

	mu      sync.Mutex
	running string // JSON of the AdminConfig the server was started with
	servers []*adminHTTP
}

type adminHTTP struct {
	srv     *http.Server
	lis     net.Listener
	stopped atomic.Bool
}

// up reports whether the admin listener of the running config is up (or
// none is configured).
func (a *adminServer) up() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.running != ""
}

// close stops the admin listener.
func (a *adminServer) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopAll(false)
}

// stopAll closes the listeners (the address is free again at once); with
// drain set, open calls finish in the background. a.mu is held.
func (a *adminServer) stopAll(drain bool) {
	for _, s := range a.servers {
		s.stopped.Store(true)
		_ = s.lis.Close()
		if drain {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = s.srv.Shutdown(ctx)
			}()
		}
	}
	a.servers = nil
}

// reconcile (re)starts the admin listener when the admin section changed.
func (a *adminServer) reconcile(c *compiled) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key := "off"
	if c.admin != nil {
		b, _ := json.Marshal(c.cfg.Admin)
		key = string(b)
	}
	if key == a.running {
		return
	}
	a.stopAll(true)
	a.running = key
	if c.admin == nil {
		return
	}
	ad := c.admin
	lis, err := net.Listen("tcp", ad.Listen)
	if err != nil {
		slog.Error("Admin endpoint not started; trying again", "listen", ad.Listen, "error", err)
		a.running = "" // retried by the next apply
		return
	}
	kind := "http"
	if ad.cert != nil {
		kind = "https"
		// read per handshake, so a renewed certificate (reloaded with the
		// config) applies to new connections
		lis = tls.NewListener(lis, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			if cur := a.store.current().admin; cur != nil && cur.cert != nil {
				return cur.cert, nil
			}
			return ad.cert, nil
		}})
	}
	a.start(lis)
	slog.Info("Admin endpoint", "listen", lis.Addr().String(), "transport", kind)
}

func (a *adminServer) start(lis net.Listener) {
	s := &adminHTTP{lis: lis}
	s.srv = &http.Server{
		Handler: a.handler(),
		// bounds for clients that are slow on purpose
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    32 << 10,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelDebug),
	}
	a.servers = append(a.servers, s)
	go func() {
		if err := s.srv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) && !s.stopped.Load() {
			slog.Error("Admin endpoint stopped", "error", err)
		}
	}()
}

func (a *adminServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !a.mgr.ready() {
			http.Error(w, "not all listeners are up", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{MaxRequestsInFlight: 4, Timeout: 10 * time.Second}))
	return mux
}
