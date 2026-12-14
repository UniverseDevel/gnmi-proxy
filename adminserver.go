package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"sigs.k8s.io/yaml"
)

const maxPush = 1 << 20 // bytes

// adminServer serves /healthz, /readyz and /metrics to anyone, and the
// config API only to authenticated callers over TLS or the Unix socket.
type adminServer struct {
	store *store
	mgr   *manager
	write bool // -admin-write

	mu      sync.Mutex
	running string // JSON of the AdminConfig the servers were started with
	servers []*http.Server

	fails   sync.Map // remote host -> *failures
	pending *pendingConfirm
	pushMu  sync.Mutex
}

type failures struct {
	mu    sync.Mutex
	count int
	since time.Time
}

type pendingConfirm struct {
	gen   int
	prev  []byte
	timer *time.Timer
}

type transportKey struct{}

// reconcile (re)starts the admin listeners when the admin section changed.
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
	for _, s := range a.servers {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.Shutdown(ctx)
		cancel()
	}
	a.servers = nil
	a.running = key
	if c.admin == nil {
		return
	}
	ad := c.admin
	if ad.Listen != "" {
		lis, err := net.Listen("tcp", ad.Listen)
		if err != nil {
			slog.Error("Admin endpoint not started", "listen", ad.Listen, "error", err)
		} else {
			kind := "plain"
			if ad.cert != nil {
				kind = "tls"
				// read per handshake, so renewed certificate and CA files
				// (reloaded with the config) apply to new connections
				base := &tls.Config{MinVersion: tls.VersionTLS12}
				base.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
					cur := a.store.current().admin
					if cur == nil || cur.cert == nil {
						cur = ad
					}
					cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{*cur.cert}}
					if cur.clientCAs != nil {
						cfg.ClientCAs, cfg.ClientAuth = cur.clientCAs, tls.VerifyClientCertIfGiven
					}
					return cfg, nil
				}
				lis = tls.NewListener(lis, base)
			}
			a.start(lis, kind)
			slog.Info("Admin endpoint", "listen", lis.Addr().String(), "transport", kind, "configAPI", kind == "tls" && ad.authConfigured(), "write", a.write)
		}
	}
	if ad.Socket != "" {
		_ = os.Remove(ad.Socket)
		lis, err := net.Listen("unix", ad.Socket)
		if err != nil {
			slog.Error("Admin socket not started", "socket", ad.Socket, "error", err)
		} else {
			_ = os.Chmod(ad.Socket, 0o600)
			a.start(lis, "socket")
			slog.Info("Admin endpoint", "socket", ad.Socket, "configAPI", ad.authConfigured(), "write", a.write)
		}
	}
}

func (a *adminServer) start(lis net.Listener, kind string) {
	srv := &http.Server{
		Handler:           a.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext: func(net.Listener) context.Context {
			return context.WithValue(context.Background(), transportKey{}, kind)
		},
	}
	a.servers = append(a.servers, srv)
	go func() {
		if err := srv.Serve(lis); err != nil && !errors.Is(err, http.ErrServerClosed) {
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
	mux.Handle("GET /metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))
	mux.HandleFunc("GET /config", a.auth("read", a.getConfig))
	mux.HandleFunc("GET /status", a.auth("read", a.getStatus))
	mux.HandleFunc("GET /config/history", a.auth("read", a.getHistory))
	mux.HandleFunc("POST /config/check", a.auth("check", a.checkConfig))
	mux.HandleFunc("PUT /config", a.auth("write", a.putConfig))
	mux.HandleFunc("POST /config/confirm", a.auth("write", a.confirm))
	mux.HandleFunc("POST /config/rollback", a.auth("write", a.rollback))
	mux.HandleFunc("POST /reload", a.auth("write", func(w http.ResponseWriter, r *http.Request, who string) {
		a.store.reload(true, "api")
		gen, _, lastErr := a.store.status()
		writeJSON(w, http.StatusOK, map[string]any{"ok": lastErr == "", "generation": gen, "error": lastErr})
	}))
	return mux
}

type apiHandler func(w http.ResponseWriter, r *http.Request, who string)

// auth checks transport, identity and scope, then calls h. It logs every
// config API call with the caller's identity (never the token).
func (a *adminServer) auth(scope string, h apiHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ad := a.store.current().admin
		kind, _ := r.Context().Value(transportKey{}).(string)
		remote := remoteHost(r)
		deny := func(code int, msg string) {
			slog.Warn("Admin API call refused", "remote", remote, "method", r.Method, "path", r.URL.Path, "status", code, "reason", msg)
			writeJSON(w, code, map[string]any{"ok": false, "error": msg})
		}
		if !ad.authConfigured() {
			deny(http.StatusNotFound, "the config API needs admin.tokenFile or admin.clientCA with clientScopes")
			return
		}
		if kind != "tls" && kind != "socket" {
			deny(http.StatusForbidden, "the config API needs TLS (admin.tls) or the Unix socket (admin.socket)")
			return
		}
		if a.blocked(remote) {
			deny(http.StatusTooManyRequests, "too many failed logins; wait a minute")
			return
		}
		who, scopes := "", map[string]bool(nil)
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
			cn := r.TLS.VerifiedChains[0][0].Subject.CommonName
			if s, ok := ad.certScopes[cn]; ok {
				who, scopes = "cert:"+cn, s
			}
		}
		if scopes == nil {
			if tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok && tok != "" {
				if name, s := ad.tokenScopes(tok); s != nil {
					who, scopes = "token:"+name, s
				}
			}
		}
		if scopes == nil {
			a.failed(remote)
			w.Header().Set("WWW-Authenticate", `Bearer realm="gnmi-proxy"`)
			deny(http.StatusUnauthorized, "authentication required: a client certificate or a bearer token")
			return
		}
		if !scopes[scope] {
			deny(http.StatusForbidden, fmt.Sprintf("%s lacks the %s scope", who, scope))
			return
		}
		if scope == "write" && !a.write {
			deny(http.StatusForbidden, "writing is off; start gnmi-proxy with -admin-write to allow it")
			return
		}
		slog.Info("Admin API call", "who", who, "remote", remote, "method", r.Method, "path", r.URL.Path)
		h(w, r, who)
	}
}

func remoteHost(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	if r.RemoteAddr == "" || r.RemoteAddr == "@" {
		return "socket"
	}
	return r.RemoteAddr
}

// blocked: after 5 failed logins within a minute a host waits a minute.
func (a *adminServer) blocked(host string) bool {
	v, ok := a.fails.Load(host)
	if !ok {
		return false
	}
	f := v.(*failures)
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.since) > time.Minute {
		f.count, f.since = 0, time.Now()
	}
	return f.count >= 5
}

func (a *adminServer) failed(host string) {
	v, _ := a.fails.LoadOrStore(host, &failures{since: time.Now()})
	f := v.(*failures)
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.since) > time.Minute {
		f.count, f.since = 0, time.Now()
	}
	f.count++
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (a *adminServer) getConfig(w http.ResponseWriter, r *http.Request, _ string) {
	c := a.store.current()
	w.Header().Set("ETag", `"`+c.hash+`"`)
	if r.URL.Query().Get("format") == "json" {
		j, err := yaml.YAMLToJSON(c.raw)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(j)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(c.raw)
}

func (a *adminServer) getStatus(w http.ResponseWriter, _ *http.Request, _ string) {
	c := a.store.current()
	gen, at, lastErr := a.store.status()
	var targets []map[string]any
	procs := a.mgr.proxiesSnapshot()
	for _, name := range sortedKeys(c.targets) {
		t := c.targets[name]
		entry := map[string]any{"name": name, "listen": t.Listen, "upstream": t.Upstream, "profile": t.Profile, "hosts": t.Hosts}
		if addr, ok := a.mgr.addrOf(name); ok {
			entry["address"] = addr
		}
		if p, ok := procs[name]; ok {
			entry["upstreamState"] = p.up.Load().conn.GetState().String()
		}
		targets = append(targets, entry)
	}
	a.pushMu.Lock()
	pending := a.pending != nil
	a.pushMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"version": version, "generation": gen, "loadedAt": at, "file": a.store.path, "hash": c.hash,
		"lastError": lastErr, "write": a.write, "pendingConfirm": pending, "targets": targets,
	})
}

func (a *adminServer) getHistory(w http.ResponseWriter, _ *http.Request, _ string) {
	writeJSON(w, http.StatusOK, map[string]any{"history": a.store.historyList()})
}

// candidate reads a pushed body and compiles it as the config file.
func (a *adminServer) candidate(w http.ResponseWriter, r *http.Request) ([]byte, *compiled, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPush))
	if err != nil {
		writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"ok": false, "error": fmt.Sprintf("body over %d bytes or unreadable", maxPush)})
		return nil, nil, false
	}
	c, err := loadBytes(body, a.store.path, a.store.current())
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
		return nil, nil, false
	}
	return body, c, true
}

func (a *adminServer) checkConfig(w http.ResponseWriter, r *http.Request, _ string) {
	_, c, ok := a.candidate(w, r)
	if !ok {
		return
	}
	cur := a.store.current()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "changes": diffConfigs(cur.cfg, c.cfg), "refusedForPush": pushRefusals(cur, c),
		"summary": fmt.Sprintf("%d targets, %d profiles, schema: %s", len(c.targets), len(c.cfg.Profiles), c.schema.summary()),
	})
}

func (a *adminServer) putConfig(w http.ResponseWriter, r *http.Request, who string) {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	if a.pending != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "a push waits for confirmation; POST /config/confirm or wait for it to revert"})
		return
	}
	match := strings.Trim(r.Header.Get("If-Match"), `"`)
	if match == "" {
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"ok": false, "error": "If-Match with the ETag from GET /config is required"})
		return
	}
	cur := a.store.current()
	if match != cur.hash {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"ok": false, "error": "the config changed since you read it; GET /config again"})
		return
	}
	var confirm time.Duration
	if q := r.URL.Query().Get("confirm"); q != "" {
		d, err := time.ParseDuration(q)
		if err != nil || d < 5*time.Second || d > time.Hour {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "confirm: a duration from 5s to 1h"})
			return
		}
		confirm = d
	}
	raw, c, ok := a.candidate(w, r)
	if !ok {
		return
	}
	a.apply(w, raw, c, "api:"+who, confirm)
}

// apply checks the push limits, writes and applies; with confirm it reverts
// unless confirmed in time. pushMu is held.
func (a *adminServer) apply(w http.ResponseWriter, raw []byte, c *compiled, source string, confirm time.Duration) {
	cur := a.store.current()
	if refusals := pushRefusals(cur, c); len(refusals) > 0 {
		slog.Warn("Config push refused", "source", source, "reasons", refusals)
		writeJSON(w, http.StatusForbidden, map[string]any{"ok": false, "error": "push refused", "reasons": refusals})
		return
	}
	prev := cur.raw
	changes, err := a.store.push(raw, c, source)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, os.ErrPermission) || isReadOnly(err) {
			code = http.StatusConflict
		}
		writeJSON(w, code, map[string]any{"ok": false, "error": "config file not written (read-only? in Kubernetes change the ConfigMap): " + err.Error()})
		return
	}
	gen, _, _ := a.store.status()
	resp := map[string]any{"ok": true, "generation": gen, "changes": changes}
	if confirm > 0 {
		p := &pendingConfirm{gen: gen, prev: prev}
		p.timer = time.AfterFunc(confirm, func() { a.revert(p) })
		a.pending = p
		resp["confirmBy"] = time.Now().Add(confirm)
	}
	writeJSON(w, http.StatusOK, resp)
}

func isReadOnly(err error) bool {
	return strings.Contains(strings.ToLower(err.Error()), "read-only")
}

func (a *adminServer) revert(p *pendingConfirm) {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	if a.pending != p {
		return
	}
	a.pending = nil
	c, err := loadBytes(p.prev, a.store.path, a.store.current())
	if err == nil {
		_, err = a.store.push(p.prev, c, "api:confirm-timeout")
	}
	if err != nil {
		slog.Error("Unconfirmed push not reverted", "generation", p.gen, "error", err)
		return
	}
	slog.Warn("Push not confirmed in time; reverted", "generation", p.gen)
}

func (a *adminServer) confirm(w http.ResponseWriter, _ *http.Request, who string) {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	if a.pending == nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "nothing waits for confirmation"})
		return
	}
	a.pending.timer.Stop()
	slog.Info("Push confirmed", "who", who, "generation", a.pending.gen)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "generation": a.pending.gen})
	a.pending = nil
}

func (a *adminServer) rollback(w http.ResponseWriter, r *http.Request, who string) {
	a.pushMu.Lock()
	defer a.pushMu.Unlock()
	if a.pending != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "a push waits for confirmation"})
		return
	}
	gen, err := strconv.Atoi(r.URL.Query().Get("to"))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "to=<generation> from GET /config/history"})
		return
	}
	raw, err := a.store.historyRaw(gen)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": fmt.Sprintf("generation %d is not in the history", gen)})
		return
	}
	c, err := loadBytes(raw, a.store.path, a.store.current())
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	a.apply(w, raw, c, fmt.Sprintf("api:%s:rollback-to-%d", who, gen), 0)
}
