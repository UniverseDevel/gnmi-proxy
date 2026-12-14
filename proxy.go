package main

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// proxy serves gNMI for one target and forwards to its device.
type proxy struct {
	gnmipb.UnimplementedGNMIServer
	name  string
	store *store
	up    atomic.Pointer[upstream]

	mu   sync.Mutex
	last *cTarget // used if the target disappears from a reloaded config
}

// upstream is a connection to the device; it is swapped when the target's
// upstream changes.
type upstream struct {
	key  string
	conn *grpc.ClientConn
	cli  gnmipb.GNMIClient
}

func upstreamKey(t *cTarget) string { return t.Upstream + "|" + t.UpstreamTLS }

func dial(t *cTarget) (*upstream, error) {
	creds := credentials.NewTLS(&tls.Config{InsecureSkipVerify: true}) //nolint:gosec // lab devices with self-signed certs
	if t.UpstreamTLS == "insecure" {
		creds = insecure.NewCredentials()
	}
	conn, err := grpc.NewClient(t.Upstream, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, err
	}
	return &upstream{key: upstreamKey(t), conn: conn, cli: gnmipb.NewGNMIClient(conn)}, nil
}

func newProxy(name string, s *store, t *cTarget) (*proxy, error) {
	u, err := dial(t)
	if err != nil {
		return nil, err
	}
	p := &proxy{name: name, store: s, last: t}
	p.up.Store(u)
	return p, nil
}

// setUpstream switches to t's upstream if it changed. New calls use the new
// connection at once; the old one is closed after drain, which ends the
// Subscribe streams still on it so clients resubscribe to the new device.
func (p *proxy) setUpstream(t *cTarget, drain time.Duration) error {
	if p.up.Load().key == upstreamKey(t) {
		return nil
	}
	nu, err := dial(t)
	if err != nil {
		return err
	}
	old := p.up.Swap(nu)
	slog.Info("Upstream switched", "target", t.Name, "upstream", t.Upstream, "drain", drain)
	go func() {
		time.Sleep(drain)
		_ = old.conn.Close()
	}()
	return nil
}

func (p *proxy) close() {
	if u := p.up.Load(); u != nil {
		_ = u.conn.Close()
	}
}

func (p *proxy) client() gnmipb.GNMIClient { return p.up.Load().cli }

func (p *proxy) target() *cTarget {
	p.mu.Lock()
	defer p.mu.Unlock()
	if t := p.store.target(p.name); t != nil {
		p.last = t
	}
	return p.last
}

// outCtx forwards the caller's metadata (username, password) to the device.
func outCtx(ctx context.Context) context.Context {
	in, _ := metadata.FromIncomingContext(ctx)
	out := metadata.MD{}
	for k, v := range in {
		if strings.HasPrefix(k, ":") || strings.HasPrefix(k, "grpc-") || k == "content-type" || k == "user-agent" {
			continue
		}
		out[k] = v
	}
	return metadata.NewOutgoingContext(ctx, out)
}

func (p *proxy) Capabilities(ctx context.Context, req *gnmipb.CapabilityRequest) (*gnmipb.CapabilityResponse, error) {
	return p.client().Capabilities(outCtx(ctx), req)
}

// errorRule returns the status of the first error rule matching one of the
// paths for op, if any.
func errorRule(t *cTarget, op string, paths []string) error {
	for _, r := range t.rules {
		if r.Error == nil {
			continue
		}
		for _, ps := range paths {
			if r.matches(ps, op) {
				slog.Info("Rule returned an error", "target", t.Name, "rule", r.Name, "op", op, "path", ps)
				return status.Error(r.code, r.Error.Message)
			}
		}
	}
	return nil
}

func (p *proxy) Get(ctx context.Context, req *gnmipb.GetRequest) (*gnmipb.GetResponse, error) {
	t := p.target()
	paths := make([]string, len(req.GetPath()))
	for i, pa := range req.GetPath() {
		paths[i] = pathString(req.GetPrefix(), pa)
	}
	if err := errorRule(t, "get", paths); err != nil {
		return nil, err
	}

	notifs := make([]*gnmipb.Notification, len(paths))
	// a path naming a converted copy (conversion "as") is asked for as
	// the original leaf; only the copy goes back
	ask := make([]*gnmipb.Path, len(paths))
	sibling := make([]string, len(paths))
	var fwd []int
	for i, ps := range paths {
		ask[i] = req.GetPath()[i]
		if name, orig, ok := t.siblingRequest(req.GetPrefix(), req.GetPath()[i]); ok {
			ask[i], sibling[i] = orig, name
		}
		var resp *cRule
		for _, r := range t.rules {
			if r.tmpl != nil && r.matches(ps, "get") {
				resp = r
				break
			}
		}
		if resp == nil {
			fwd = append(fwd, i)
			continue
		}
		b, err := resp.render(t)
		if err != nil {
			return nil, status.Error(codes.Internal, err.Error())
		}
		slog.Debug("Answered from rule", "target", t.Name, "rule", resp.Name, "path", ps)
		notifs[i] = t.convertNotification(&gnmipb.Notification{
			Timestamp: time.Now().UnixNano(),
			Prefix:    req.GetPrefix(),
			Update:    []*gnmipb.Update{{Path: req.GetPath()[i], Val: jsonValue(req.GetEncoding(), b)}},
		})
	}
	if len(fwd) == 0 {
		return &gnmipb.GetResponse{Notification: notifs}, nil
	}

	up := &gnmipb.GetRequest{
		Prefix:    t.toDevice.path(req.GetPrefix()),
		Type:      req.GetType(),
		Encoding:  req.GetEncoding(),
		UseModels: req.GetUseModels(),
		Extension: req.GetExtension(),
	}
	for _, i := range fwd {
		up.Path = append(up.Path, t.toDevice.path(ask[i]))
	}
	res, err := p.client().Get(outCtx(ctx), up)
	if err != nil {
		slog.Debug("Device returned an error", "target", t.Name, "paths", paths, "error", err)
		return nil, err
	}
	if len(res.GetNotification()) != len(fwd) {
		if len(fwd) == len(paths) {
			// odd device reply, but nothing of ours to merge: pass it on
			for i, n := range res.GetNotification() {
				res.Notification[i] = t.convertNotification(t.toClient.notification(n))
			}
			return res, nil
		}
		return nil, status.Errorf(codes.Internal, "gnmi-proxy: device sent %d notifications for %d paths", len(res.GetNotification()), len(fwd))
	}
	for j, n := range res.GetNotification() {
		i := fwd[j]
		n = t.toClient.notification(n)
		for _, r := range t.rules {
			if r.drop == nil || !r.matches(paths[i], "get") {
				continue
			}
			for k, u := range n.GetUpdate() {
				b, ok := jsonBytes(u.GetVal())
				if !ok {
					continue
				}
				out, changed, err := filterJSON(b, r.Filter.List, r.Filter.Field, r.drop)
				if err != nil {
					slog.Warn("Filter could not parse the reply", "target", t.Name, "rule", r.Name, "error", err)
					continue
				}
				if changed {
					slog.Debug("Filtered reply", "target", t.Name, "rule", r.Name, "path", paths[i])
					n.Update[k].Val = withJSON(u.GetVal(), out)
				}
			}
		}
		n = t.convertNotification(n)
		if sibling[i] != "" {
			n = keepLeaf(n, sibling[i])
		}
		notifs[i] = n
	}
	return &gnmipb.GetResponse{Notification: notifs}, nil
}

func (p *proxy) Set(ctx context.Context, req *gnmipb.SetRequest) (*gnmipb.SetResponse, error) {
	t := p.target()
	var paths []string
	for _, d := range req.GetDelete() {
		paths = append(paths, pathString(req.GetPrefix(), d))
	}
	for _, u := range append(append(append([]*gnmipb.Update{}, req.GetReplace()...), req.GetUpdate()...), req.GetUnionReplace()...) {
		paths = append(paths, pathString(req.GetPrefix(), u.GetPath()))
	}
	if err := errorRule(t, "set", paths); err != nil {
		return nil, err
	}
	pre := req.GetPrefix()
	up := &gnmipb.SetRequest{Prefix: t.toDevice.path(pre), Extension: req.GetExtension()}
	for _, d := range req.GetDelete() {
		up.Delete = append(up.Delete, t.toDevice.path(t.reverseDelete(pre, d)))
	}
	for _, u := range req.GetReplace() {
		up.Replace = append(up.Replace, t.toDevice.update(t.reverseUpdate(pre, u)))
	}
	for _, u := range req.GetUpdate() {
		up.Update = append(up.Update, t.toDevice.update(t.reverseUpdate(pre, u)))
	}
	for _, u := range req.GetUnionReplace() {
		up.UnionReplace = append(up.UnionReplace, t.toDevice.update(t.reverseUpdate(pre, u)))
	}
	slog.Debug("Forwarding Set", "target", t.Name, "paths", paths)
	res, err := p.client().Set(outCtx(ctx), up)
	if err != nil {
		return nil, err
	}
	res.Prefix = t.toClient.path(res.GetPrefix())
	for _, r := range res.GetResponse() {
		r.Path = t.toClient.path(r.GetPath())
	}
	return res, nil
}

func (p *proxy) Subscribe(stream gnmipb.GNMI_SubscribeServer) error {
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	up, err := p.client().Subscribe(outCtx(ctx))
	if err != nil {
		return err
	}
	// original leaves asked for only through their converted copy: their
	// own updates are not sent to the client
	var mu sync.Mutex
	hide := map[string]bool{}

	errc := make(chan error, 2)
	go func() {
		for {
			req, err := stream.Recv()
			if err == io.EOF {
				_ = up.CloseSend()
				return
			}
			if err != nil {
				errc <- err
				return
			}
			if l := req.GetSubscribe(); l != nil {
				t := p.target()
				asked := map[string]bool{}
				for _, s := range l.GetSubscription() {
					asked[pathString(l.GetPrefix(), s.GetPath())] = true
				}
				for _, s := range l.GetSubscription() {
					if _, orig, ok := t.siblingRequest(l.GetPrefix(), s.GetPath()); ok {
						if op := pathString(l.GetPrefix(), orig); !asked[op] {
							mu.Lock()
							hide[op] = true
							mu.Unlock()
						}
						s.Path = orig
					}
				}
				if len(t.toDevice) > 0 {
					l.Prefix = t.toDevice.path(l.GetPrefix())
					for _, s := range l.GetSubscription() {
						s.Path = t.toDevice.path(s.GetPath())
					}
				}
			}
			if err := up.Send(req); err != nil {
				errc <- err
				return
			}
		}
	}()
	go func() {
		for {
			res, err := up.Recv()
			if err != nil {
				errc <- err
				return
			}
			if n := res.GetUpdate(); n != nil {
				t := p.target()
				n = t.convertNotification(t.toClient.notification(n))
				mu.Lock()
				if len(hide) > 0 {
					n = dropLeaves(n, hide)
				}
				mu.Unlock()
				res.Response = &gnmipb.SubscribeResponse_Update{Update: n}
			}
			if err := stream.Send(res); err != nil {
				errc <- err
				return
			}
		}
	}()
	if err := <-errc; err != io.EOF {
		return err
	}
	return nil
}
