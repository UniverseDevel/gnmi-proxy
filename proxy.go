package main

import (
	"context"
	"io"
	"log/slog"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// proxy serves gNMI for one target and forwards to its device.
type proxy struct {
	gnmipb.UnimplementedGNMIServer
	name  string
	store *store
	up    atomic.Pointer[upstream]
	hopID string // this target's id in the loop guard

	last atomic.Pointer[cTarget] // used if the target disappears from a reloaded config

	gets    chan struct{} // Gets at once for this target
	streams atomic.Int64  // open Subscribe streams
	gauge   prometheus.Gauge
}

// upstream is a connection to the device; it is swapped when the target's
// upstream changes.
type upstream struct {
	key  string
	addr string
	conn *grpc.ClientConn
	cli  gnmipb.GNMIClient
}

func upstreamKey(t *cTarget) string { return t.Upstream + "|" + t.dial.key }

func dial(t *cTarget) (*upstream, error) {
	creds := insecure.NewCredentials()
	if t.dial.tls != nil {
		creds = credentials.NewTLS(t.dial.tls.Clone())
	}
	opts := []grpc.DialOption{grpc.WithTransportCredentials(creds), grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxDeviceMsg))}
	if t.dial.authority != "" {
		opts = append(opts, grpc.WithAuthority(t.dial.authority))
	}
	addr := t.Upstream
	if j := t.dial.via; j != nil {
		// the jump resolves the name on its side
		addr = "passthrough:///" + t.Upstream
		opts = append(opts, grpc.WithContextDialer(func(ctx context.Context, a string) (net.Conn, error) {
			return j.DialContext(ctx, "tcp", a)
		}))
	}
	conn, err := grpc.NewClient(addr, opts...)
	if err != nil {
		return nil, err
	}
	return &upstream{key: upstreamKey(t), addr: t.Upstream, conn: conn, cli: gnmipb.NewGNMIClient(conn)}, nil
}

func newProxy(name string, s *store, t *cTarget) (*proxy, error) {
	u, err := dial(t)
	if err != nil {
		return nil, err
	}
	p := &proxy{name: name, store: s, hopID: newHopID(), gets: make(chan struct{}, getsPerTarget), gauge: mStreams.WithLabelValues(name)}
	p.last.Store(t)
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
		defer logPanic("close upstream")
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

// target is the target's current config; no lock (it runs per message).
func (p *proxy) target() *cTarget {
	if t := p.store.target(p.name); t != nil {
		if p.last.Load() != t {
			p.last.Store(t)
		}
		return t
	}
	return p.last.Load()
}

// outCtx forwards the caller's metadata (username, password) to the device
// and adds this proxy to the hops (refusing loops).
func outCtx(ctx context.Context, hopID string) (context.Context, error) {
	in, _ := metadata.FromIncomingContext(ctx)
	via, err := hopsOut(in, hopID)
	if err != nil {
		return nil, err
	}
	out := metadata.MD{}
	for k, v := range in {
		if strings.HasPrefix(k, ":") || strings.HasPrefix(k, "grpc-") || k == "content-type" || k == "user-agent" || k == viaKey {
			continue
		}
		out[k] = v
	}
	out.Set(viaKey, via)
	return metadata.NewOutgoingContext(ctx, out), nil
}

// count records a finished call in the metrics.
func (p *proxy) count(method string, err error) {
	counterOf(mRPCs, p.name, method, status.Code(err).String()).Inc()
}

func (p *proxy) Capabilities(ctx context.Context, req *gnmipb.CapabilityRequest) (res *gnmipb.CapabilityResponse, err error) {
	defer func() { p.count("Capabilities", err) }()
	ctx, cancel := withCallTimeout(ctx)
	defer cancel()
	octx, err := outCtx(ctx, p.hopID)
	if err != nil {
		return nil, err
	}
	res, err = p.client().Capabilities(octx, req)
	return res, p.target().deviceErr(err)
}

// errorRule returns the status of the first error rule matching one of the
// paths for op, if any. show(i) is the i-th path for the log.
func errorRule(t *cTarget, op string, paths []string, show func(int) string) error {
	for _, r := range t.rules {
		if r.Error == nil {
			continue
		}
		for i, ps := range paths {
			if r.matches(ps, op) {
				// a client can send these as often as it likes: debug only,
				// the rule hits metric counts them
				if debugOn() {
					slog.Debug("Rule returned an error", "target", t.Name, "rule", r.Name, "op", op, "path", show(i))
				}
				counterOf(mRuleHits, t.Name, r.Name, "error").Inc()
				return status.Error(r.code, r.Error.Message)
			}
		}
	}
	return nil
}

func (p *proxy) Get(ctx context.Context, req *gnmipb.GetRequest) (res *gnmipb.GetResponse, err error) {
	defer func() { p.count("Get", err) }()
	t := p.target()
	if usesElement(append([]*gnmipb.Path{req.GetPrefix()}, req.GetPath()...)...) {
		return nil, errElement
	}
	if len(req.GetPath()) > maxGetPaths {
		return nil, status.Errorf(codes.InvalidArgument, "gnmi-proxy: %d paths in one Get, at most %d", len(req.GetPath()), maxGetPaths)
	}
	if err := t.checkRequest(req.GetEncoding(), req.GetPrefix(), req.GetPath()); err != nil {
		return nil, err
	}
	// a Get with only a prefix asks for the prefix: rules see it as one
	// empty path below it, but none is sent to the device
	rp, noPaths := req.GetPath(), len(req.GetPath()) == 0
	if noPaths {
		rp = []*gnmipb.Path{{}}
	}
	paths := make([]string, len(rp))
	for i, pa := range rp {
		paths[i] = pathString(req.GetPrefix(), pa)
	}
	// masked paths for logs, only built when something is logged
	show := func(i int) string { return t.showPath(req.GetPrefix(), rp[i]) }
	if err := errorRule(t, "get", paths, show); err != nil {
		return nil, err
	}
	ctx, cancel := withCallTimeout(ctx)
	defer cancel()
	release, err := acquire(ctx, p.gets, getSlots)
	if err != nil {
		return nil, err
	}
	defer release()
	masks := newMaskState() // entries keep their numbers across the reply

	notifs := make([]*gnmipb.Notification, len(paths))
	// a path naming a converted copy (conversion "as") is asked for as
	// the original leaf; only the copy goes back
	ask := make([]*gnmipb.Path, len(paths))
	asked := make([]string, len(paths)) // what is asked for, as a path string
	sibling := make([]string, len(paths))
	var fwd []int
	for i, ps := range paths {
		ask[i], asked[i] = rp[i], ps
		if name, orig, ok := t.siblingRequest(req.GetPrefix(), rp[i]); ok {
			ask[i], sibling[i] = orig, name
			asked[i] = pathString(req.GetPrefix(), orig)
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
		b, ok := t.responds[resp]
		if !ok {
			if b, err = resp.render(t); err != nil {
				return nil, status.Error(codes.Internal, err.Error())
			}
		}
		if debugOn() {
			slog.Debug("Answered from rule", "target", t.Name, "rule", resp.Name, "path", show(i))
		}
		counterOf(mRuleHits, t.Name, resp.Name, "respond").Inc()
		notifs[i] = t.convertNotificationState(&gnmipb.Notification{
			Timestamp: time.Now().UnixNano(),
			Prefix:    req.GetPrefix(),
			Update:    []*gnmipb.Update{{Path: rp[i], Val: jsonValue(req.GetEncoding(), b)}},
		}, masks)
	}
	if len(fwd) == 0 {
		return &gnmipb.GetResponse{Notification: notifs}, nil
	}

	up := &gnmipb.GetRequest{
		Prefix:    withTarget(t.toDevice.path(req.GetPrefix()), t.dial.target),
		Type:      req.GetType(),
		Encoding:  req.GetEncoding(),
		UseModels: req.GetUseModels(),
		Extension: req.GetExtension(),
	}
	for _, i := range fwd {
		if !noPaths {
			up.Path = append(up.Path, t.toDevice.path(ask[i]))
		}
	}
	octx, err := outCtx(ctx, p.hopID)
	if err != nil {
		return nil, err
	}
	res, err = p.client().Get(octx, up)
	if err != nil {
		if debugOn() {
			slog.Debug("Device returned an error", "target", t.Name, "paths", len(fwd), "code", status.Code(err))
		}
		return nil, t.deviceErr(err)
	}
	// the reply is decoded to mask, filter and convert it: bound the bytes
	// being worked on across all calls
	give, err := replyBudget.take(ctx, int64(proto.Size(res)))
	if err != nil {
		return nil, err
	}
	defer give()
	for _, n := range res.GetNotification() {
		restoreTarget(n.GetPrefix(), t.dial.target, req.GetPrefix().GetTarget())
	}
	// finish runs the filters and conversions of the asked paths owning n
	// (already renamed for the client)
	finish := func(n *gnmipb.Notification, owners []int) *gnmipb.Notification {
		n = p.filter(t, n, paths, owners, show)
		n = t.convertNotificationState(n, masks)
		if len(owners) == 1 && sibling[owners[0]] != "" {
			n = keepLeaf(n, sibling[owners[0]])
		}
		return n
	}
	cns := make([]*gnmipb.Notification, len(res.GetNotification()))
	for j, n := range res.GetNotification() {
		cns[j] = t.toClient.notification(n)
	}
	// one path asked (the usual case): everything belongs to it
	if len(fwd) == 1 {
		for j, cn := range cns {
			cns[j] = finish(cn, fwd)
		}
		if len(cns) == 1 && len(paths) == 1 {
			return &gnmipb.GetResponse{Notification: cns}, nil
		}
		var out []*gnmipb.Notification
		for _, n := range notifs {
			if n != nil {
				out = append(out, n)
			}
		}
		return &gnmipb.GetResponse{Notification: append(out, cns...)}, nil
	}
	fulls := make([][]string, len(cns)) // each update's path, rendered once
	for j, cn := range cns {
		for _, u := range cn.GetUpdate() {
			fulls[j] = append(fulls[j], pathString(cn.GetPrefix(), u.GetPath()))
		}
	}
	// one notification per path, in order (the usual reply): map by index;
	// anything else is mapped by what each notification holds
	if len(cns) == len(fwd) && len(fwd) > 0 {
		inOrder := true
		for j := range cns {
			if len(fulls[j]) > 0 && !under(fulls[j], asked[fwd[j]]) {
				inOrder = false
				break
			}
		}
		if inOrder {
			for j, cn := range cns {
				notifs[fwd[j]] = finish(cn, []int{fwd[j]})
			}
			return &gnmipb.GetResponse{Notification: notifs}, nil
		}
	}
	// a device may send more (or fewer) notifications than paths: each one
	// goes to the asked paths its updates lie under; one that fits none
	// gets the filters of all of them (they act only where they match)
	var out []*gnmipb.Notification
	for _, n := range notifs {
		if n != nil {
			out = append(out, n)
		}
	}
	idx := newPathIndex(fwd, asked)
	for j, cn := range cns {
		owners := idx.owners(fulls[j])
		if len(owners) == 0 {
			owners = fwd
		}
		out = append(out, finish(cn, owners))
	}
	return &gnmipb.GetResponse{Notification: out}, nil
}

// pathIndex finds, for the update paths of a notification, the asked paths
// they lie at, below or above, by looking up prefixes instead of comparing
// every pair.
type pathIndex struct {
	at    map[string][]int // asked path -> its indexes
	above map[string][]int // a prefix of an asked path -> its indexes
	other []int            // asked paths ending in a separator: compared one by one
	asked []string
}

func newPathIndex(fwd []int, asked []string) *pathIndex {
	x := &pathIndex{at: map[string][]int{}, above: map[string][]int{}, asked: asked}
	for _, i := range fwd {
		a := asked[i]
		if a == "" || strings.HasSuffix(a, ":") || strings.HasSuffix(a, "/") {
			x.other = append(x.other, i)
			continue
		}
		x.at[a] = append(x.at[a], i)
		cuts(a, func(pre string) { x.above[pre] = append(x.above[pre], i) })
	}
	return x
}

// cuts calls f with s and each of its prefixes that end before a "/" or "[".
func cuts(s string, f func(string)) {
	for i := 1; i < len(s); i++ {
		if s[i] == '/' || s[i] == '[' {
			f(s[:i])
		}
	}
	f(s)
}

// owners lists the asked paths that the update paths fulls lie at, below or
// above, in ascending order.
func (x *pathIndex) owners(fulls []string) []int {
	seen := map[int]bool{}
	for _, full := range fulls {
		// the update at or below an asked path
		cuts(full, func(pre string) {
			for _, i := range x.at[pre] {
				if pathHasPrefix(full, x.asked[i]) {
					seen[i] = true
				}
			}
		})
		// an asked path below the update (the device answered with a parent);
		// a root update ("" or "origin:") is above everything
		if full == "" || strings.HasSuffix(full, ":") {
			for a, is := range x.at {
				if pathHasPrefix(a, full) {
					for _, i := range is {
						seen[i] = true
					}
				}
			}
			continue
		}
		for _, i := range x.above[full] {
			if pathHasPrefix(x.asked[i], full) {
				seen[i] = true
			}
		}
	}
	for _, i := range x.other {
		if under(fulls, x.asked[i]) {
			seen[i] = true
		}
	}
	out := make([]int, 0, len(seen))
	for i := range seen {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

// under reports whether one of the update paths fulls lies at or below the
// path at, or above it.
func under(fulls []string, at string) bool {
	for _, full := range fulls {
		if pathHasPrefix(full, at) || pathHasPrefix(at, full) {
			return true
		}
	}
	return false
}

// filter applies to n each filter rule that matches one of the asked paths
// owners (paths[i]), once.
func (p *proxy) filter(t *cTarget, n *gnmipb.Notification, paths []string, owners []int, show func(int) string) *gnmipb.Notification {
	for _, r := range t.rules {
		if r.drop == nil {
			continue
		}
		i := -1
		for _, o := range owners {
			if r.matches(paths[o], "get") {
				i = o
				break
			}
		}
		if i < 0 {
			continue
		}
		var ups []*gnmipb.Update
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
				if debugOn() {
					slog.Debug("Filtered reply", "target", t.Name, "rule", r.Name, "path", show(i))
				}
				counterOf(mRuleHits, t.Name, r.Name, "filter").Inc()
				if ups == nil {
					ups = append([]*gnmipb.Update{}, n.GetUpdate()...)
				}
				ups[k] = &gnmipb.Update{Path: u.GetPath(), Val: withJSON(u.GetVal(), out), Duplicates: u.GetDuplicates()}
			}
		}
		if ups != nil {
			n = shallowNotif(n)
			n.Update = ups
		}
	}
	return n
}

func (p *proxy) Set(ctx context.Context, req *gnmipb.SetRequest) (res *gnmipb.SetResponse, err error) {
	defer func() { p.count("Set", err) }()
	t := p.target()
	pre := req.GetPrefix()
	var paths []string
	var all []*gnmipb.Path
	for _, d := range req.GetDelete() {
		all = append(all, d)
	}
	for _, u := range append(append(append([]*gnmipb.Update{}, req.GetReplace()...), req.GetUpdate()...), req.GetUnionReplace()...) {
		all = append(all, u.GetPath())
	}
	if usesElement(append([]*gnmipb.Path{pre}, all...)...) {
		return nil, errElement
	}
	if len(all) > maxSetPaths {
		return nil, status.Errorf(codes.InvalidArgument, "gnmi-proxy: %d paths in one Set, at most %d", len(all), maxSetPaths)
	}
	for _, pa := range all {
		paths = append(paths, pathString(pre, pa))
	}
	show := func(i int) string { return t.showPath(pre, all[i]) }
	if err := errorRule(t, "set", paths, show); err != nil {
		return nil, err
	}
	ctx, cancel := withCallTimeout(ctx)
	defer cancel()
	release, err := acquire(ctx, setSlots)
	if err != nil {
		return nil, err
	}
	defer release()
	up := &gnmipb.SetRequest{Prefix: withTarget(t.toDevice.path(pre), t.dial.target), Extension: req.GetExtension()}
	for _, d := range req.GetDelete() {
		if err := t.sens.checkKeys(pre, d); err != nil {
			return nil, err
		}
		up.Delete = append(up.Delete, t.toDevice.path(t.reverseDelete(pre, d)))
	}
	// masked values a client read back never reach the device; updates
	// left out whole still get a result, so results match the request
	var leftOut []*gnmipb.UpdateResult
	guard := func(us []*gnmipb.Update, replace bool) ([]*gnmipb.Update, error) {
		var out []*gnmipb.Update
		for _, u := range us {
			g, err := t.guardSet(pre, u, replace)
			if err != nil {
				return nil, err
			}
			if g != nil {
				out = append(out, t.toDevice.update(t.reverseUpdate(pre, g)))
			} else {
				leftOut = append(leftOut, &gnmipb.UpdateResult{Path: u.GetPath(), Op: gnmipb.UpdateResult_UPDATE})
			}
		}
		return out, nil
	}
	if up.Replace, err = guard(req.GetReplace(), true); err != nil {
		return nil, err
	}
	if up.Update, err = guard(req.GetUpdate(), false); err != nil {
		return nil, err
	}
	if up.UnionReplace, err = guard(req.GetUnionReplace(), true); err != nil {
		return nil, err
	}
	// only when masking emptied it: an empty Set (a commit confirm or
	// cancel through an extension) goes to the device
	if len(all) > 0 && len(up.Delete)+len(up.Replace)+len(up.Update)+len(up.UnionReplace) == 0 {
		slog.Debug("Set left nothing to send after masked values were left out", "target", t.Name)
		return &gnmipb.SetResponse{Prefix: pre, Timestamp: time.Now().UnixNano(), Response: leftOut}, nil
	}
	if debugOn() {
		shown := make([]string, len(all))
		for i := range all {
			shown[i] = show(i)
		}
		slog.Debug("Forwarding Set", "target", t.Name, "paths", shown)
	}
	octx, err := outCtx(ctx, p.hopID)
	if err != nil {
		return nil, err
	}
	res, err = p.client().Set(octx, up)
	if err != nil {
		return nil, t.deviceErr(err)
	}
	restoreTarget(res.GetPrefix(), t.dial.target, pre.GetTarget())
	res.Prefix = t.toClient.path(res.GetPrefix())
	res.Message = t.deviceErrField(res.GetMessage()) //nolint:staticcheck // the deprecated field may carry text
	for _, r := range res.GetResponse() {
		r.Path = t.toClient.path(r.GetPath())
		r.Message = t.deviceErrField(r.GetMessage()) //nolint:staticcheck
	}
	res.Response = append(res.Response, leftOut...)
	return res, nil
}

func (p *proxy) Subscribe(stream gnmipb.GNMI_SubscribeServer) error {
	return p.subscribe(stream, nil)
}

// subscribe proxies a Subscribe stream; first, if set, is the first request,
// already read by the router.
func (p *proxy) subscribe(stream gnmipb.GNMI_SubscribeServer, first *gnmipb.SubscribeRequest) (err error) {
	defer func() { p.count("Subscribe", err) }()
	if p.streams.Add(1) > maxStreams {
		p.streams.Add(-1)
		return status.Errorf(codes.ResourceExhausted, "gnmi-proxy: target %s has %d Subscribe streams open already", p.name, maxStreams)
	}
	defer p.streams.Add(-1)
	p.gauge.Inc()
	defer p.gauge.Dec()
	ctx, cancel := context.WithCancel(stream.Context())
	defer cancel()
	octx, err := outCtx(ctx, p.hopID)
	if err != nil {
		return err
	}
	up, err := p.client().Subscribe(octx)
	if err != nil {
		return p.target().deviceErr(err)
	}
	// original leaves asked for only through their converted copy: their
	// own updates are not sent to the client
	var mu sync.Mutex
	hide := map[string]bool{}
	clientTarget := "" // the gNMI target the client subscribed with

	errc := make(chan error, 2)
	masks := newMaskState() // masked entries keep their numbers for the stream
	// a panic in either direction ends this stream with Internal, not the proxy
	guard := func() {
		if v := recover(); v != nil {
			errc <- panicked("Subscribe", v)
		}
	}
	go func() {
		defer guard()
		for {
			req, err := first, error(nil)
			first = nil
			if req == nil {
				req, err = stream.Recv()
			}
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
				ps := []*gnmipb.Path{l.GetPrefix()}
				for _, s := range l.GetSubscription() {
					ps = append(ps, s.GetPath())
				}
				if usesElement(ps...) {
					errc <- errElement
					return
				}
				// fields this proxy doesn't know (aliases of older gNMI
				// versions, say) would reach the device unchecked
				if hasUnknown(req) || hasUnknown(l) {
					errc <- status.Error(codes.InvalidArgument, "gnmi-proxy: the request has fields this proxy doesn't know (aliases?)")
					return
				}
				if len(l.GetSubscription()) > maxSubs {
					errc <- status.Errorf(codes.InvalidArgument, "gnmi-proxy: %d subscriptions in one request, at most %d", len(l.GetSubscription()), maxSubs)
					return
				}
				subs := make([]*gnmipb.Path, 0, len(l.GetSubscription()))
				for _, s := range l.GetSubscription() {
					subs = append(subs, s.GetPath())
				}
				if err := t.checkRequest(l.GetEncoding(), l.GetPrefix(), subs); err != nil {
					errc <- err
					return
				}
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
				mu.Lock()
				clientTarget = l.GetPrefix().GetTarget()
				mu.Unlock()
				l.Prefix = withTarget(l.GetPrefix(), t.dial.target)
				if len(t.toDevice) > 0 {
					l.Prefix = t.toDevice.path(l.GetPrefix())
					for _, s := range l.GetSubscription() {
						s.Path = t.toDevice.path(s.GetPath())
					}
				}
			} else if hasUnknown(req) {
				errc <- status.Error(codes.InvalidArgument, "gnmi-proxy: the request has fields this proxy doesn't know (aliases?)")
				return
			}
			if err := up.Send(req); err != nil {
				if err != io.EOF { // io.EOF: the stream ended; Recv has the device's status
					errc <- p.target().deviceErr(err)
				}
				return
			}
		}
	}()
	go func() {
		defer guard()
		for {
			res, err := up.Recv()
			if err != nil {
				errc <- p.target().deviceErr(err)
				return
			}
			if hasUnknown(res) && p.target().sens != nil {
				continue // a kind of response this proxy doesn't know: it can't be masked
			}
			if e, ok := res.GetResponse().(*gnmipb.SubscribeResponse_Error); ok { //nolint:staticcheck // the deprecated error may carry text
				e.Error = p.target().deviceErrField(e.Error) //nolint:staticcheck
			}
			if n := res.GetUpdate(); n != nil {
				t := p.target()
				mu.Lock()
				restoreTarget(n.GetPrefix(), t.dial.target, clientTarget)
				mu.Unlock()
				n = t.convertNotificationState(t.toClient.notification(n), masks)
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

// hasUnknown reports whether m carries fields this proxy's gNMI version
// doesn't know (they would be passed on as they are).
func hasUnknown(m proto.Message) bool {
	return len(m.ProtoReflect().GetUnknown()) > 0
}
