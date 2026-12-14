package main

import (
	"sync/atomic"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"google.golang.org/grpc/connectivity"
)

// version is set at build time (-ldflags "-X main.version=v1.2.3").
var version = "dev"

// lazyCounter looks its series up on first use and keeps it, so hot paths
// skip the label lookup, and a config that is only checked (never used)
// creates no series.
type lazyCounter struct {
	vec    *prometheus.CounterVec
	labels []string
	c      atomic.Pointer[prometheus.Counter]
}

func newLazy(vec *prometheus.CounterVec, labels ...string) *lazyCounter {
	return &lazyCounter{vec: vec, labels: labels}
}

func (l *lazyCounter) Inc() {
	c := l.c.Load()
	if c == nil {
		x := l.vec.WithLabelValues(l.labels...)
		c = &x
		l.c.Store(c)
	}
	(*c).Inc()
}

var (
	registry = prometheus.NewRegistry()

	mRPCs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_rpcs_total", Help: "gNMI calls by target, method and gRPC code.",
	}, []string{"target", "method", "code"})
	mRuleHits = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_rule_hits_total", Help: "Rules that matched, by target, rule and action.",
	}, []string{"target", "rule", "action"})
	mConversions = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_conversions_total", Help: "Conversions by target, conversion and result (applied, skipped).",
	}, []string{"target", "conversion", "result"})
	mMasked = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_masked_total", Help: "Sensitive values masked, by target.",
	}, []string{"target"})
	mReloads = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_reloads_total", Help: "Config reloads by source (file, signal, api) and result (ok, failed).",
	}, []string{"source", "result"})
	mGeneration = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gnmi_proxy_config_generation", Help: "Generation of the running config; +1 per applied config.",
	})
	mLoaded = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "gnmi_proxy_config_loaded_timestamp_seconds", Help: "When the running config was applied.",
	})
	mStreams = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "gnmi_proxy_subscribe_streams", Help: "Open Subscribe streams by target.",
	}, []string{"target"})
	mJumpUp = prometheus.NewGaugeVec(prometheus.GaugeOpts{
		Name: "gnmi_proxy_jump_up", Help: "1 if the last dial through the jump worked (SSH: while connected), else 0.",
	}, []string{"jump"})
	mJumpDials = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_jump_dials_total", Help: "Connections opened through a jump, by result (ok, failed).",
	}, []string{"jump", "result"})
	mRouted = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "gnmi_proxy_routed_total", Help: "Calls on shared listeners by target and the name source used (target, authority, sni, default).",
	}, []string{"target", "source"})
)

// upstreamCollector reports each target's device connection state at
// scrape time (0 idle, 1 connecting, 2 ready, 3 transient failure, 4 shutdown).
type upstreamCollector struct{ m *manager }

var upstreamDesc = prometheus.NewDesc("gnmi_proxy_upstream_state",
	"Device connection state per target: 0 idle, 1 connecting, 2 ready, 3 transient failure, 4 shutdown.", []string{"target", "upstream"}, nil)

func (c upstreamCollector) Describe(ch chan<- *prometheus.Desc) { ch <- upstreamDesc }

func (c upstreamCollector) Collect(ch chan<- prometheus.Metric) {
	for name, p := range c.m.proxiesSnapshot() {
		u := p.up.Load()
		st := u.conn.GetState()
		ch <- prometheus.MustNewConstMetric(upstreamDesc, prometheus.GaugeValue, float64(stateNumber(st)), name, u.addr)
	}
}

func stateNumber(s connectivity.State) int {
	switch s {
	case connectivity.Idle:
		return 0
	case connectivity.Connecting:
		return 1
	case connectivity.Ready:
		return 2
	case connectivity.TransientFailure:
		return 3
	}
	return 4
}

func registerMetrics(m *manager) {
	build := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: "gnmi_proxy_build_info", Help: "Version of gnmi-proxy."}, []string{"version"})
	build.WithLabelValues(version).Set(1)
	registry.MustRegister(mRPCs, mRuleHits, mConversions, mMasked, mReloads, mGeneration, mLoaded, mStreams, mRouted, mJumpUp, mJumpDials, build,
		upstreamCollector{m}, collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
}
