package main

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Limits on what clients can make the proxy hold at once. Anyone who reaches
// a port can call (logins are the device's), so every call that buffers or
// decodes data waits for a slot, and the waiting itself is bounded.
const (
	callTimeout     = 5 * time.Minute // longest Get, Set or Capabilities, whatever the client's deadline
	maxGetPaths     = 1000            // paths in one Get
	maxSetPaths     = 10000           // deletes and updates in one Set
	maxSubs         = 1000            // subscriptions in one Subscribe request
	maxStreams      = 1000            // Subscribe streams per target
	getsPerTarget   = 16              // Gets at once per target
	maxWaiting      = 256             // calls waiting for a slot, all targets
	replyBudgetSize = 512 << 20       // bytes of device replies being decoded at once
)

var (
	getSlots    = make(chan struct{}, 64) // Gets at once, all targets
	setSlots    = make(chan struct{}, 16) // Sets at once, all targets
	waiting     atomic.Int64
	replyBudget = newBudget(replyBudgetSize)
)

// withCallTimeout bounds a call to callTimeout: a stuck device, or a client
// asking for an hour, doesn't hold the call (and its memory) longer.
func withCallTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if d, ok := ctx.Deadline(); ok && time.Until(d) <= callTimeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, callTimeout)
}

// acquire takes one slot from each of slots, in order, waiting at most until
// ctx ends. When too many calls wait already it fails at once with
// ResourceExhausted. The returned func gives the slots back.
func acquire(ctx context.Context, slots ...chan struct{}) (func(), error) {
	if waiting.Add(1) > maxWaiting {
		waiting.Add(-1)
		return nil, status.Error(codes.ResourceExhausted, "gnmi-proxy: too many calls waiting; try again later")
	}
	defer waiting.Add(-1)
	var held []chan struct{}
	release := func() {
		for _, s := range held {
			<-s
		}
	}
	for _, s := range slots {
		select {
		case s <- struct{}{}:
			held = append(held, s)
		case <-ctx.Done():
			release()
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}
	return release, nil
}

// budget is a weighted semaphore over bytes.
type budget struct {
	mu    sync.Mutex
	total int64
	free  int64
	wake  chan struct{}
}

func newBudget(n int64) *budget { return &budget{total: n, free: n, wake: make(chan struct{})} }

// take reserves n bytes (at most the whole budget), waiting until ctx ends.
func (b *budget) take(ctx context.Context, n int64) (func(), error) {
	n = min(max(n, 1), b.total)
	for {
		b.mu.Lock()
		if b.free >= n {
			b.free -= n
			b.mu.Unlock()
			return func() { b.give(n) }, nil
		}
		wake := b.wake
		b.mu.Unlock()
		select {
		case <-wake:
		case <-ctx.Done():
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}
}

func (b *budget) give(n int64) {
	b.mu.Lock()
	b.free += n
	close(b.wake)
	b.wake = make(chan struct{})
	b.mu.Unlock()
}

// counterOf caches the series of a counter vector: label lookups on every
// call add up on busy targets.
func counterOf(vec *prometheus.CounterVec, labels ...string) prometheus.Counter {
	key := counterKey{vec, joinLabels(labels)}
	if c, ok := counters.Load(key); ok {
		return c.(prometheus.Counter)
	}
	c, _ := counters.LoadOrStore(key, vec.WithLabelValues(labels...))
	return c.(prometheus.Counter)
}

type counterKey struct {
	vec    *prometheus.CounterVec
	labels string
}

var counters sync.Map

func joinLabels(ls []string) string {
	n := 0
	for _, l := range ls {
		n += len(l) + 1
	}
	b := make([]byte, 0, n)
	for _, l := range ls {
		b = append(append(b, l...), 0)
	}
	return string(b)
}
