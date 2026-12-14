package main

import (
	"bytes"
	"regexp"
	"sort"
	"strings"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// pathString renders prefix+path as "origin:elem/elem[key=value]", the form
// rules match against. gnmiext puts the module in the first element's name
// and no origin; devices like IOS-XR reply with the module as origin. Both
// render the same way.
func pathString(prefix, p *gnmipb.Path) string { return renderPath(prefix, p, false) }

// leafPath is pathString with module prefixes dropped from every element but
// the first ("a/m:b" -> "a/b"), as the JSON walk does: sensitive values and
// conversions match on it, so a client can't dodge a pattern by asking for
// "m:password" instead of "password".
func leafPath(prefix, p *gnmipb.Path) string { return renderPath(prefix, p, true) }

func renderPath(prefix, p *gnmipb.Path, strip bool) string {
	origin := p.GetOrigin()
	if origin == "" {
		origin = prefix.GetOrigin()
	}
	var w pathWriter
	w.strip = strip
	n := len(origin) + 1
	for _, part := range [][]*gnmipb.PathElem{prefix.GetElem(), p.GetElem()} {
		for _, e := range part {
			n += len(e.GetName()) + 1
			for k, v := range e.GetKey() {
				n += len(k) + len(v) + 3
			}
		}
	}
	w.b.Grow(n)
	w.origin(origin)
	for _, e := range prefix.GetElem() {
		w.elem(e)
	}
	for _, e := range p.GetElem() {
		w.elem(e)
	}
	return w.b.String()
}

// pathWriter builds a path string element by element, so a caller can look
// at every step without rendering the path from the start each time.
type pathWriter struct {
	b       strings.Builder
	n       int
	strip   bool
	keys    []string
	nameEnd int // length of b after the last element's name (before its keys)
}

func (w *pathWriter) origin(o string) {
	if o != "" {
		w.b.WriteString(o)
		w.b.WriteString(":")
	}
}

func (w *pathWriter) elem(e *gnmipb.PathElem) {
	if w.n > 0 {
		w.b.WriteString("/")
	}
	name := e.GetName()
	if w.strip && w.n > 0 {
		name = stripPrefix(name)
	}
	w.b.WriteString(name)
	w.nameEnd = w.b.Len()
	w.n++
	km := e.GetKey()
	if len(km) == 0 {
		return
	}
	w.keys = w.keys[:0]
	for k := range km {
		w.keys = append(w.keys, k)
	}
	if len(w.keys) > 1 {
		sort.Strings(w.keys)
	}
	for _, k := range w.keys {
		w.b.WriteString("[")
		w.b.WriteString(k)
		w.b.WriteString("=")
		w.b.WriteString(km[k])
		w.b.WriteString("]")
	}
}

// usesElement reports whether a path uses the deprecated element field
// (strings instead of elem). Rules, masking and conversions only read elem,
// so such paths are refused rather than passed by them.
func usesElement(ps ...*gnmipb.Path) bool {
	for _, p := range ps {
		if len(p.GetElement()) > 0 { //nolint:staticcheck // checking for the deprecated field
			return true
		}
	}
	return false
}

var errElement = status.Error(codes.InvalidArgument, "gnmi-proxy: the deprecated path field element is not supported; use elem")

type pair struct{ from, to string }

// rewriter replaces strings, in order.
type rewriter []pair

func (rw rewriter) str(s string) string {
	for _, p := range rw {
		s = strings.ReplaceAll(s, p.from, p.to)
	}
	return s
}

func (rw rewriter) bytes(b []byte) []byte {
	for _, p := range rw {
		if bytes.Contains(b, []byte(p.from)) {
			b = bytes.ReplaceAll(b, []byte(p.from), []byte(p.to))
		}
	}
	return b
}

// path, update and notification build new messages (the input is shared
// with the caller and never changed) without deep copies: only what is
// renamed is new.
func (rw rewriter) path(p *gnmipb.Path) *gnmipb.Path {
	if p == nil || len(rw) == 0 {
		return p
	}
	q := &gnmipb.Path{Origin: p.GetOrigin(), Target: p.GetTarget(), Element: p.GetElement(), Elem: make([]*gnmipb.PathElem, len(p.GetElem()))} //nolint:staticcheck // Element is kept as sent
	for i, e := range p.GetElem() {
		ne := &gnmipb.PathElem{Name: rw.str(e.GetName())}
		if len(e.GetKey()) > 0 {
			ne.Key = make(map[string]string, len(e.GetKey()))
			for k, v := range e.GetKey() {
				ne.Key[k] = rw.str(v)
			}
		}
		q.Elem[i] = ne
	}
	return q
}

func (rw rewriter) value(v *gnmipb.TypedValue) *gnmipb.TypedValue {
	if v == nil || len(rw) == 0 {
		return v
	}
	switch x := v.GetValue().(type) {
	case *gnmipb.TypedValue_JsonIetfVal:
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: rw.bytes(x.JsonIetfVal)}}
	case *gnmipb.TypedValue_JsonVal:
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonVal{JsonVal: rw.bytes(x.JsonVal)}}
	case *gnmipb.TypedValue_StringVal:
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: rw.str(x.StringVal)}}
	default:
		return v
	}
}

func (rw rewriter) update(u *gnmipb.Update) *gnmipb.Update {
	if u == nil || len(rw) == 0 {
		return u
	}
	return &gnmipb.Update{Path: rw.path(u.GetPath()), Val: rw.value(u.GetVal()), Value: u.GetValue(), Duplicates: u.GetDuplicates()} //nolint:staticcheck // Value is kept as sent
}

func (rw rewriter) notification(n *gnmipb.Notification) *gnmipb.Notification {
	if n == nil || len(rw) == 0 {
		return n
	}
	q := shallowNotif(n)
	q.Prefix = rw.path(n.GetPrefix())
	q.Update = make([]*gnmipb.Update, len(n.GetUpdate()))
	for i, u := range n.GetUpdate() {
		q.Update[i] = rw.update(u)
	}
	q.Delete = make([]*gnmipb.Path, len(n.GetDelete()))
	for i, d := range n.GetDelete() {
		q.Delete[i] = rw.path(d)
	}
	return q
}

// filterJSON drops, from every list named list (also "module:list"), the
// entries whose field is a string matching drop.
func filterJSON(b []byte, list, field string, drop *regexp.Regexp) ([]byte, bool, error) {
	// UseNumber: counters above 2^53 must not pass through float64
	v, err := decodeJSON(b)
	if err != nil {
		return b, false, err
	}
	changed := false
	var walk func(any) any
	walk = func(x any) any {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				name := k
				if i := strings.LastIndex(k, ":"); i >= 0 {
					name = k[i+1:]
				}
				if arr, ok := val.([]any); ok && name == list {
					kept := arr[:0]
					for _, item := range arr {
						if m, ok := item.(map[string]any); ok {
							if s, ok := m[field].(string); ok && drop.MatchString(s) {
								changed = true
								continue
							}
						}
						kept = append(kept, walk(item))
					}
					t[k] = kept
					continue
				}
				t[k] = walk(val)
			}
		case []any:
			for i, item := range t {
				t[i] = walk(item)
			}
		}
		return x
	}
	v = walk(v)
	if !changed {
		return b, false, nil
	}
	out, err := encodeJSON(v)
	return out, true, err
}

// jsonValue wraps JSON bytes in a TypedValue of the requested encoding.
func jsonValue(enc gnmipb.Encoding, b []byte) *gnmipb.TypedValue {
	if enc == gnmipb.Encoding_JSON {
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonVal{JsonVal: b}}
	}
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: b}}
}

// jsonBytes returns a TypedValue's JSON payload, if it has one.
func jsonBytes(v *gnmipb.TypedValue) ([]byte, bool) {
	switch x := v.GetValue().(type) {
	case *gnmipb.TypedValue_JsonIetfVal:
		return x.JsonIetfVal, true
	case *gnmipb.TypedValue_JsonVal:
		return x.JsonVal, true
	}
	return nil, false
}

// withJSON returns a TypedValue like v carrying b instead.
func withJSON(v *gnmipb.TypedValue, b []byte) *gnmipb.TypedValue {
	if _, ok := v.GetValue().(*gnmipb.TypedValue_JsonVal); ok {
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonVal{JsonVal: b}}
	}
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_JsonIetfVal{JsonIetfVal: b}}
}
