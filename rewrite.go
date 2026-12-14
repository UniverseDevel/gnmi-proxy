package main

import (
	"regexp"
	"sort"
	"strings"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/protobuf/proto"
)

// pathString renders prefix+path as "origin:elem/elem[key=value]", the form
// rules match against. gnmiext puts the module in the first element's name
// and no origin; devices like IOS-XR reply with the module as origin. Both
// render the same way.
func pathString(prefix, p *gnmipb.Path) string {
	var elems []*gnmipb.PathElem
	origin := p.GetOrigin()
	if prefix != nil {
		elems = append(elems, prefix.GetElem()...)
		if origin == "" {
			origin = prefix.GetOrigin()
		}
	}
	elems = append(elems, p.GetElem()...)
	var b strings.Builder
	if origin != "" {
		b.WriteString(origin)
		b.WriteString(":")
	}
	for i, e := range elems {
		if i > 0 {
			b.WriteString("/")
		}
		b.WriteString(e.GetName())
		keys := make([]string, 0, len(e.GetKey()))
		for k := range e.GetKey() {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			b.WriteString("[" + k + "=" + e.GetKey()[k] + "]")
		}
	}
	return b.String()
}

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
	if len(rw) == 0 {
		return b
	}
	return []byte(rw.str(string(b)))
}

func (rw rewriter) path(p *gnmipb.Path) *gnmipb.Path {
	if p == nil || len(rw) == 0 {
		return p
	}
	q := proto.Clone(p).(*gnmipb.Path)
	for _, e := range q.GetElem() {
		e.Name = rw.str(e.GetName())
		for k, v := range e.GetKey() {
			e.Key[k] = rw.str(v)
		}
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
	q := proto.Clone(u).(*gnmipb.Update)
	q.Path = rw.path(u.GetPath())
	q.Val = rw.value(u.GetVal())
	return q
}

func (rw rewriter) notification(n *gnmipb.Notification) *gnmipb.Notification {
	if n == nil || len(rw) == 0 {
		return n
	}
	q := proto.Clone(n).(*gnmipb.Notification)
	q.Prefix = rw.path(n.GetPrefix())
	for i, u := range n.GetUpdate() {
		q.Update[i] = rw.update(u)
	}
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
