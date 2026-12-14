package main

import (
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// Sensitive marks leaves whose values a client must not see. Their values
// become Mask (default "***", the same whatever the length); null and ""
// stay as they are. List keys that are sensitive leaves are masked in paths.
type Sensitive struct {
	Paths   Patterns `json:"paths"`
	Exclude Patterns `json:"exclude"`
	Mask    string   `json:"mask"`
}

type cSens struct {
	paths, exclude []*regexp.Regexp
	mask           string
}

func compileSensitive(s Sensitive, l *lib) (*cSens, error) {
	if len(s.Paths) == 0 {
		return nil, fmt.Errorf("paths is empty")
	}
	cs := &cSens{mask: s.Mask}
	if cs.mask == "" {
		cs.mask = "***"
	}
	if strings.TrimSpace(cs.mask) == "" {
		return nil, fmt.Errorf("mask must be visible text")
	}
	var err error
	if cs.paths, err = l.regexes(s.Paths, nil); err != nil {
		return nil, fmt.Errorf("paths: %w", err)
	}
	if cs.exclude, err = l.regexes(s.Exclude, nil); err != nil {
		return nil, fmt.Errorf("exclude: %w", err)
	}
	return cs, nil
}

// matches reports whether the leaf at path is sensitive.
func (s *cSens) matches(path string) bool {
	return s != nil && anyMatch(s.paths, path) && !anyMatch(s.exclude, path)
}

// maskValue hides a value: null and "" stay, anything else becomes the mask.
func (s *cSens) maskValue(v any) any {
	if v == nil {
		return nil
	}
	if str, ok := v.(string); ok && str == "" {
		return ""
	}
	return s.mask
}

// isMask reports whether v is the mask text (or a numbered one from a key).
func (s *cSens) isMask(v string) bool {
	return v == s.mask || strings.HasPrefix(v, s.mask+"#")
}

// maskPath returns p with the values of sensitive list keys masked; prefix
// holds the elements before p. Unchanged paths are returned as they are.
func (s *cSens) maskPath(prefix, p *gnmipb.Path) (*gnmipb.Path, bool) {
	if s == nil || p == nil {
		return p, false
	}
	base := &gnmipb.Path{Origin: p.GetOrigin(), Elem: append([]*gnmipb.PathElem{}, prefix.GetElem()...)}
	if base.Origin == "" {
		base.Origin = prefix.GetOrigin()
	}
	var q *gnmipb.Path
	for i, e := range p.GetElem() {
		base.Elem = append(base.Elem, e)
		if len(e.GetKey()) == 0 {
			continue
		}
		upto := pathString(nil, base)
		for k, v := range e.GetKey() {
			if v == "" || !s.matches(upto+"/"+k) {
				continue
			}
			if q == nil {
				q = proto.Clone(p).(*gnmipb.Path)
			}
			q.Elem[i].Key[k] = s.mask
		}
	}
	if q == nil {
		return p, false
	}
	return q, true
}

// dedupe keeps entries apart whose paths became equal by masking: the
// second gets "***#2", the third "***#3", ... (within one notification).
func (s *cSens) dedupe(seen map[string]string, mprefix, prefix, orig, masked *gnmipb.Path) *gnmipb.Path {
	o := pathString(prefix, orig)
	try := masked
	for n := 2; ; n++ {
		full := pathString(mprefix, try)
		if prev, ok := seen[full]; !ok || prev == o {
			seen[full] = o
			return try
		}
		try = proto.Clone(masked).(*gnmipb.Path)
		for i, e := range try.GetElem() {
			for k, v := range e.GetKey() {
				if v == s.mask && orig.GetElem()[i].GetKey()[k] != s.mask {
					e.Key[k] = fmt.Sprintf("%s#%d", s.mask, n)
				}
			}
		}
	}
}

// checkKeys refuses a path whose sensitive key holds the mask: the client
// read it masked and would otherwise create or change an entry named "***".
func (s *cSens) checkKeys(prefix, p *gnmipb.Path) error {
	if s == nil {
		return nil
	}
	for _, part := range []struct{ pre, p *gnmipb.Path }{{nil, prefix}, {prefix, p}} {
		base := &gnmipb.Path{Origin: part.p.GetOrigin(), Elem: append([]*gnmipb.PathElem{}, part.pre.GetElem()...)}
		for _, e := range part.p.GetElem() {
			base.Elem = append(base.Elem, e)
			for k, v := range e.GetKey() {
				if s.isMask(v) && s.matches(pathString(nil, base)+"/"+k) {
					m, _ := s.maskPath(nil, base)
					return status.Errorf(codes.FailedPrecondition, "gnmi-proxy: %s has a masked key %q; use the real value", pathString(nil, m), k)
				}
			}
		}
	}
	return nil
}

// guardSet keeps masked values a client read back from reaching the device:
// in an update such leaves are left out (the device keeps its value); a
// replace is refused, because leaving a leaf out of it would delete it. It
// returns the update to send, nil to send none.
func (t *cTarget) guardSet(prefix *gnmipb.Path, u *gnmipb.Update, replace bool) (*gnmipb.Update, error) {
	s := t.sens
	if s == nil || u == nil {
		return u, nil
	}
	if err := s.checkKeys(prefix, u.GetPath()); err != nil {
		return nil, err
	}
	at := posOf(prefix, u.GetPath(), s)
	refuse := func(where string) error {
		return status.Errorf(codes.FailedPrecondition, "gnmi-proxy: %s holds the mask of a sensitive leaf; send the real value or leave the leaf out", where)
	}
	if b, ok := jsonBytes(u.GetVal()); ok {
		v, err := decodeJSON(b)
		if err != nil {
			return u, nil
		}
		found := ""
		if s.matches(at.path) && s.maskedValue(v) {
			if replace {
				return nil, refuse(at.show)
			}
			slog.Info("Left out a masked value from a Set", "target", t.Name, "path", at.show)
			return nil, nil
		}
		t.stripMasked(v, at, &found)
		if found == "" {
			return u, nil
		}
		if replace {
			return nil, refuse(found)
		}
		slog.Info("Left out masked values from a Set", "target", t.Name, "first", found)
		nb, err := encodeJSON(v)
		if err != nil {
			return u, nil
		}
		q := proto.Clone(u).(*gnmipb.Update)
		q.Val = withJSON(u.GetVal(), nb)
		return q, nil
	}
	if !s.matches(at.path) {
		return u, nil
	}
	masked := false
	if ll := u.GetVal().GetLeaflistVal(); ll != nil {
		for _, e := range ll.GetElement() {
			if v, ok := typedToAny(e); ok && s.maskedValue(v) {
				masked = true
			}
		}
	} else if v, ok := typedToAny(u.GetVal()); ok && s.maskedValue(v) {
		masked = true
	}
	if !masked {
		return u, nil
	}
	if replace {
		return nil, refuse(at.show)
	}
	slog.Info("Left out a masked value from a Set", "target", t.Name, "path", at.show)
	return nil, nil
}

// maskedValue reports whether a leaf value (or an element of a leaf-list)
// is the mask text.
func (s *cSens) maskedValue(v any) bool {
	switch x := v.(type) {
	case string:
		return s.isMask(x)
	case []any:
		for _, e := range x {
			if str, ok := e.(string); ok && s.isMask(str) {
				return true
			}
		}
	}
	return false
}

// stripMasked removes the sensitive leaves holding the mask from a JSON
// value; found gets the first one's path.
func (t *cTarget) stripMasked(v any, at pos, found *string) {
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(x) {
			child := at.child(stripPrefix(k))
			switch val := x[k].(type) {
			case map[string]any:
				t.stripMasked(val, child, found)
			case []any:
				if isObjList(val) {
					keys := t.schema.listKeys(child.module, child.names)
					for _, item := range val {
						if m, ok := item.(map[string]any); ok {
							t.stripMasked(m, child.entry(m, keys), found)
						}
					}
					continue
				}
				t.dropMasked(x, k, child, found)
			default:
				t.dropMasked(x, k, child, found)
			}
		}
	case []any:
		if isObjList(x) {
			keys := t.schema.listKeys(at.module, at.names)
			for _, item := range x {
				if m, ok := item.(map[string]any); ok {
					t.stripMasked(m, at.entry(m, keys), found)
				}
			}
		}
	}
}

func (t *cTarget) dropMasked(m map[string]any, k string, at pos, found *string) {
	if t.sens.matches(at.path) && t.sens.maskedValue(m[k]) {
		delete(m, k)
		if *found == "" {
			*found = at.show
		}
	}
}

// showPath is a path for logs: sensitive keys masked.
func (t *cTarget) showPath(prefix, p *gnmipb.Path) string {
	mpre, _ := t.sens.maskPath(nil, prefix)
	mp, _ := t.sens.maskPath(prefix, p)
	return pathString(mpre, mp)
}
