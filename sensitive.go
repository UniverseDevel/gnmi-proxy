package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"strings"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
	for _, re := range cs.paths {
		if strings.Contains(re.String(), `\[`) {
			warnf("A sensitive pattern names list keys: inside JSON it only matches lists whose keys the schema knows (schema.dirs or schema.listKeys); elsewhere the leaf is not masked", "pattern", re.String())
		}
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
// isMask reports whether v is the mask or a numbered one (***#2): only
// digits after the #, so a real value like "***#x" is not taken for it.
func (s *cSens) isMask(v string) bool {
	if v == s.mask {
		return true
	}
	n, ok := strings.CutPrefix(v, s.mask+"#")
	if !ok || n == "" {
		return false
	}
	for _, c := range n {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// walk renders prefix and p as one leaf path and finds what is sensitive in
// it. For each list key it calls key (if set) with the element's index in p
// (-1: in the prefix), the element, the key, the path up to the element and whether the
// key is sensitive: its leaf matches, or a container, list or list entry at
// or above it does. key returns false to stop. walk returns whether a node
// above the leaf is sensitive (so the leaf's whole value is), unless exclude
// names the leaf itself.
func (s *cSens) walk(prefix, p *gnmipb.Path, key func(i int, e *gnmipb.PathElem, k, upto string, sens bool) bool) (above bool) {
	if s == nil {
		return false
	}
	origin := p.GetOrigin()
	if origin == "" {
		origin = prefix.GetOrigin()
	}
	w := pathWriter{strip: true}
	w.origin(origin)
	under := false // a node so far is sensitive
	lastAbove := false
	step := func(i int, e *gnmipb.PathElem) bool {
		w.elem(e)
		upto := w.b.String()
		// the container or list by name ("a/user"), then its entry
		// ("a/user[name=x]"): the entry's keys are below the list
		if !under && s.matches(upto[:w.nameEnd]) {
			under = true
			lastAbove = w.nameEnd < len(upto) // the list, above its entry
		} else {
			lastAbove = under
		}
		if key != nil {
			for k := range e.GetKey() {
				if !key(i, e, k, upto, under || s.matches(upto+"/"+k)) {
					return false
				}
			}
		}
		if !under && len(e.GetKey()) > 0 && s.matches(upto) {
			under = true // this entry: the leaf is the entry itself
		}
		return true
	}
	for _, e := range prefix.GetElem() {
		if !step(-1, e) {
			return under
		}
	}
	for i, e := range p.GetElem() {
		if !step(i, e) {
			return under
		}
	}
	// lastAbove: the sensitive node is above the last element (or is its
	// list); a match of the leaf itself is the ordinary case, handled where
	// values are walked
	return lastAbove && !anyMatch(s.exclude, w.b.String())
}

// maskPath returns p with the values of sensitive list keys masked; prefix
// holds the elements before p. Unchanged paths are returned as they are; a
// changed one is a new path sharing the unchanged elements.
func (s *cSens) maskPath(prefix, p *gnmipb.Path) (*gnmipb.Path, bool) {
	q, changed, _ := s.maskPathAbove(prefix, p)
	return q, changed
}

// maskPathAbove is maskPath that also reports whether a node above the leaf
// is sensitive (see walk).
func (s *cSens) maskPathAbove(prefix, p *gnmipb.Path) (*gnmipb.Path, bool, bool) {
	if s == nil || p == nil {
		return p, false, false
	}
	var q *gnmipb.Path
	above := s.walk(prefix, p, func(i int, e *gnmipb.PathElem, k, _ string, sens bool) bool {
		if i < 0 || !sens || e.GetKey()[k] == "" {
			return true
		}
		if q == nil {
			q = &gnmipb.Path{Origin: p.GetOrigin(), Target: p.GetTarget(), Elem: append([]*gnmipb.PathElem{}, p.GetElem()...)}
		}
		if q.Elem[i] == e { // first key changed in this element: copy it
			ne := &gnmipb.PathElem{Name: e.GetName(), Key: make(map[string]string, len(e.GetKey()))}
			for kk, vv := range e.GetKey() {
				ne.Key[kk] = vv
			}
			q.Elem[i] = ne
		}
		q.Elem[i].Key[k] = s.mask
		return true
	})
	if q == nil {
		return p, false, above
	}
	return q, true, above
}

// maskState keeps masked entries apart: entries whose paths became equal by
// masking get "***#2", "***#3", ... Numbers belong to an entry (the path up
// to its last masked key), so all leaves of one entry get the same one. A
// Subscribe stream keeps one state, so an entry keeps its number across
// notifications. After maxMaskState entries it numbers no new ones (they
// show as plain mask) rather than start over and give old numbers new
// meanings. Its maps are made on first use: most notifications need none.
type maskState struct {
	seen   map[string]string // masked entry -> original entry
	number map[string]int    // original entry -> its number
	next   map[string]int    // masked entry (plain ***) -> next number to try
}

const maxMaskState = 10000

func newMaskState() *maskState { return &maskState{} }

func (st *maskState) init() {
	if st.seen == nil {
		st.seen, st.number, st.next = map[string]string{}, map[string]int{}, map[string]int{}
	}
}

func (st *maskState) full() bool { return len(st.seen) >= maxMaskState }

// dedupe numbers masked keys of orig (masked is its masked form) where they
// would clash with another entry's.
func (s *cSens) dedupe(st *maskState, mprefix, prefix, orig, masked *gnmipb.Path) *gnmipb.Path {
	last := -1
	for i, e := range masked.GetElem() {
		for k, v := range e.GetKey() {
			if v == s.mask && orig.GetElem()[i].GetKey()[k] != s.mask {
				last = i
			}
		}
	}
	if last < 0 {
		return masked // only keys that really are "***": nothing to number
	}
	cut := func(p *gnmipb.Path) *gnmipb.Path {
		return &gnmipb.Path{Origin: p.GetOrigin(), Elem: p.GetElem()[:last+1]}
	}
	o := pathString(prefix, cut(orig))
	base := pathString(mprefix, cut(masked))
	if n, ok := st.number[o]; ok {
		if n == 1 {
			return masked
		}
		return s.numbered(masked, orig, last, n)
	}
	if st.full() {
		return masked
	}
	st.init()
	if prev, ok := st.seen[base]; !ok || prev == o {
		st.seen[base] = o
		st.number[o] = 1
		return masked
	}
	for n := max(st.next[base], 2); ; n++ {
		try := s.numbered(masked, orig, last, n)
		full := pathString(mprefix, cut(try))
		if _, taken := st.seen[full]; !taken {
			st.seen[full] = o
			st.number[o] = n
			st.next[base] = n + 1
			return try
		}
	}
}

// numbered is masked with its masked keys up to element last as "***#n".
func (s *cSens) numbered(masked, orig *gnmipb.Path, last, n int) *gnmipb.Path {
	q := &gnmipb.Path{Origin: masked.GetOrigin(), Target: masked.GetTarget(), Elem: append([]*gnmipb.PathElem{}, masked.GetElem()...)}
	for i := 0; i <= last; i++ {
		e := q.Elem[i]
		var ne *gnmipb.PathElem
		for k, v := range e.GetKey() {
			if v != s.mask || orig.GetElem()[i].GetKey()[k] == s.mask {
				continue
			}
			if ne == nil {
				ne = &gnmipb.PathElem{Name: e.GetName(), Key: make(map[string]string, len(e.GetKey()))}
				for kk, vv := range e.GetKey() {
					ne.Key[kk] = vv
				}
			}
			ne.Key[k] = fmt.Sprintf("%s#%d", s.mask, n)
		}
		if ne != nil {
			q.Elem[i] = ne
		}
	}
	return q
}

// checkKeys refuses a path whose sensitive key holds the mask: the client
// read it masked and would otherwise create or change an entry named "***".
// checkQuery refuses a Get or Subscribe path that names a sensitive list
// key by value: whether anything comes back would tell the client if a guess
// is right. "*" (all entries) is fine.
func (s *cSens) checkQuery(prefix, p *gnmipb.Path) error {
	if s == nil {
		return nil
	}
	var err error
	s.walk(prefix, p, func(_ int, e *gnmipb.PathElem, k, upto string, sens bool) bool {
		if sens && e.GetKey()[k] != "*" {
			err = status.Errorf(codes.PermissionDenied, "gnmi-proxy: %s: the key %q is sensitive; ask for all entries ([%s=*])", s.maskedUpto(upto, k), k, k)
			return false
		}
		return true
	})
	return err
}

// maskedUpto is a path up to an element for an error text: it may hold the
// value of the key, which the client sent but which shouldn't be echoed.
func (s *cSens) maskedUpto(upto, k string) string {
	if i := strings.Index(upto, "["+k+"="); i >= 0 {
		return upto[:i] + "[" + k + "=" + s.mask + "]..."
	}
	return upto
}

// checkRequest is what a target with sensitive values requires of a Get or
// Subscribe: an encoding the proxy can look into (JSON, JSON_IETF, PROTO;
// ASCII and BYTES are text or bytes it can't mask in), no "cli" origin (CLI
// text, the same), and no sensitive list key asked for by value.
func (t *cTarget) checkRequest(enc gnmipb.Encoding, prefix *gnmipb.Path, paths []*gnmipb.Path) error {
	s := t.sens
	if s == nil {
		return nil
	}
	if enc == gnmipb.Encoding_ASCII || enc == gnmipb.Encoding_BYTES {
		return status.Errorf(codes.InvalidArgument, "gnmi-proxy: target %s masks sensitive values; use encoding JSON, JSON_IETF or PROTO, not %s", t.Name, enc)
	}
	for _, p := range append([]*gnmipb.Path{prefix}, paths...) {
		if strings.EqualFold(p.GetOrigin(), "cli") {
			return status.Errorf(codes.InvalidArgument, "gnmi-proxy: target %s masks sensitive values; origin cli (CLI text) can't be masked", t.Name)
		}
	}
	for _, p := range paths {
		if err := s.checkQuery(prefix, p); err != nil {
			return err
		}
	}
	if len(paths) == 0 {
		return s.checkQuery(nil, prefix)
	}
	return nil
}

// deviceErr hides a device's error text from clients of a target with
// sensitive values (a device may quote a value in it); the code stays.
func (t *cTarget) deviceErr(err error) error {
	if err == nil {
		return err
	}
	st, ok := status.FromError(err)
	if !ok || st.Code() == codes.OK || st.Code() == codes.Canceled {
		return err
	}
	// Unavailable comes mostly from dialing: its text names the upstream
	// address and the jump, which clients needn't learn
	if st.Code() == codes.Unavailable {
		slog.Debug("Device unavailable", "target", t.Name, "err", st.Message())
		return status.Errorf(codes.Unavailable, "gnmi-proxy: target %s is unavailable", t.Name)
	}
	if t.sens == nil {
		return err
	}
	return status.Errorf(st.Code(), "gnmi-proxy: the device returned %s (its message is hidden: target %s masks sensitive values)", st.Code(), t.Name)
}

// deviceErrField hides the text of an error carried in a reply (deprecated
// gNMI fields) for a target with sensitive values; the code stays.
func (t *cTarget) deviceErrField(e *gnmipb.Error) *gnmipb.Error { //nolint:staticcheck // deprecated, still sent by some devices
	if e == nil || t.sens == nil {
		return e
	}
	return &gnmipb.Error{Code: e.GetCode(), Message: "gnmi-proxy: message hidden (target masks sensitive values)"} //nolint:staticcheck
}

func (s *cSens) checkKeys(prefix, p *gnmipb.Path) error {
	if s == nil {
		return nil
	}
	var err error
	s.walk(prefix, p, func(_ int, e *gnmipb.PathElem, k, upto string, sens bool) bool {
		if sens && s.isMask(e.GetKey()[k]) {
			err = status.Errorf(codes.FailedPrecondition, "gnmi-proxy: %s has a masked key %q; use the real value", upto, k)
			return false
		}
		return true
	})
	return err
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
	if u.GetValue() != nil { //nolint:staticcheck // the deprecated field
		// opaque bytes: a masked value in them can't be found
		return nil, status.Errorf(codes.InvalidArgument, "gnmi-proxy: target %s masks sensitive values; use val, not the deprecated value field", t.Name)
	}
	// below a sensitive container, list or entry every leaf is sensitive
	above := s.walk(prefix, u.GetPath(), nil)
	at := posOf(prefix, u.GetPath(), s)
	refuse := func(where string) error {
		return status.Errorf(codes.FailedPrecondition, "gnmi-proxy: %s holds the mask of a sensitive leaf; send the real value or leave the leaf out", where)
	}
	if b, ok := jsonBytes(u.GetVal()); ok {
		v, err := decodeJSON(b)
		if errors.Is(err, errTooDeep) {
			// too deep to look for masked values in: they could overwrite secrets
			return nil, status.Errorf(codes.InvalidArgument, "gnmi-proxy: %v", err)
		}
		if err != nil {
			return u, nil // not JSON: the device refuses it
		}
		found := ""
		if (above || s.matches(at.path)) && s.maskedValue(v) {
			if replace {
				return nil, refuse(at.show)
			}
			slog.Debug("Left out a masked value from a Set", "target", t.Name, "path", at.show)
			return nil, nil
		}
		if above {
			if s.stripAll(v) {
				found = at.show
			}
		} else {
			t.stripMasked(v, at, &found)
		}
		if found == "" {
			return u, nil
		}
		if replace {
			return nil, refuse(found)
		}
		slog.Debug("Left out masked values from a Set", "target", t.Name, "first", found)
		nb, err := encodeJSON(v)
		if err != nil {
			return u, nil
		}
		return &gnmipb.Update{Path: u.GetPath(), Val: withJSON(u.GetVal(), nb), Duplicates: u.GetDuplicates()}, nil
	}
	if !above && !s.matches(at.path) {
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
	slog.Debug("Left out a masked value from a Set", "target", t.Name, "path", at.show)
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

// stripAll removes every leaf holding the mask from a JSON value (all of it
// is sensitive); it reports whether it found one.
func (s *cSens) stripAll(v any) (found bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if s.maskedValue(val) {
				delete(x, k)
				found = true
			} else if s.stripAll(val) {
				found = true
			}
		}
	case []any:
		for _, e := range x {
			if s.stripAll(e) {
				found = true
			}
		}
	}
	return found
}

// maskWhole masks a value below a sensitive node as a whole, keeping its
// encoding where it is JSON; null and "" stay as they are.
func (s *cSens) maskWhole(v *gnmipb.TypedValue) (*gnmipb.TypedValue, bool) {
	if v == nil || v.GetValue() == nil {
		return v, false
	}
	if sv, ok := v.GetValue().(*gnmipb.TypedValue_StringVal); ok && sv.StringVal == "" {
		return v, false
	}
	if b, ok := jsonBytes(v); ok {
		if t := strings.TrimSpace(string(b)); t == "null" || t == `""` {
			return v, false
		}
		mb, _ := json.Marshal(s.mask)
		return withJSON(v, mb), true
	}
	return s.maskTyped(), true
}

// stripMasked removes the sensitive leaves holding the mask from a JSON
// value; found gets the first one's path. Inside a container, list or entry
// a pattern names, every leaf is sensitive.
func (t *cTarget) stripMasked(v any, at pos, found *string) {
	if t.sens.matches(at.path) {
		if t.sens.stripAll(v) && *found == "" {
			*found = at.show
		}
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for _, k := range sortedKeys(x) {
			child := at.child(stripPrefix(k))
			switch val := x[k].(type) {
			case map[string]any:
				t.stripMasked(val, child, found)
			case []any:
				if isObjList(val) {
					if t.sens.matches(child.path) {
						t.stripMasked(val, child, found) // the list as a whole
						continue
					}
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
