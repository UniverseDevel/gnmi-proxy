package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/big"
	"regexp"
	"sort"
	"strconv"
	"strings"

	gnmipb "github.com/openconfig/gnmi/proto/gnmi"
	"google.golang.org/protobuf/proto"
)

// Values inside conversions are one of: string, json.Number, bool.

// Conversion changes the values of the leaves it selects. Path, Exclude and
// Value are regular expressions; the leaf path is the client's view, as
// "origin:elem[key=value]/.../leaf", with list keys also inside JSON values.
type Conversion struct {
	Name string `json:"name"`
	Path string `json:"path"`
	// Paths adds regexes and {use: pathSet}; any of Path and Paths selects.
	Paths Patterns `json:"paths"`
	// Exclude: a regex or a list like Paths.
	Exclude Patterns `json:"exclude"`
	// YangType only selects leaves of these YANG base types (boolean,
	// uint64, enumeration, ...); needs schema.dirs.
	YangType []string `json:"yangType"`
	// Value only selects leaves whose current value matches.
	Value string `json:"value"`
	// As keeps the leaf and adds the converted value next to it under this
	// name; "{{.name}}" in it stands for the leaf's name.
	As string `json:"as"`
	// Reverse converts values in Set requests back to the device's.
	Reverse bool `json:"reverse"`
	// DeviceType is the type a reversed value is sent as: string, int,
	// float or bool. Default: what the reversed steps give.
	DeviceType string `json:"deviceType"`
	Steps      []Step `json:"steps"`
}

// Pattern is a regex, or {use: name} for a named pathSet.
type Pattern struct {
	Regex string
	Use   string
}

func (p *Pattern) UnmarshalJSON(b []byte) error {
	if json.Unmarshal(b, &p.Regex) == nil {
		return nil
	}
	var u struct {
		Use string `json:"use"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&u); err != nil || u.Use == "" {
		return fmt.Errorf("a path is a regex or {use: <pathSet>}")
	}
	p.Use = u.Use
	return nil
}

func (p Pattern) MarshalJSON() ([]byte, error) {
	if p.Use != "" {
		return json.Marshal(map[string]string{"use": p.Use})
	}
	return json.Marshal(p.Regex)
}

// Patterns is a list of Pattern; a single string is accepted as well.
type Patterns []Pattern

func (ps *Patterns) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			*ps = Patterns{{Regex: one}}
		}
		return nil
	}
	var list []Pattern
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	*ps = list
	return nil
}

// lib holds the named parts conversions refer to, and records which are used.
type lib struct {
	maps      map[string]*cMap
	pathSets  map[string]Patterns
	pipelines map[string][]Step
	used      map[string]bool // "map:x", "pathset:x", "pipeline:x"
	schema    *schema

	// each named set and pipeline is compiled once: one used twice by the
	// next, and that one twice by the next, would otherwise grow as 2^n
	setCache  map[string][]*regexp.Regexp
	pipeCache map[string][]step
}

// maxSteps caps the steps of one conversion after {use} is expanded.
const maxSteps = 1000

// regexes compiles patterns, expanding {use} (nested sets allowed, loops not).
func (l *lib) regexes(ps Patterns, seen map[string]bool) ([]*regexp.Regexp, error) {
	var out []*regexp.Regexp
	for _, p := range ps {
		if p.Use == "" {
			if p.Regex == "" {
				return nil, fmt.Errorf("empty path regex")
			}
			re, err := regexp.Compile(p.Regex)
			if err != nil {
				return nil, err
			}
			out = append(out, re)
			continue
		}
		set, ok := l.pathSets[p.Use]
		if !ok {
			return nil, fmt.Errorf("unknown pathSet %q", p.Use)
		}
		if seen[p.Use] {
			return nil, fmt.Errorf("pathSet %q uses itself", p.Use)
		}
		l.used["pathset:"+p.Use] = true
		res, ok := l.setCache[p.Use]
		if !ok {
			next := map[string]bool{p.Use: true}
			for k := range seen {
				next[k] = true
			}
			var err error
			if res, err = l.regexes(set, next); err != nil {
				return nil, err
			}
			if l.setCache == nil {
				l.setCache = map[string][]*regexp.Regexp{}
			}
			l.setCache[p.Use] = res
		}
		out = append(out, res...)
	}
	return uniqueRegexes(out), nil
}

// uniqueRegexes drops repeats (a set used twice): a match is a match.
func uniqueRegexes(res []*regexp.Regexp) []*regexp.Regexp {
	seen := make(map[*regexp.Regexp]bool, len(res))
	out := res[:0:0]
	for _, re := range res {
		if !seen[re] {
			seen[re] = true
			out = append(out, re)
		}
	}
	return out
}

// steps compiles a step list, expanding {use: pipeline} inline.
func (l *lib) steps(ss []Step, seen map[string]bool) ([]step, error) {
	var out []step
	for _, s := range ss {
		if s.Op != "use" {
			st, err := compileStep(s, l)
			if err != nil {
				return nil, err
			}
			out = append(out, st)
			continue
		}
		var name string
		if err := json.Unmarshal(s.Arg, &name); err != nil || name == "" {
			return nil, fmt.Errorf("step use: needs a pipeline name")
		}
		pl, ok := l.pipelines[name]
		if !ok {
			return nil, fmt.Errorf("step use: unknown pipeline %q", name)
		}
		if seen[name] {
			return nil, fmt.Errorf("pipeline %q uses itself", name)
		}
		l.used["pipeline:"+name] = true
		res, ok := l.pipeCache[name]
		if !ok {
			next := map[string]bool{name: true}
			for k := range seen {
				next[k] = true
			}
			var err error
			if res, err = l.steps(pl, next); err != nil {
				if strings.HasPrefix(err.Error(), "pipeline ") {
					return nil, err // the innermost pipeline names itself
				}
				return nil, fmt.Errorf("pipeline %q: %w", name, err)
			}
			if l.pipeCache == nil {
				l.pipeCache = map[string][]step{}
			}
			l.pipeCache[name] = res
		}
		if len(out)+len(res) > maxSteps {
			return nil, fmt.Errorf("over %d steps once pipelines are expanded", maxSteps)
		}
		out = append(out, res...)
	}
	return out, nil
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// Step is one conversion step: a bare name ("upper") or {name: argument}.
type Step struct {
	Op  string
	Arg json.RawMessage
}

func (s *Step) UnmarshalJSON(b []byte) error {
	var name string
	if json.Unmarshal(b, &name) == nil {
		s.Op = name
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil || len(m) != 1 {
		return fmt.Errorf("a step is a name (upper) or one name with its argument (substr: {start: 0, length: 3})")
	}
	for k, v := range m {
		s.Op, s.Arg = k, v
	}
	return nil
}

func (s Step) MarshalJSON() ([]byte, error) {
	if len(s.Arg) == 0 {
		return json.Marshal(s.Op)
	}
	return json.Marshal(map[string]json.RawMessage{s.Op: s.Arg})
}

// MapDef maps values; keys are compared as text.
type MapDef struct {
	Values map[string]any `json:"values"`
	// Default is used for values not in Values; without it they are kept.
	Default    any  `json:"default"`
	IgnoreCase bool `json:"ignoreCase"`
}

type cMap struct {
	values     map[string]any
	def        any
	ignoreCase bool
	inv        map[string]string // value text -> key, for reverse
	invErr     string            // why the map can't be reversed
}

type cConv struct {
	Conversion
	paths, exclude []*regexp.Regexp
	value          *regexp.Regexp
	yangTypes      map[string]bool
	schema         *schema
	steps          []step
	asPre, asSuf   string
	asPattern      bool
	cast           *step
}

// count counts a conversion run for t (the counters are per target; the
// conversion is shared by the targets of its profile).
func (c *cConv) count(t *cTarget, ok bool) {
	i := 0
	if ok {
		i = 1
	}
	if ctr, found := t.convCount[c]; found {
		ctr[i].Inc()
		return
	}
	mConversions.WithLabelValues(t.Name, c.Name, [2]string{"skipped", "applied"}[i]).Inc()
}

// countMasked counts a masked value for t.
func (t *cTarget) countMasked() {
	if t.masked != nil {
		t.masked.Inc()
		return
	}
	mMasked.WithLabelValues(t.Name).Inc()
}

// env is what a step knows about the leaf it converts: its target and
// position.
type env struct {
	t *cTarget
	pos
}

type step struct {
	op     string
	fwd    func(v any, e *env) (any, error)
	rev    func(v any, e *env) (any, error) // nil: can't be reversed
	revErr string
}

func text(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case json.Number:
		return string(x)
	case bool:
		return strconv.FormatBool(x)
	}
	return fmt.Sprint(v)
}

func normValue(v any) (any, error) {
	switch x := v.(type) {
	case string, bool, json.Number:
		return x, nil
	case float64:
		return floatNumber(x), nil
	}
	return nil, fmt.Errorf("values must be strings, numbers or booleans, not %T", v)
}

func floatNumber(f float64) json.Number {
	if math.Abs(f) < 1e21 {
		return json.Number(strconv.FormatFloat(f, 'f', -1, 64))
	}
	return json.Number(strconv.FormatFloat(f, 'g', -1, 64))
}

func compileMaps(defs map[string]MapDef) (map[string]*cMap, error) {
	out := map[string]*cMap{}
	for name, d := range defs {
		m, err := compileMap(d)
		if err != nil {
			return nil, fmt.Errorf("map %q: %w", name, err)
		}
		out[name] = m
	}
	return out, nil
}

func compileMap(d MapDef) (*cMap, error) {
	if len(d.Values) == 0 {
		return nil, fmt.Errorf("values is empty")
	}
	m := &cMap{values: map[string]any{}, ignoreCase: d.IgnoreCase, inv: map[string]string{}}
	for _, k := range sortedKeys(d.Values) {
		v, err := normValue(d.Values[k])
		if err != nil {
			return nil, fmt.Errorf("%q: %w", k, err)
		}
		key := k
		if d.IgnoreCase {
			key = strings.ToLower(k)
		}
		if _, dup := m.values[key]; dup {
			return nil, fmt.Errorf("%q is in values twice (ignoreCase)", k)
		}
		m.values[key] = v
		if other, dup := m.inv[text(v)]; dup && m.invErr == "" {
			m.invErr = fmt.Sprintf("%q and %q both map to %s", other, k, text(v))
		}
		m.inv[text(v)] = k
	}
	if d.Default != nil {
		v, err := normValue(d.Default)
		if err != nil {
			return nil, fmt.Errorf("default: %w", err)
		}
		m.def = v
	}
	return m, nil
}

func (m *cMap) lookup(v any) any {
	k := text(v)
	if m.ignoreCase {
		k = strings.ToLower(k)
	}
	if out, ok := m.values[k]; ok {
		return out
	}
	if m.def != nil {
		return m.def
	}
	return v
}

// decodeArg decodes a step argument strictly into out.
func decodeArg(s Step, out any) error {
	if len(s.Arg) == 0 || string(s.Arg) == "null" {
		return fmt.Errorf("step %s needs an argument", s.Op)
	}
	dec := json.NewDecoder(bytes.NewReader(s.Arg))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(out); err != nil {
		return fmt.Errorf("step %s: %w", s.Op, err)
	}
	return nil
}

func noArg(s Step) error {
	switch strings.TrimSpace(string(s.Arg)) {
	case "", "null", "true", "{}":
		return nil
	}
	return fmt.Errorf("step %s takes no argument", s.Op)
}

func same(v any, _ *env) (any, error) { return v, nil }

func textStep(op string, f func(string) string) step {
	return step{op: op, fwd: func(v any, _ *env) (any, error) { return f(text(v)), nil }, revErr: "changes text"}
}

// maxText caps what replace and regexReplace may grow a value to: each
// match can add the replacement, so one step could otherwise multiply a
// large device value many times over.
const maxText = 1 << 20

// grownStep is a text step whose output size is known before it is built.
func grownStep(op string, size func(string) int, f func(string) string) step {
	return step{op: op, revErr: "changes text", fwd: func(v any, _ *env) (any, error) {
		str := text(v)
		if n := size(str); n > maxText && n > len(str) {
			return nil, fmt.Errorf("the result would be %d bytes, over %d", n, maxText)
		}
		return f(str), nil
	}}
}

func ratOf(v any) (*big.Rat, error) {
	if b, ok := v.(bool); ok {
		if b {
			return big.NewRat(1, 1), nil
		}
		return new(big.Rat), nil
	}
	s := strings.TrimSpace(text(v))
	// big.Rat would compute 10^exponent: keep numbers to a sane size
	if len(s) > 400 {
		return nil, fmt.Errorf("number too long (%d characters)", len(s))
	}
	exp := "eE"
	if u := strings.ToLower(strings.TrimLeft(s, "+-")); strings.HasPrefix(u, "0x") {
		exp = "pP" // hex digits include e; a hex number's exponent is p
	}
	if i := strings.IndexAny(s, exp); i >= 0 {
		if e, err := strconv.Atoi(strings.TrimPrefix(s[i+1:], "+")); err != nil || e > 400 || e < -400 {
			return nil, fmt.Errorf("%q: exponent out of range (at most ±400)", s)
		}
	}
	r, ok := new(big.Rat).SetString(s)
	if !ok {
		return nil, fmt.Errorf("%q is not a number", text(v))
	}
	return r, nil
}

func ratNumber(r *big.Rat) json.Number {
	if r.IsInt() {
		return json.Number(r.Num().String())
	}
	f, _ := r.Float64()
	return floatNumber(f)
}

func toInt(v any, _ *env) (any, error) {
	r, err := ratOf(v)
	if err != nil {
		return nil, err
	}
	return json.Number(new(big.Int).Quo(r.Num(), r.Denom()).String()), nil
}

func toFloat(v any, _ *env) (any, error) {
	r, err := ratOf(v)
	if err != nil {
		return nil, err
	}
	f, _ := r.Float64()
	return floatNumber(f), nil
}

func toString(v any, _ *env) (any, error) { return text(v), nil }

func toBool(v any, _ *env) (any, error) {
	if b, ok := v.(bool); ok {
		return b, nil
	}
	b, err := strconv.ParseBool(strings.TrimSpace(text(v)))
	if err != nil {
		return nil, fmt.Errorf("%q is not a boolean", text(v))
	}
	return b, nil
}

var casts = map[string]func(any, *env) (any, error){"int": toInt, "float": toFloat, "string": toString, "bool": toBool}

func compileStep(s Step, l *lib) (step, error) {
	switch s.Op {
	case "upper", "lower", "trim":
		if err := noArg(s); err != nil {
			return step{}, err
		}
		f := map[string]func(string) string{"upper": strings.ToUpper, "lower": strings.ToLower, "trim": strings.TrimSpace}[s.Op]
		return textStep(s.Op, f), nil

	case "substr":
		var a struct {
			Start  int  `json:"start"`
			Length *int `json:"length"`
			End    *int `json:"end"`
		}
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		if a.Length != nil && a.End != nil {
			return step{}, fmt.Errorf("step substr: set length or end, not both")
		}
		if a.Length != nil && *a.Length < 0 {
			return step{}, fmt.Errorf("step substr: length must not be negative")
		}
		return textStep("substr", func(str string) string {
			r := []rune(str)
			n := len(r)
			clamp := func(i, lo int) int {
				if i < 0 {
					i += n
				}
				return max(lo, min(i, n))
			}
			from, to := clamp(a.Start, 0), n
			switch {
			case a.End != nil:
				to = clamp(*a.End, from)
			case a.Length != nil:
				to = min(from+*a.Length, n)
			}
			return string(r[from:to])
		}), nil

	case "replace":
		var a struct {
			From string `json:"from"`
			To   string `json:"to"`
		}
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		if a.From == "" {
			return step{}, fmt.Errorf("step replace: from is required")
		}
		return grownStep("replace",
			func(str string) int { return len(str) + strings.Count(str, a.From)*(len(a.To)-len(a.From)) },
			func(str string) string { return strings.ReplaceAll(str, a.From, a.To) }), nil

	case "regexReplace":
		var a struct {
			Pattern string `json:"pattern"`
			With    string `json:"with"`
		}
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		re, err := regexp.Compile(a.Pattern)
		if err != nil || a.Pattern == "" {
			return step{}, fmt.Errorf("step regexReplace: bad pattern %q: %v", a.Pattern, err)
		}
		// one pass, stopped as soon as the result passes maxText
		return step{op: "regexReplace", revErr: "changes text", fwd: func(v any, _ *env) (any, error) {
			str := text(v)
			var out []byte
			last := 0
			for _, m := range re.FindAllStringSubmatchIndex(str, -1) {
				out = append(out, str[last:m[0]]...)
				out = re.ExpandString(out, a.With, str, m)
				last = m[1]
				if len(out) > maxText && len(out) > len(str) {
					return nil, fmt.Errorf("the result would pass %d bytes", maxText)
				}
			}
			return string(append(out, str[last:]...)), nil
		}}, nil

	case "prepend", "append":
		var a string
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		if a == "" {
			return step{}, fmt.Errorf("step %s: needs a text", s.Op)
		}
		pre := s.Op == "prepend"
		return step{
			op: s.Op,
			fwd: func(v any, _ *env) (any, error) {
				if pre {
					return a + text(v), nil
				}
				return text(v) + a, nil
			},
			rev: func(v any, _ *env) (any, error) {
				t := text(v)
				if pre && strings.HasPrefix(t, a) {
					return strings.TrimPrefix(t, a), nil
				}
				if !pre && strings.HasSuffix(t, a) {
					return strings.TrimSuffix(t, a), nil
				}
				return nil, fmt.Errorf("%q does not have the %s text %q", t, s.Op, a)
			},
		}, nil

	case "map":
		var m *cMap
		var name string
		if json.Unmarshal(s.Arg, &name) == nil {
			m = l.maps[name]
			if m == nil {
				return step{}, fmt.Errorf("step map: unknown map %q", name)
			}
			l.used["map:"+name] = true
		} else {
			var d MapDef
			if err := decodeArg(s, &d); err != nil {
				return step{}, err
			}
			var err error
			if m, err = compileMap(d); err != nil {
				return step{}, fmt.Errorf("step map: %w", err)
			}
		}
		st := step{op: "map", fwd: func(v any, _ *env) (any, error) { return m.lookup(v), nil }}
		if m.invErr != "" {
			st.revErr = m.invErr
		} else {
			st.rev = func(v any, _ *env) (any, error) {
				k, ok := m.inv[text(v)]
				if !ok {
					return nil, fmt.Errorf("%q is not a value of the map", text(v))
				}
				return k, nil
			}
		}
		return st, nil

	case "scale":
		var a struct {
			Multiply json.Number `json:"multiply"`
			Divide   json.Number `json:"divide"`
		}
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		if (a.Multiply == "") == (a.Divide == "") {
			return step{}, fmt.Errorf("step scale: set multiply or divide")
		}
		f, err := ratOf(string(a.Multiply + a.Divide)) // the same size limits as values
		if err != nil || f.Sign() == 0 {
			return step{}, fmt.Errorf("step scale: factor must be a number other than 0")
		}
		if a.Divide != "" {
			f.Inv(f)
		}
		inv := new(big.Rat).Inv(f)
		by := func(k *big.Rat) func(any, *env) (any, error) {
			return func(v any, _ *env) (any, error) {
				r, err := ratOf(v)
				if err != nil {
					return nil, err
				}
				return ratNumber(r.Mul(r, k)), nil
			}
		}
		return step{op: "scale", fwd: by(f), rev: by(inv)}, nil

	case "toInt", "toFloat", "toString", "toBool":
		if err := noArg(s); err != nil {
			return step{}, err
		}
		f := map[string]func(any, *env) (any, error){"toInt": toInt, "toFloat": toFloat, "toString": toString, "toBool": toBool}[s.Op]
		// back on Set the value passes as is; deviceType sets its type
		return step{op: s.Op, fwd: f, rev: same}, nil

	case "format":
		var a string
		if err := decodeArg(s, &a); err != nil {
			return step{}, err
		}
		tm, err := parseTemplate("format", a, "zero")
		if err != nil {
			return step{}, fmt.Errorf("step format: %w", err)
		}
		return step{op: "format", revErr: "is a template", fwd: func(v any, e *env) (any, error) {
			var b capped
			data := map[string]any{"value": text(v), "target": e.t.Name, "vars": e.t.Vars, "path": e.show, "name": e.name, "keys": e.keys}
			if err := tm.Execute(&b, data); err != nil {
				return nil, err
			}
			return b.String(), nil
		}}, nil
	}
	return step{}, fmt.Errorf("unknown step %q (upper, lower, trim, substr, replace, regexReplace, prepend, append, map, scale, toInt, toFloat, toString, toBool, format, use)", s.Op)
}

// yangBaseTypes are the names yangType accepts.
var yangBaseTypes = map[string]bool{
	"binary": true, "bits": true, "boolean": true, "decimal64": true, "empty": true, "enumeration": true,
	"identityref": true, "instance-identifier": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"leafref": true, "string": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true, "union": true,
}

func compileConversion(c Conversion, l *lib) (*cConv, error) {
	if c.Path == "" && len(c.Paths) == 0 {
		return nil, fmt.Errorf("conversion %q: path or paths is required", c.Name)
	}
	if c.Name == "" {
		c.Name = c.Path
		if c.Name == "" {
			b, _ := json.Marshal(c.Paths)
			c.Name = string(b)
		}
	}
	cc := &cConv{Conversion: c, schema: l.schema}
	pats := append(Patterns{}, c.Paths...)
	if c.Path != "" {
		pats = append(Patterns{{Regex: c.Path}}, pats...)
	}
	var err error
	if cc.paths, err = l.regexes(pats, nil); err != nil {
		return nil, fmt.Errorf("conversion %q: paths: %w", c.Name, err)
	}
	if cc.exclude, err = l.regexes(c.Exclude, nil); err != nil {
		return nil, fmt.Errorf("conversion %q: exclude: %w", c.Name, err)
	}
	if c.Value != "" {
		if cc.value, err = regexp.Compile(c.Value); err != nil {
			return nil, fmt.Errorf("conversion %q: value: %w", c.Name, err)
		}
	}
	if len(c.YangType) > 0 {
		if l.schema == nil || !l.schema.withTypes {
			return nil, fmt.Errorf("conversion %q: yangType needs YANG models (schema.dirs)", c.Name)
		}
		cc.yangTypes = map[string]bool{}
		for _, ty := range c.YangType {
			if !yangBaseTypes[ty] {
				return nil, fmt.Errorf("conversion %q: yangType %q is not a YANG base type (boolean, string, uint64, enumeration, ...)", c.Name, ty)
			}
			cc.yangTypes[ty] = true
		}
	}
	if len(c.Steps) == 0 {
		return nil, fmt.Errorf("conversion %q: steps is empty", c.Name)
	}
	if cc.steps, err = l.steps(c.Steps, nil); err != nil {
		return nil, fmt.Errorf("conversion %q: %w", c.Name, err)
	}
	for _, st := range cc.steps {
		if c.Reverse && st.rev == nil {
			return nil, fmt.Errorf("conversion %q: reverse: step %s can't be reversed (%s); reversible are map, prepend, append, scale and the to* casts", c.Name, st.op, st.revErr)
		}
	}
	if c.As != "" {
		const ph = "{{.name}}"
		switch n := strings.Count(c.As, ph); {
		case n == 1:
			cc.asPattern = true
			cc.asPre, cc.asSuf, _ = strings.Cut(c.As, ph)
			if cc.asPre+cc.asSuf == "" {
				return nil, fmt.Errorf("conversion %q: as %q names the leaf itself", c.Name, c.As)
			}
		case n > 1 || strings.Contains(c.As, "{{"):
			return nil, fmt.Errorf("conversion %q: as allows {{.name}} once and nothing else in braces", c.Name)
		}
		if strings.ContainsAny(c.As, "/[]") {
			return nil, fmt.Errorf("conversion %q: as must be a leaf name", c.Name)
		}
		if c.Reverse && !cc.asPattern {
			return nil, fmt.Errorf("conversion %q: reverse with as needs {{.name}} in as, to find the original leaf", c.Name)
		}
	}
	if c.DeviceType != "" {
		f, ok := casts[c.DeviceType]
		if !ok {
			return nil, fmt.Errorf("conversion %q: deviceType must be string, int, float or bool", c.Name)
		}
		if !c.Reverse {
			return nil, fmt.Errorf("conversion %q: deviceType only applies with reverse", c.Name)
		}
		cc.cast = &step{op: "deviceType", fwd: f}
	}
	return cc, nil
}

// selects reports whether the conversion applies to the leaf at at (paths,
// exclude and yangType; not the value regex).
func (c *cConv) selects(at pos) bool {
	if !anyMatch(c.paths, at.path) || anyMatch(c.exclude, at.path) {
		return false
	}
	if len(c.yangTypes) > 0 && !c.yangTypes[c.schema.leafType(at.module, at.names)] {
		return false
	}
	return true
}

func (c *cConv) run(v any, e *env) (any, error) {
	for _, s := range c.steps {
		var err error
		if v, err = s.fwd(v, e); err != nil {
			return nil, fmt.Errorf("step %s: %w", s.op, err)
		}
	}
	return v, nil
}

func (c *cConv) runReverse(v any, e *env) (any, error) {
	for i := len(c.steps) - 1; i >= 0; i-- {
		var err error
		if v, err = c.steps[i].rev(v, e); err != nil {
			return nil, fmt.Errorf("step %s: %w", c.steps[i].op, err)
		}
	}
	if c.cast != nil {
		return c.cast.fwd(v, e)
	}
	return v, nil
}

func (c *cConv) siblingName(leaf string) string {
	if c.asPattern {
		return c.asPre + leaf + c.asSuf
	}
	return c.As
}

// originalName returns the leaf whose converted copy is named sib.
func (c *cConv) originalName(sib string) (string, bool) {
	if !c.asPattern || len(sib) <= len(c.asPre)+len(c.asSuf) || !strings.HasPrefix(sib, c.asPre) || !strings.HasSuffix(sib, c.asSuf) {
		return "", false
	}
	return sib[len(c.asPre) : len(sib)-len(c.asSuf)], true
}

type extra struct {
	name string
	val  any
}

// convertLeaf applies the conversions to one leaf value. It returns the new
// value, whether it changed, and converted copies to add next to the leaf.
// A sensitive leaf is masked and gets no conversions or copies.
func (t *cTarget) convertLeaf(e *env, v any) (any, bool, []extra) {
	if t.sens.matches(e.path) {
		out := t.sens.maskValue(v)
		if out != v {
			t.countMasked()
		}
		return out, out != v, nil
	}
	changed := false
	var extras []extra
	debug := debugOn()
	for _, c := range t.convs {
		if !c.selects(e.pos) || (c.value != nil && !c.value.MatchString(text(v))) {
			continue
		}
		out, err := c.run(v, e)
		if err != nil {
			if debug {
				slog.Debug("Conversion skipped", "target", t.Name, "conversion", c.Name, "path", e.show, "value", text(v), "error", err)
			}
			c.count(t, false)
			continue
		}
		c.count(t, true)
		if c.As != "" {
			name := c.siblingName(e.name)
			if t.sens.matches(e.renamed(name).path) {
				slog.Debug("Converted copy skipped: its path is sensitive", "target", t.Name, "conversion", c.Name, "path", e.show)
				continue
			}
			if debug {
				slog.Debug("Converted", "target", t.Name, "conversion", c.Name, "path", e.show, "copy", name, "from", text(v), "to", text(out))
			}
			extras = append(extras, extra{name, out})
			continue
		}
		if debug {
			slog.Debug("Converted", "target", t.Name, "conversion", c.Name, "path", e.show, "from", text(v), "to", text(out))
		}
		v, changed = out, true
	}
	return v, changed, extras
}

// reverseLeaf turns a value a client sets back into the device's. It returns
// the value, the leaf name to send (the original one for a converted copy)
// and whether anything changed.
func (t *cTarget) reverseLeaf(e *env, v any) (any, string, bool) {
	sensAt := t.sens.matches(e.path)
	logv := func(x any) string {
		if sensAt {
			return t.sens.mask
		}
		return text(x)
	}
	for i := len(t.convs) - 1; i >= 0; i-- {
		c := t.convs[i]
		if !c.Reverse || c.As == "" {
			continue
		}
		orig, ok := c.originalName(e.name)
		if !ok || !c.selects(e.renamed(orig)) {
			continue
		}
		// a copy's value is the original leaf's: mask it if that one is
		sensAt = sensAt || t.sens.matches(e.renamed(orig).path)
		out, err := c.runReverse(v, e)
		if err != nil {
			if debugOn() {
				slog.Debug("Reverse conversion skipped", "target", t.Name, "conversion", c.Name, "path", e.show, "value", logv(v), "error", err)
			}
			return v, e.name, false
		}
		if debugOn() {
			slog.Debug("Converted back", "target", t.Name, "conversion", c.Name, "path", e.show, "leaf", orig, "from", logv(v), "to", logv(out))
		}
		return out, orig, true
	}
	changed := false
	for i := len(t.convs) - 1; i >= 0; i-- {
		c := t.convs[i]
		if !c.Reverse || c.As != "" || !c.selects(e.pos) {
			continue
		}
		out, err := c.runReverse(v, e)
		if err != nil {
			if debugOn() {
				slog.Debug("Reverse conversion skipped", "target", t.Name, "conversion", c.Name, "path", e.show, "value", logv(v), "error", err)
			}
			continue
		}
		if debugOn() {
			slog.Debug("Converted back", "target", t.Name, "conversion", c.Name, "path", e.show, "from", logv(v), "to", logv(out))
		}
		v, changed = out, true
	}
	return v, e.name, changed
}

func (t *cTarget) hasReverse() bool {
	for _, c := range t.convs {
		if c.Reverse {
			return true
		}
	}
	return false
}

// pos is where a value sits: its path string (as rules and conversions
// see it), the same with sensitive keys masked (for logs), the element
// names without prefixes, and the keys along it (sensitive ones masked).
type pos struct {
	path   string
	show   string
	names  []string
	keys   map[string]string
	name   string
	module string
	sens   *cSens
	// lazy: show and keys are not kept up below this position (see
	// cTarget.lazyShow); path, names and name always are
	lazy bool
}

func stripPrefix(s string) string {
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func prefixOf(s string) string {
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return s[:i+1]
	}
	return ""
}

func posOf(prefix, p *gnmipb.Path, sens *cSens) pos {
	mpre, mp := prefix, p
	if sens != nil {
		mpre, _ = sens.maskPath(nil, prefix)
		mp, _ = sens.maskPath(prefix, p)
	}
	return posMasked(prefix, p, mpre, mp, sens, false)
}

// posMasked is posOf for a caller that already masked prefix and p.
// With lazy, show is the update's path only, and children build none.
func posMasked(prefix, p, mpre, mp *gnmipb.Path, sens *cSens, lazy bool) pos {
	at := pos{path: leafPath(prefix, p), module: p.GetOrigin(), sens: sens, lazy: lazy}
	if !lazy {
		at.keys = map[string]string{}
	}
	if at.module == "" {
		at.module = prefix.GetOrigin()
	}
	at.show = pathString(mpre, mp)
	elems := make([]*gnmipb.PathElem, 0, len(mpre.GetElem())+len(mp.GetElem()))
	elems = append(append(elems, mpre.GetElem()...), mp.GetElem()...)
	at.names = make([]string, 0, len(elems))
	for i, e := range elems {
		if i == 0 && at.module == "" {
			at.module = strings.TrimSuffix(prefixOf(e.GetName()), ":")
		}
		at.names = append(at.names, stripPrefix(e.GetName()))
		if !lazy {
			for k, v := range e.GetKey() {
				at.keys[k] = v
			}
		}
	}
	if len(at.names) > 0 {
		at.name = at.names[len(at.names)-1]
	}
	return at
}

func (at pos) child(name string) pos {
	c := at
	c.path, c.name, c.show = at.path+"/"+name, name, ""
	if !at.lazy {
		c.show = at.show + "/" + name
	}
	c.names = append(append([]string{}, at.names...), name)
	return c
}

// renamed is the position of a sibling leaf called name.
func (at pos) renamed(name string) pos {
	r := at
	r.path = strings.TrimSuffix(at.path, at.name) + name
	r.show = ""
	if !at.lazy {
		r.show = strings.TrimSuffix(at.show, at.name) + name
	}
	r.name = name
	if n := len(at.names); n > 0 {
		r.names = append(append([]string{}, at.names[:n-1]...), name)
	}
	return r
}

// entry is the position of one list entry, with its keys.
func (at pos) entry(item map[string]any, keyNames []string) pos {
	if len(keyNames) == 0 {
		return at
	}
	sorted := keyNames
	if !sort.StringsAreSorted(sorted) {
		sorted = append([]string{}, keyNames...)
		sort.Strings(sorted)
	}
	var vals map[string]string
	if !at.lazy {
		vals = map[string]string{}
	}
	var b strings.Builder
	for _, k := range sorted {
		v, ok := item[k]
		if !ok {
			for mk, mv := range item {
				if stripPrefix(mk) == k {
					v, ok = mv, true
					break
				}
			}
		}
		if !ok || v == nil {
			continue
		}
		tv := text(v)
		if vals != nil {
			vals[k] = tv
		}
		b.WriteString("[" + k + "=" + tv + "]")
	}
	e := at
	e.path += b.String()
	if at.lazy {
		return e
	}
	e.keys = map[string]string{}
	for k, v := range at.keys {
		e.keys[k] = v
	}
	var sb strings.Builder
	for _, k := range sorted {
		v, ok := vals[k]
		if !ok {
			continue
		}
		if at.sens.matches(e.path + "/" + k) {
			v = at.sens.mask
		}
		e.keys[k] = v
		sb.WriteString("[" + k + "=" + v + "]")
	}
	e.show += sb.String()
	return e
}

// jwalk converts the leaves of a decoded JSON value.
type jwalk struct {
	t       *cTarget
	reverse bool
	changed bool
}

func (w *jwalk) env(at pos) *env {
	return &env{t: w.t, pos: at}
}

// value walks a JSON value at at. For a value that is a single leaf it
// returns the converted copies (forward) or the leaf name to send (reverse).
func (w *jwalk) value(v any, at pos) (any, []extra, string) {
	switch x := v.(type) {
	case map[string]any:
		if w.maskWhole(at) {
			return w.t.sens.mask, nil, at.name
		}
		w.obj(x, at)
		return x, nil, at.name
	case []any:
		if isObjList(x) {
			if w.maskWhole(at) {
				return w.t.sens.mask, nil, at.name
			}
			w.entries(x, at)
			return x, nil, at.name
		}
		out, extras, name := w.leafList(x, at)
		return out, extras, name
	case nil:
		return v, nil, at.name
	}
	return w.leaf(v, at)
}

// maskWhole reports (and counts) a container, list or list entry that a
// sensitive pattern names: all of it is masked, not just the leaves whose
// own paths match.
func (w *jwalk) maskWhole(at pos) bool {
	s := w.t.sens
	if w.reverse || s == nil || !s.matches(at.path) {
		return false
	}
	w.changed = true
	w.t.countMasked()
	return true
}

func isObjList(x []any) bool {
	for _, item := range x {
		if _, ok := item.(map[string]any); ok {
			return true
		}
	}
	return false
}

func (w *jwalk) leaf(v any, at pos) (any, []extra, string) {
	if w.reverse {
		out, name, changed := w.t.reverseLeaf(w.env(at), v)
		w.changed = w.changed || changed
		return out, nil, name
	}
	out, changed, extras := w.t.convertLeaf(w.env(at), v)
	w.changed = w.changed || changed || len(extras) > 0
	return out, extras, at.name
}

func (w *jwalk) leafList(x []any, at pos) ([]any, []extra, string) {
	name := at.name
	byName := map[string][]any{}
	var order []string
	for i, item := range x {
		if item == nil {
			continue
		}
		switch item.(type) {
		case map[string]any, []any:
			// not valid YANG (a list in a leaf-list), but walked all the same
			out, _, _ := w.value(item, at)
			x[i] = out
			continue
		}
		out, extras, n := w.leaf(item, at)
		x[i] = out
		name = n
		for _, e := range extras {
			if _, ok := byName[e.name]; !ok {
				order = append(order, e.name)
			}
			byName[e.name] = append(byName[e.name], e.val)
		}
	}
	var extras []extra
	for _, n := range order {
		extras = append(extras, extra{n, byName[n]})
	}
	return x, extras, name
}

func (w *jwalk) entries(x []any, at pos) {
	keys := w.t.schema.listKeys(at.module, at.names)
	for i, item := range x {
		switch v := item.(type) {
		case map[string]any:
			e := at.entry(v, keys)
			if w.maskWhole(e) {
				x[i] = w.t.sens.mask
				continue
			}
			w.obj(v, e)
		case nil:
		default:
			// not valid YANG (a list mixing entries with other values), but
			// a device may send it: those values are walked as leaves there
			out, _, _ := w.value(v, at)
			x[i] = out
		}
	}
}

func (w *jwalk) obj(m map[string]any, at pos) {
	var adds []extra
	// a snapshot of the keys: place may rename members while this walks
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for _, k := range keys {
		name := stripPrefix(k)
		child := at.child(name)
		if at.module == "" && prefixOf(k) != "" {
			child.module = strings.TrimSuffix(prefixOf(k), ":")
		}
		switch x := m[k].(type) {
		case map[string]any:
			if w.maskWhole(child) {
				m[k] = w.t.sens.mask
				continue
			}
			w.obj(x, child)
		case []any:
			if isObjList(x) {
				if w.maskWhole(child) {
					m[k] = w.t.sens.mask
					continue
				}
				w.entries(x, child)
				continue
			}
			out, extras, n := w.leafList(x, child)
			w.place(m, k, n, out)
			adds = append(adds, extras...)
		case nil:
		default:
			out, extras, n := w.leaf(x, child)
			w.place(m, k, n, out)
			adds = append(adds, extras...)
		}
	}
	for _, e := range adds {
		m[e.name] = e.val
	}
}

// place stores a converted member, under the original leaf's name if a
// reverse conversion changed it.
func (w *jwalk) place(m map[string]any, k, name string, v any) {
	if name != stripPrefix(k) {
		delete(m, k)
		k = prefixOf(k) + name
	}
	m[k] = v
}

// decodeJSON decodes exactly one JSON value: data after it (a second
// document, garbage) is an error, so it can't slip past masking unread.
// maxJSONDepth caps how deeply a JSON value may nest: walking one costs
// memory with the square of its depth (each level knows the path to it),
// and the decoder alone would accept 10000 levels. YANG data is far
// shallower.
const maxJSONDepth = 100

var errTooDeep = fmt.Errorf("JSON nested deeper than %d levels", maxJSONDepth)

func decodeJSON(b []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("data after the JSON value")
	}
	if tooDeep(v, 0) {
		return nil, errTooDeep
	}
	return v, nil
}

// tooDeep reports whether v nests more than maxJSONDepth levels below depth.
func tooDeep(v any, depth int) bool {
	if depth > maxJSONDepth {
		return true
	}
	switch x := v.(type) {
	case map[string]any:
		for _, c := range x {
			if tooDeep(c, depth+1) {
				return true
			}
		}
	case []any:
		for _, c := range x {
			if tooDeep(c, depth+1) {
				return true
			}
		}
	}
	return false
}

func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// typedToAny returns a scalar TypedValue as a conversion value.
func typedToAny(v *gnmipb.TypedValue) (any, bool) {
	switch x := v.GetValue().(type) {
	case *gnmipb.TypedValue_StringVal:
		return x.StringVal, true
	case *gnmipb.TypedValue_AsciiVal:
		return x.AsciiVal, true
	case *gnmipb.TypedValue_IntVal:
		return json.Number(strconv.FormatInt(x.IntVal, 10)), true
	case *gnmipb.TypedValue_UintVal:
		return json.Number(strconv.FormatUint(x.UintVal, 10)), true
	case *gnmipb.TypedValue_BoolVal:
		return x.BoolVal, true
	case *gnmipb.TypedValue_DoubleVal:
		return floatNumber(x.DoubleVal), true
	case *gnmipb.TypedValue_FloatVal: //nolint:staticcheck // still sent by some devices
		return floatNumber(float64(x.FloatVal)), true //nolint:staticcheck
	}
	return nil, false
}

// anyToTyped makes a TypedValue for a converted value, keeping orig's kind
// where it fits.
func anyToTyped(v any, orig *gnmipb.TypedValue) *gnmipb.TypedValue {
	switch x := v.(type) {
	case bool:
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_BoolVal{BoolVal: x}}
	case json.Number:
		if _, ok := orig.GetValue().(*gnmipb.TypedValue_UintVal); ok {
			if u, err := strconv.ParseUint(string(x), 10, 64); err == nil {
				return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_UintVal{UintVal: u}}
			}
		}
		if i, err := strconv.ParseInt(string(x), 10, 64); err == nil {
			return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_IntVal{IntVal: i}}
		}
		if u, err := strconv.ParseUint(string(x), 10, 64); err == nil {
			return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_UintVal{UintVal: u}}
		}
		if f, err := strconv.ParseFloat(string(x), 64); err == nil {
			return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_DoubleVal{DoubleVal: f}}
		}
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: string(x)}}
	}
	if _, ok := orig.GetValue().(*gnmipb.TypedValue_AsciiVal); ok {
		return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_AsciiVal{AsciiVal: text(v)}}
	}
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: text(v)}}
}

func renameLast(p *gnmipb.Path, name string) *gnmipb.Path {
	q := proto.Clone(p).(*gnmipb.Path)
	q.Elem[len(q.Elem)-1].Name = name
	return q
}

// convertValue converts the value of one update, forward or reverse. It
// returns the new value, converted copies of a single-leaf value, the leaf
// name to send, and whether anything changed.
func (t *cTarget) convertValue(at pos, val *gnmipb.TypedValue, reverse bool) (*gnmipb.TypedValue, []extra, string, bool) {
	w := &jwalk{t: t, reverse: reverse}
	if b, ok := jsonBytes(val); ok {
		v, err := decodeJSON(b)
		if err != nil {
			if !reverse && t.sens != nil {
				// can't see inside it, so can't tell what is sensitive
				slog.Warn("Masked a JSON value that could not be parsed", "target", t.Name, "path", at.show, "error", err)
				t.countMasked()
				return withJSON(val, []byte(strconv.Quote(t.sens.mask))), nil, at.name, true
			}
			slog.Debug("Conversion could not parse a JSON value", "target", t.Name, "path", at.show, "error", err)
			return val, nil, at.name, false
		}
		out, extras, name := w.value(v, at)
		if !w.changed {
			return val, nil, at.name, false
		}
		nb, err := encodeJSON(out)
		if err != nil {
			return val, nil, at.name, false
		}
		var ex []extra
		for _, e := range extras {
			eb, err := encodeJSON(e.val)
			if err == nil {
				ex = append(ex, extra{e.name, withJSON(val, eb)})
			}
		}
		return withJSON(val, nb), ex, name, true
	}
	if t.sens != nil && isOpaque(val) {
		return t.maskOpaque(at, val, reverse)
	}
	if ll := val.GetLeaflistVal(); ll != nil {
		var items []any
		for _, e := range ll.GetElement() {
			v, ok := typedToAny(e)
			if !ok || (t.sens != nil && isOpaque(e)) {
				return t.maskOpaque(at, val, reverse)
			}
			items = append(items, v)
		}
		out, extras, name := w.leafList(items, at)
		if !w.changed {
			return val, nil, at.name, false
		}
		typed := func(xs []any) *gnmipb.TypedValue {
			l := &gnmipb.ScalarArray{}
			for i, x := range xs {
				l.Element = append(l.Element, anyToTyped(x, ll.GetElement()[min(i, len(ll.GetElement())-1)]))
			}
			return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_LeaflistVal{LeaflistVal: l}}
		}
		var ex []extra
		for _, e := range extras {
			ex = append(ex, extra{e.name, typed(e.val.([]any))})
		}
		return typed(out), ex, name, true
	}
	v, ok := typedToAny(val)
	if !ok {
		return t.maskOpaque(at, val, reverse)
	}
	out, extras, name := w.leaf(v, at)
	if !w.changed {
		return val, nil, at.name, false
	}
	var ex []extra
	for _, e := range extras {
		ex = append(ex, extra{e.name, anyToTyped(e.val, val)})
	}
	return anyToTyped(out, val), ex, name, true
}

// maskOpaque handles a value conversions can't read (bytes, decimal, any,
// proto, a leaf-list holding such): it fails closed. At a sensitive path it
// becomes the mask; an any or proto value can hold anything, so with
// sensitive paths set it is masked wherever it is.
func (t *cTarget) maskOpaque(at pos, val *gnmipb.TypedValue, reverse bool) (*gnmipb.TypedValue, []extra, string, bool) {
	if reverse || t.sens == nil {
		return val, nil, at.name, false
	}
	opaque := isOpaque(val)
	for _, e := range val.GetLeaflistVal().GetElement() {
		// a leaf-list may hold anything too; JSON in it isn't walked
		if _, isJSON := jsonBytes(e); isJSON || isOpaque(e) {
			opaque = true
		}
	}
	if !opaque && !t.sens.matches(at.path) {
		return val, nil, at.name, false
	}
	t.countMasked()
	return t.sens.maskTyped(), nil, at.name, true
}

// isOpaque: values masking can't look into. ascii is a text blob (ASCII
// encoding, CLI output), not one leaf.
func isOpaque(v *gnmipb.TypedValue) bool {
	switch v.GetValue().(type) {
	case *gnmipb.TypedValue_AnyVal, *gnmipb.TypedValue_ProtoBytes, *gnmipb.TypedValue_AsciiVal:
		return true
	}
	return false
}

// maskTyped is the mask as a value.
func (s *cSens) maskTyped() *gnmipb.TypedValue {
	return &gnmipb.TypedValue{Value: &gnmipb.TypedValue_StringVal{StringVal: s.mask}}
}

// convertNotification applies masking and conversions to a reply or a
// Subscribe update (client view).
func (t *cTarget) convertNotification(n *gnmipb.Notification) *gnmipb.Notification {
	return t.convertNotificationState(n, nil)
}

// convertNotificationState is convertNotification with the masked-entry
// numbering of a stream (nil: for this notification only).
func (t *cTarget) convertNotificationState(n *gnmipb.Notification, st *maskState) *gnmipb.Notification {
	if n == nil || (len(t.convs) == 0 && t.sens == nil) {
		return n
	}
	// element paths, or fields this proxy doesn't know (an alias from an
	// older gNMI version): the leaf paths are unknown, fail closed
	if t.sens != nil && (notifUsesElement(n) || len(n.ProtoReflect().GetUnknown()) > 0) {
		return t.maskAll(n)
	}
	if st == nil {
		st = newMaskState()
	}
	prefix := n.GetPrefix()
	mprefix, changed := t.sens.maskPath(nil, prefix)
	if changed {
		// entries masked in the prefix are numbered like those in paths
		mprefix = t.sens.dedupe(st, nil, nil, prefix, mprefix)
	}
	var ups []*gnmipb.Update
	for _, u := range n.GetUpdate() {
		mpath, kch, above := t.sens.maskPathAbove(prefix, u.GetPath())
		var val *gnmipb.TypedValue
		var extras []extra
		var ch bool
		if above {
			// below a sensitive container, list or entry: the whole value
			// (a leaf of it sent on its own, or a subtree) is masked
			if val, ch = t.sens.maskWhole(u.GetVal()); ch {
				t.countMasked()
			}
		} else {
			val, extras, _, ch = t.convertValue(posMasked(prefix, u.GetPath(), mprefix, mpath, t.sens, t.lazyShow()), u.GetVal(), false)
		}
		if kch {
			mpath = t.sens.dedupe(st, mprefix, prefix, u.GetPath(), mpath)
		}
		dropValue := false
		if t.sens != nil && u.GetValue() != nil {
			// the deprecated Value field: opaque bytes, fail closed
			if u.GetVal() == nil {
				val, ch = t.sens.maskTyped(), true
				t.countMasked()
			} else {
				dropValue = true // Val says it; Value is not passed on
			}
		}
		if !ch && !kch && !dropValue {
			ups = append(ups, u)
			continue
		}
		changed = true
		// shallow: only Path and Val change, the rest is shared
		nu := &gnmipb.Update{Path: mpath, Val: u.GetVal(), Value: u.GetValue(), Duplicates: u.GetDuplicates()}
		if ch {
			nu.Val = val
		}
		if ch || dropValue {
			nu.Value = nil
		}
		ups = append(ups, nu)
		for _, e := range extras {
			if len(mpath.GetElem()) == 0 {
				if debugOn() {
					slog.Debug("Converted copy skipped: the leaf is in the prefix", "target", t.Name, "path", pathString(mprefix, mpath))
				}
				continue
			}
			last := mpath.GetElem()[len(mpath.GetElem())-1].GetName()
			ups = append(ups, &gnmipb.Update{Path: renameLast(mpath, prefixOf(last)+e.name), Val: e.val.(*gnmipb.TypedValue), Duplicates: u.GetDuplicates()})
		}
	}
	var dels []*gnmipb.Path
	for _, d := range n.GetDelete() {
		md, kch := t.sens.maskPath(prefix, d)
		if kch {
			md = t.sens.dedupe(st, mprefix, prefix, d, md)
			changed = true
		}
		dels = append(dels, md)
		if len(d.GetElem()) == 0 || len(t.convs) == 0 {
			continue
		}
		at := posMasked(prefix, d, mprefix, md, t.sens, t.lazyShow())
		for _, c := range t.convs {
			if c.As != "" && c.selects(at) && !t.sens.matches(at.path) {
				last := md.GetElem()[len(md.GetElem())-1].GetName()
				dels = append(dels, renameLast(md, prefixOf(last)+c.siblingName(at.name)))
				changed = true
			}
		}
	}
	if !changed {
		return n
	}
	q := shallowNotif(n)
	q.Prefix, q.Update, q.Delete = mprefix, ups, dels
	return q
}

// notifUsesElement: a path in n uses the deprecated element field.
func notifUsesElement(n *gnmipb.Notification) bool {
	if usesElement(n.GetPrefix()) || usesElement(n.GetDelete()...) {
		return true
	}
	for _, u := range n.GetUpdate() {
		if usesElement(u.GetPath()) {
			return true
		}
	}
	return false
}

// maskAll masks every value of n: its paths use the deprecated element
// field, or it has fields this proxy doesn't know, so masking can't tell
// what is sensitive and fails closed. The copy is new: no unknown fields,
// sensitive list keys masked, element paths dropped.
func (t *cTarget) maskAll(n *gnmipb.Notification) *gnmipb.Notification {
	slog.Warn("Masked a whole notification: its paths use the deprecated element field, or it has fields this proxy doesn't know", "target", t.Name)
	clean := func(p *gnmipb.Path) *gnmipb.Path {
		if p == nil {
			return nil
		}
		return &gnmipb.Path{Origin: p.GetOrigin(), Elem: p.GetElem(), Target: p.GetTarget()}
	}
	prefix := clean(n.GetPrefix())
	mprefix, _ := t.sens.maskPath(nil, prefix)
	q := &gnmipb.Notification{Timestamp: n.GetTimestamp(), Prefix: mprefix, Atomic: n.GetAtomic()}
	for _, u := range n.GetUpdate() {
		mp, _ := t.sens.maskPath(prefix, clean(u.GetPath()))
		q.Update = append(q.Update, &gnmipb.Update{Path: mp, Val: t.sens.maskTyped(), Duplicates: u.GetDuplicates()})
		t.countMasked()
	}
	for _, d := range n.GetDelete() {
		md, _ := t.sens.maskPath(prefix, clean(d))
		q.Delete = append(q.Delete, md)
	}
	return q
}

// reverseUpdate converts the value of a Set update back to the device's.
func (t *cTarget) reverseUpdate(prefix *gnmipb.Path, u *gnmipb.Update) *gnmipb.Update {
	if u == nil || !t.hasReverse() {
		return u
	}
	at := posOf(prefix, u.GetPath(), t.sens)
	val, _, name, changed := t.convertValue(at, u.GetVal(), true)
	if !changed {
		return u
	}
	q := &gnmipb.Update{Path: u.GetPath(), Val: val, Duplicates: u.GetDuplicates()}
	if name != at.name && len(q.GetPath().GetElem()) > 0 {
		last := q.GetPath().GetElem()[len(q.GetPath().GetElem())-1].GetName()
		q.Path = renameLast(q.GetPath(), prefixOf(last)+name)
	}
	return q
}

// reverseDelete points a Set delete of a converted copy at the original leaf.
func (t *cTarget) reverseDelete(prefix, d *gnmipb.Path) *gnmipb.Path {
	if !t.hasReverse() || len(d.GetElem()) == 0 {
		return d
	}
	at := posOf(prefix, d, t.sens)
	for _, c := range t.convs {
		if !c.Reverse {
			continue
		}
		if orig, ok := c.originalName(at.name); ok && c.selects(at.renamed(orig)) {
			last := d.GetElem()[len(d.GetElem())-1].GetName()
			return renameLast(d, prefixOf(last)+orig)
		}
	}
	return d
}

// siblingRequest reports whether p names a converted copy (conversion "as"
// with {{.name}}); it returns the copy's name and the original leaf's path.
func (t *cTarget) siblingRequest(prefix, p *gnmipb.Path) (string, *gnmipb.Path, bool) {
	if len(t.convs) == 0 || len(p.GetElem()) == 0 {
		return "", nil, false
	}
	last := p.GetElem()[len(p.GetElem())-1].GetName()
	name := stripPrefix(last)
	for _, c := range t.convs {
		orig, ok := c.originalName(name)
		if !ok {
			continue
		}
		op := renameLast(p, prefixOf(last)+orig)
		if at := posOf(prefix, op, t.sens); c.selects(at) && !t.sens.matches(at.path) {
			return name, op, true
		}
	}
	return "", nil, false
}

// keepLeaf keeps only the updates for the leaf name (the converted copy a
// client asked for); unchanged if there is none.
func keepLeaf(n *gnmipb.Notification, name string) *gnmipb.Notification {
	var keep []*gnmipb.Update
	for _, u := range n.GetUpdate() {
		if el := u.GetPath().GetElem(); len(el) > 0 && stripPrefix(el[len(el)-1].GetName()) == name {
			keep = append(keep, u)
		}
	}
	if len(keep) == 0 {
		return n
	}
	q := shallowNotif(n)
	q.Update = keep
	return q
}

// dropLeaves removes the updates whose full path is in hide.
func dropLeaves(n *gnmipb.Notification, hide map[string]bool) *gnmipb.Notification {
	var keep []*gnmipb.Update
	for _, u := range n.GetUpdate() {
		if !hide[pathString(n.GetPrefix(), u.GetPath())] {
			keep = append(keep, u)
		}
	}
	if len(keep) == len(n.GetUpdate()) {
		return n
	}
	q := shallowNotif(n)
	q.Update = keep
	return q
}

// shallowNotif copies a notification's fields, not what they point to:
// callers replace whole fields, so the deep copy of proto.Clone isn't needed.
func shallowNotif(n *gnmipb.Notification) *gnmipb.Notification {
	q := &gnmipb.Notification{Timestamp: n.GetTimestamp(), Prefix: n.GetPrefix(), Update: n.GetUpdate(), Delete: n.GetDelete(), Atomic: n.GetAtomic()}
	// fields this version doesn't know stay, so masking can still see them
	if u := n.ProtoReflect().GetUnknown(); len(u) > 0 {
		q.ProtoReflect().SetUnknown(u)
	}
	return q
}
