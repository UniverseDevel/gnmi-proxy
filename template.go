package main

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"text/template"
	"text/template/parse"
)

// maxTemplateOut caps what one template run may write.
const maxTemplateOut = 64 << 10

// parseTemplate parses a config template and checks it can't run for long:
// range only over .vars or .keys, no range inside a range, and no
// define/template/block (which could recurse). The data is small (target,
// vars, the leaf), so such a template finishes quickly; its output is
// capped as well.
func parseTemplate(name, text, missing string) (*template.Template, error) {
	t, err := template.New(name).Funcs(safeFuncs).Option("missingkey=" + missing).Parse(text)
	if err != nil {
		return nil, err
	}
	if len(t.Templates()) > 1 {
		return nil, fmt.Errorf("define and block are not allowed in a template")
	}
	if t.Tree != nil {
		if err := checkNode(t.Tree.Root, 0); err != nil {
			return nil, err
		}
	}
	return t, nil
}

func checkNode(n parse.Node, ranges int) error {
	switch x := n.(type) {
	case *parse.ListNode:
		if x == nil {
			return nil
		}
		for _, c := range x.Nodes {
			if err := checkNode(c, ranges); err != nil {
				return err
			}
		}
	case *parse.TemplateNode:
		return fmt.Errorf("{{template}} is not allowed in a template")
	case *parse.RangeNode:
		if ranges > 0 {
			return fmt.Errorf("range inside a range is not allowed in a template")
		}
		if !plainPipe(x.Pipe) {
			return fmt.Errorf("range only over .vars or .keys")
		}
		if err := checkNode(x.List, ranges+1); err != nil {
			return err
		}
		return checkNode(x.ElseList, ranges)
	case *parse.IfNode:
		if err := checkNode(x.List, ranges); err != nil {
			return err
		}
		return checkNode(x.ElseList, ranges)
	case *parse.WithNode:
		if err := checkNode(x.List, ranges); err != nil {
			return err
		}
		return checkNode(x.ElseList, ranges)
	}
	return nil
}

// plainPipe: the pipe is just .vars or .keys, the maps of strings in the
// data. Anything else (a variable, a function's result, a number) might be
// an integer, and range over an integer could run for a very long time.
func plainPipe(p *parse.PipeNode) bool {
	if p == nil || len(p.Cmds) != 1 || len(p.Cmds[0].Args) != 1 {
		return false
	}
	f, ok := p.Cmds[0].Args[0].(*parse.FieldNode)
	return ok && len(f.Ident) == 1 && (f.Ident[0] == "vars" || f.Ident[0] == "keys")
}

var errTemplateOut = errors.New("template output over 64 KiB")

// bigVerb finds a printf width or precision that is computed (*) or has four
// digits or more: "%01000000d" would build a megabyte before the output cap
// could see it.
var bigVerb = regexp.MustCompile(`%[^a-zA-Z%]*?(\*|\d{4,})`)

// safeFuncs replaces the built-ins that build text with ones that check the
// size first: the 64 KiB cap on the output only sees what is written, and a
// variable or a nested call could otherwise double a string again and again
// (or printf repeat an argument with %[1]s) before anything is written.
var safeFuncs = template.FuncMap{
	"print": func(args ...any) (string, error) {
		if err := fits(argLen(args)); err != nil {
			return "", err
		}
		return fmt.Sprint(args...), nil
	},
	"println": func(args ...any) (string, error) {
		if err := fits(argLen(args) + len(args)); err != nil {
			return "", err
		}
		return fmt.Sprintln(args...), nil
	},
	"printf": func(format string, args ...any) (string, error) {
		if bigVerb.MatchString(format) {
			return "", fmt.Errorf("printf: widths and precisions up to 999 only")
		}
		// each verb prints one argument (at most the longest) and its padding
		verbs := strings.Count(format, "%")
		longest := 0
		for _, a := range args {
			longest = max(longest, valueLen(a))
		}
		if err := fits(len(format) + verbs*(longest+999)); err != nil {
			return "", err
		}
		return fmt.Sprintf(format, args...), nil
	},
	// escaping grows text up to 6 times (a byte becomes \u00XX or &#34;)
	"html":     escaper(template.HTMLEscaper),
	"js":       escaper(template.JSEscaper),
	"urlquery": escaper(template.URLQueryEscaper),
}

func escaper(f func(...any) string) func(...any) (string, error) {
	return func(args ...any) (string, error) {
		if err := fits(6 * argLen(args)); err != nil {
			return "", err
		}
		return f(args...), nil
	}
}

func fits(n int) error {
	if n > maxTemplateOut {
		return errTemplateOut
	}
	return nil
}

func argLen(args []any) int {
	n := 0
	for _, a := range args {
		n += valueLen(a)
	}
	return n
}

// valueLen is about how long a value prints: strings and byte slices by
// their length, maps and slices by their items, anything else is short.
func valueLen(v any) int {
	switch x := v.(type) {
	case string:
		return len(x)
	case []byte:
		return len(x)
	case map[string]string:
		n := 0
		for k, s := range x {
			n += len(k) + len(s) + 2
		}
		return n
	case map[string]any:
		n := 0
		for k, s := range x {
			n += len(k) + valueLen(s) + 2
		}
		return n
	case []any:
		n := 0
		for _, s := range x {
			n += valueLen(s) + 1
		}
		return n
	case []string:
		n := 0
		for _, s := range x {
			n += len(s) + 1
		}
		return n
	}
	return 64
}

// capped is a buffer that refuses to grow past maxTemplateOut.
type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if c.Len()+len(p) > maxTemplateOut {
		return 0, errTemplateOut
	}
	return c.Buffer.Write(p)
}
