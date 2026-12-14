package main

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/openconfig/goyang/pkg/yang"
)

// schema knows the key names of YANG lists, so that leaves inside JSON
// values get keyed paths (interface[name=Gi0/0/0/0]) like gNMI paths have.
// Lists are looked up by their path of element names without module
// prefixes, qualified by the top module when known.
type schema struct {
	keys      map[string][]string // "module:/a/b" and "/a/b"
	ambiguous map[string]bool     // "/a/b" with different keys in different modules
	types     map[string]string   // leaf base types, same forms; only withTypes
	tambig    map[string]bool
	withTypes bool
	override  map[string][]string // from listKeys, same forms
	print     string              // fingerprint of the settings and files
	files     int
	modules   int
	errors    int

	mu     sync.RWMutex
	warned map[string]bool
	full   atomic.Bool // maxWarned reached: callers skip building the key
}

func (s *schema) summary() string {
	if s == nil {
		return "none"
	}
	return fmt.Sprintf("%d files, %d modules, %d lists, %d list keys from the config, %d model errors",
		s.files, s.modules, s.lists(), len(s.override), s.errors)
}

func (s *schema) lists() int {
	n := 0
	for k := range s.keys {
		if strings.HasPrefix(k, "/") {
			n++
		}
	}
	return n
}

// listKeys returns the key names of the list at names (element names
// without prefixes) in module, or nil if unknown.
func (s *schema) listKeys(module string, names []string) []string {
	if s == nil {
		return nil
	}
	p := "/" + strings.Join(names, "/")
	if module != "" {
		if k, ok := s.override[module+":"+p]; ok {
			return k
		}
	}
	if k, ok := s.override[p]; ok {
		return k
	}
	if module != "" {
		if k, ok := s.keys[module+":"+p]; ok {
			return k
		}
	}
	if !s.ambiguous[p] {
		if k, ok := s.keys[p]; ok {
			return k
		}
	}
	if s.full.Load() {
		return nil
	}
	s.warnOnce(module+":"+p, "List keys unknown; its leaves are matched without keys (add the model to schema.dirs or the list to schema.listKeys)", "module", module, "list", p)
	return nil
}

// maxWarned bounds the paths warned about: they come from devices and
// clients, so without a limit the set could grow without end.
const maxWarned = 1000

// warnOnce logs msg the first time for key, for up to maxWarned keys.
func (s *schema) warnOnce(key, msg string, args ...any) {
	// the common case (already warned) only takes the read lock
	s.mu.RLock()
	done := s.warned[key]
	s.mu.RUnlock()
	if done {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.warned[key] {
		return
	}
	if len(s.warned) >= maxWarned {
		if !s.full.Swap(true) {
			slog.Warn("Too many unknown schema paths; not logging more of them", "limit", maxWarned)
		}
		return
	}
	s.warned[key] = true
	slog.Warn(msg, args...)
}

// leafType returns the YANG base type of the leaf at names, or "" if unknown.
func (s *schema) leafType(module string, names []string) string {
	if s == nil || !s.withTypes {
		return ""
	}
	p := "/" + strings.Join(names, "/")
	if module != "" {
		if ty, ok := s.types[module+":"+p]; ok {
			return ty
		}
	}
	if !s.tambig[p] {
		if ty, ok := s.types[p]; ok {
			return ty
		}
	}
	if s.full.Load() {
		return ""
	}
	s.warnOnce("type "+module+":"+p, "Leaf type unknown; yangType conversions skip it", "module", module, "leaf", p)
	return ""
}

// splitSchemaPath turns "[module:]a/b/c" (or "/a/mod:b/c") into the module
// and the element names without prefixes.
func splitSchemaPath(p string) (string, []string) {
	module := ""
	var names []string
	for i, e := range strings.Split(strings.Trim(p, "/"), "/") {
		if j := strings.Index(e, ":"); j >= 0 {
			if i == 0 {
				module = e[:j]
			}
			e = e[j+1:]
		}
		if e != "" {
			names = append(names, e)
		}
	}
	return module, names
}

// loadSchema reads the models in sc. If prev was built from the same
// settings and unchanged files, it is returned as is.
func loadSchema(sc SchemaConfig, dir string, prev *schema, withTypes bool) (*schema, error) {
	if len(sc.Dirs) == 0 && len(sc.ListKeys) == 0 {
		if len(sc.Modules) > 0 {
			return nil, fmt.Errorf("modules needs dirs")
		}
		return nil, nil
	}
	var dirs []string
	for _, d := range sc.Dirs {
		d = rel(dir, d)
		if fi, err := os.Stat(d); err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("dir %q: not a directory", d)
		}
		dirs = append(dirs, d)
	}
	files, print, err := yangFiles(dirs, sc)
	if err != nil {
		return nil, err
	}
	print += fmt.Sprintf("|types=%v", withTypes)
	if prev != nil && prev.print == print {
		return prev, nil
	}

	s := &schema{keys: map[string][]string{}, ambiguous: map[string]bool{}, override: map[string][]string{}, print: print, files: len(files), warned: map[string]bool{},
		types: map[string]string{}, tambig: map[string]bool{}, withTypes: withTypes && len(files) > 0}
	for p, k := range sc.ListKeys {
		module, names := splitSchemaPath(p)
		if len(names) == 0 || len(k) == 0 {
			return nil, fmt.Errorf("listKeys %q: needs a path and at least one key", p)
		}
		key := "/" + strings.Join(names, "/")
		if module != "" {
			key = module + ":" + key
		}
		s.override[key] = k
	}
	if len(files) == 0 {
		return s, nil
	}

	ms := yang.NewModules()
	// not AddPath: it splits on ":", which breaks Windows paths
	for _, d := range dirs {
		ms.Path = append(ms.Path, filepath.Join(d, "..."))
	}
	if len(sc.Modules) > 0 {
		for _, m := range sc.Modules {
			if err := ms.Read(m); err != nil {
				return nil, fmt.Errorf("module %s: %w", m, err)
			}
		}
	} else {
		for _, f := range files {
			if err := ms.Read(f); err != nil {
				s.errors++
				slog.Debug("YANG file not read", "file", f, "error", err)
			}
		}
	}
	errs := ms.Process()
	s.errors += len(errs)
	for i, e := range errs {
		if i == 5 {
			slog.Debug("More YANG errors not shown", "count", len(errs)-5)
			break
		}
		slog.Debug("YANG error", "error", e)
	}

	seen := map[*yang.Module]bool{}
	byPath := map[string]string{} // "/a/b" -> keys seen first
	typePath := map[string]string{}
	for _, m := range ms.Modules {
		if seen[m] {
			continue
		}
		seen[m] = true
		s.modules++
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.errors++
					slog.Debug("YANG module skipped", "module", m.Name, "error", r)
				}
			}()
			s.walk(yang.ToEntry(m), m.Name, nil, byPath, typePath)
		}()
	}
	if s.errors > 0 {
		slog.Warn("Some YANG models had errors; lists in them may lack keys (-v shows details)", "errors", s.errors)
	}
	return s, nil
}

func (s *schema) walk(e *yang.Entry, module string, names []string, byPath, typePath map[string]string) {
	for _, name := range sortedKeys(e.Dir) {
		c := e.Dir[name]
		if c.IsChoice() || c.IsCase() {
			s.walk(c, module, names, byPath, typePath)
			continue
		}
		n := append(append([]string{}, names...), c.Name)
		if s.withTypes && (c.IsLeaf() || c.IsLeafList()) && c.Type != nil {
			ty := c.Type.Kind.String()
			p := "/" + strings.Join(n, "/")
			s.types[module+":"+p] = ty
			if first, ok := typePath[p]; !ok {
				typePath[p] = ty
				s.types[p] = ty
			} else if first != ty {
				s.tambig[p] = true
			}
		}
		if c.IsList() && c.Key != "" {
			keys := strings.Fields(c.Key)
			p := "/" + strings.Join(n, "/")
			s.keys[module+":"+p] = keys
			if first, ok := byPath[p]; !ok {
				byPath[p] = c.Key
				s.keys[p] = keys
			} else if first != c.Key {
				s.ambiguous[p] = true
			}
		}
		if c.IsDir() {
			s.walk(c, module, n, byPath, typePath)
		}
	}
}

// yangFiles lists the .yang files under dirs and fingerprints them together
// with the settings.
func yangFiles(dirs []string, sc SchemaConfig) ([]string, string, error) {
	var files []string
	h := sha256.New()
	fmt.Fprintf(h, "%q|%q|", sc.Modules, sortedKeys(sc.ListKeys))
	for _, k := range sortedKeys(sc.ListKeys) {
		fmt.Fprintf(h, "%q;", sc.ListKeys[k])
	}
	for _, d := range dirs {
		err := filepath.WalkDir(d, func(p string, de fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if de.IsDir() || !strings.HasSuffix(p, ".yang") {
				return nil
			}
			fi, err := de.Info()
			if err != nil {
				return err
			}
			files = append(files, p)
			fmt.Fprintf(h, "%s|%d|%d;", p, fi.Size(), fi.ModTime().UnixNano())
			return nil
		})
		if err != nil {
			return nil, "", err
		}
	}
	sort.Strings(files)
	return files, fmt.Sprintf("%x", h.Sum(nil)), nil
}
