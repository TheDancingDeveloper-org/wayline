package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// maxFileBytes caps one rules file, local or fetched.
const maxFileBytes = 4 << 20

// List is a named list of items. Items that name another list are expanded
// when the list is resolved.
type List struct {
	Name  string
	Items []string
}

// Macro is a named condition fragment. The plugin keeps it for the catalogue
// and does not evaluate it.
type Macro struct {
	Name      string
	Condition string
}

// Rule is one rule after overrides and appends.
type Rule struct {
	Name       string
	Desc       string
	Condition  string
	Priority   string
	Tags       []string
	Source     string
	Enabled    bool
	Collection string // file stem of the file that first defined it
}

// RuleSet is the merged content of every loaded file, in load order.
type RuleSet struct {
	Lists  map[string]*List
	Macros map[string]*Macro
	Rules  map[string]*Rule
	order  []string
}

// NewRuleSet returns an empty set.
func NewRuleSet() *RuleSet {
	return &RuleSet{Lists: map[string]*List{}, Macros: map[string]*Macro{}, Rules: map[string]*Rule{}}
}

// RuleList returns the rules in definition order.
func (s *RuleSet) RuleList() []*Rule {
	out := make([]*Rule, 0, len(s.order))
	for _, n := range s.order {
		out = append(out, s.Rules[n])
	}
	return out
}

// entry is one top-level YAML item. Fields are pointers or nodes so an absent
// key differs from an empty value.
type entry struct {
	List      string               `yaml:"list"`
	Macro     string               `yaml:"macro"`
	Rule      string               `yaml:"rule"`
	Items     []yaml.Node          `yaml:"items"`
	Condition *string              `yaml:"condition"`
	Desc      *string              `yaml:"desc"`
	Priority  *string              `yaml:"priority"`
	Source    *string              `yaml:"source"`
	Tags      []string             `yaml:"tags"`
	Enabled   *bool                `yaml:"enabled"`
	Append    *bool                `yaml:"append"`
	Override  map[string]yaml.Node `yaml:"override"`
}

// ParseFile merges one YAML document into the set. collection names the
// ruleset the file's rules belong to. A malformed document returns an error
// and leaves the set as it was.
func (s *RuleSet) ParseFile(collection string, data []byte) error {
	var entries []entry
	if err := yaml.Unmarshal(data, &entries); err != nil {
		return fmt.Errorf("%s: invalid YAML", collection)
	}
	// Apply onto a copy so a bad entry leaves the set untouched.
	next := s.clone()
	for i, e := range entries {
		if err := next.apply(collection, e); err != nil {
			return fmt.Errorf("%s: entry %d: %w", collection, i, err)
		}
	}
	*s = *next
	return nil
}

func (s *RuleSet) clone() *RuleSet {
	n := NewRuleSet()
	for k, v := range s.Lists {
		c := *v
		c.Items = append([]string(nil), v.Items...)
		n.Lists[k] = &c
	}
	for k, v := range s.Macros {
		c := *v
		n.Macros[k] = &c
	}
	for k, v := range s.Rules {
		c := *v
		c.Tags = append([]string(nil), v.Tags...)
		n.Rules[k] = &c
	}
	n.order = append([]string(nil), s.order...)
	return n
}

func (e entry) overrides(field string) string {
	n, ok := e.Override[field]
	if !ok {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(n.Value))
}

func (e entry) appends() bool { return e.Append != nil && *e.Append }

func itemStrings(nodes []yaml.Node) ([]string, error) {
	out := make([]string, 0, len(nodes))
	for _, n := range nodes {
		if n.Kind != yaml.ScalarNode {
			// Falco allows nested sequences; flatten them.
			var inner []yaml.Node
			if err := n.Decode(&inner); err != nil {
				return nil, errors.New("list item is not a scalar")
			}
			sub, err := itemStrings(inner)
			if err != nil {
				return nil, err
			}
			out = append(out, sub...)
			continue
		}
		out = append(out, strings.TrimSpace(n.Value))
	}
	return out, nil
}

func (s *RuleSet) apply(collection string, e entry) error {
	switch {
	case e.List != "":
		items, err := itemStrings(e.Items)
		if err != nil {
			return err
		}
		cur := s.Lists[e.List]
		if cur != nil && (e.appends() || e.overrides("items") == "append") {
			cur.Items = append(cur.Items, items...)
			return nil
		}
		s.Lists[e.List] = &List{Name: e.List, Items: items}
	case e.Macro != "":
		cond := deref(e.Condition)
		cur := s.Macros[e.Macro]
		if cur != nil && (e.appends() || e.overrides("condition") == "append") {
			cur.Condition = strings.TrimSpace(cur.Condition + " " + cond)
			return nil
		}
		s.Macros[e.Macro] = &Macro{Name: e.Macro, Condition: cond}
	case e.Rule != "":
		s.applyRule(collection, e)
	}
	// Entries such as required_engine_version carry no list, macro or rule.
	return nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

func (s *RuleSet) applyRule(collection string, e entry) {
	cur := s.Rules[e.Rule]
	if cur == nil {
		r := &Rule{Name: e.Rule, Desc: deref(e.Desc), Condition: deref(e.Condition), Priority: deref(e.Priority),
			Tags: e.Tags, Source: deref(e.Source), Enabled: true, Collection: collection}
		if r.Source == "" {
			r.Source = "syscall"
		}
		if e.Enabled != nil {
			r.Enabled = *e.Enabled
		}
		s.Rules[e.Rule] = r
		s.order = append(s.order, e.Rule)
		return
	}
	// override: {field: append|replace}; legacy `append: true` appends the
	// condition; a bare `enabled:` entry toggles the rule.
	merge := func(field string, old *string, val *string) {
		if val == nil {
			return
		}
		switch {
		case e.overrides(field) == "append", e.appends() && field == "condition":
			*old = strings.TrimSpace(*old + " " + *val)
		case e.overrides(field) == "replace", len(e.Override) == 0 && !e.appends():
			*old = *val
		}
	}
	merge("condition", &cur.Condition, e.Condition)
	merge("desc", &cur.Desc, e.Desc)
	merge("priority", &cur.Priority, e.Priority)
	if e.Enabled != nil {
		cur.Enabled = *e.Enabled
	}
	if len(e.Tags) > 0 {
		switch e.overrides("tags") {
		case "append":
			cur.Tags = append(cur.Tags, e.Tags...)
		case "replace":
			cur.Tags = e.Tags
		default:
			if e.appends() {
				cur.Tags = append(cur.Tags, e.Tags...)
			}
		}
	}
}

// ResolveList returns the items of a list with nested list references
// expanded. A missing list gives nil; reference cycles are cut.
func (s *RuleSet) ResolveList(name string) []string {
	return s.resolve(name, map[string]bool{})
}

func (s *RuleSet) resolve(name string, seen map[string]bool) []string {
	l := s.Lists[name]
	if l == nil || seen[name] {
		return nil
	}
	seen[name] = true
	defer delete(seen, name)
	var out []string
	for _, it := range l.Items {
		if _, ok := s.Lists[it]; ok {
			out = append(out, s.resolve(it, seen)...)
			continue
		}
		out = append(out, it)
	}
	return out
}

// ResolvePorts resolves a list into ports; a "lo-hi" item is a range and
// non-numeric items are skipped.
func (s *RuleSet) ResolvePorts(name string) []PortRange {
	var out []PortRange
	for _, it := range s.ResolveList(name) {
		if pr, ok := parsePortRange(it); ok {
			out = append(out, pr)
		}
	}
	return out
}

// PortRange is an inclusive port range.
type PortRange struct{ Lo, Hi int }

// Contains reports whether p is in the range.
func (r PortRange) Contains(p int) bool { return p >= r.Lo && p <= r.Hi }

func parsePortRange(s string) (PortRange, bool) {
	lo, hi, isRange := strings.Cut(strings.TrimSpace(s), "-")
	a, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil || a < 0 || a > 65535 {
		return PortRange{}, false
	}
	if !isRange {
		return PortRange{a, a}, true
	}
	b, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil || b < a || b > 65535 {
		return PortRange{}, false
	}
	return PortRange{a, b}, true
}

// portIn reports whether p is in any range.
func portIn(rs []PortRange, p int) bool {
	for _, r := range rs {
		if r.Contains(p) {
			return true
		}
	}
	return false
}

var nonSlug = regexp.MustCompile(`[^a-z0-9]+`)

// slug turns a rule name into a stable identifier part.
func slug(s string) string {
	return strings.Trim(nonSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
}

// collectionOf names a ruleset after its file: "falco_rules.yaml" is "falco_rules".
func collectionOf(name string) string {
	base := filepath.Base(name)
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base = base[:i]
	}
	return strings.TrimSuffix(strings.TrimSuffix(base, ".yaml"), ".yml")
}

func isYAMLName(n string) bool {
	e := strings.ToLower(filepath.Ext(n))
	return e == ".yaml" || e == ".yml"
}

// SourceFile is one loaded rules file.
type SourceFile struct {
	Collection string
	Data       []byte
}

// ReadLocal reads the rules files named by files and every YAML file directly
// inside dir, in sorted order, each capped at maxFileBytes. Unreadable files
// are an error so a typo does not silently drop a ruleset.
func ReadLocal(dir string, files []string) ([]SourceFile, error) {
	var paths []string
	if dir != "" {
		ents, err := os.ReadDir(dir)
		if err != nil {
			return nil, errors.New("cannot read rules directory")
		}
		for _, e := range ents {
			if isYAMLName(e.Name()) {
				paths = append(paths, filepath.Join(dir, e.Name()))
			}
		}
		sort.SliceStable(paths, func(i, j int) bool {
			ri, rj := loadRank(paths[i]), loadRank(paths[j])
			if ri != rj {
				return ri < rj
			}
			return paths[i] < paths[j]
		})
	}
	paths = append(paths, files...)
	var out []SourceFile
	for _, p := range paths {
		b, err := readCapped(p)
		if err != nil {
			return nil, fmt.Errorf("cannot read rules file %s", filepath.Base(p))
		}
		out = append(out, SourceFile{Collection: collectionOf(p), Data: b})
	}
	return out, nil
}

// loadRank orders the upstream rulesets as Falco does (stable, incubating,
// sandbox) ahead of local files, so overrides see what they override.
func loadRank(path string) int {
	switch collectionOf(path) {
	case "falco_rules":
		return 0
	case "falco-incubating_rules":
		return 1
	case "falco-sandbox_rules":
		return 2
	}
	return 3
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fs.ErrInvalid
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, errors.New("file too large")
	}
	return b, nil
}

// BuildRuleSet parses files in order; later files override and append to
// earlier ones. A file that fails to parse is reported and skipped.
func BuildRuleSet(files []SourceFile) (*RuleSet, []error) {
	set := NewRuleSet()
	var errs []error
	for _, f := range files {
		if err := set.ParseFile(f.Collection, f.Data); err != nil {
			errs = append(errs, err)
		}
	}
	return set, errs
}
