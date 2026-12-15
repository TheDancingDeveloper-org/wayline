package main

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// Kind is the telemetry a rule is evaluated against.
type Kind int

const (
	// KindNone marks a rule whose logsource Wayline has no telemetry for.
	KindNone Kind = iota
	// KindWeb rules read HTTP events.
	KindWeb
	// KindFlow rules read flow events.
	KindFlow
)

// Event is one telemetry record as Sigma field values. Get takes a lowercase
// Sigma field name and returns its value, "" when the record has none.
type Event interface {
	Get(field string) string
}

const (
	maxPatternLen = 4096
	maxRegexLen   = 1024
	maxValueLen   = 8192
	maxValues     = 10000
	maxCacheSize  = 20000
)

// WebEvent adapts an HTTP event.
type WebEvent struct{ plugin.HttpEvent }

// FlowView adapts a flow event.
type FlowView struct{ plugin.FlowEvent }

func port(p int) string {
	if p <= 0 {
		return ""
	}
	return strconv.Itoa(p)
}

// Get implements Event.
func (e WebEvent) Get(f string) string {
	switch f {
	case "cs-method", "method":
		return e.Method
	case "cs-uri", "c-uri":
		return e.Path
	case "cs-uri-stem", "c-uri-stem":
		stem, _, _ := strings.Cut(e.Path, "?")
		return stem
	case "cs-uri-query", "c-uri-query":
		_, q, _ := strings.Cut(e.Path, "?")
		return q
	case "cs-host", "r-dns", "cs-hostname", "host":
		return e.Host
	case "sc-status", "status":
		if e.Status == 0 {
			return ""
		}
		return strconv.Itoa(e.Status)
	case "c-ip", "src_ip", "clientip":
		return e.ClientIP
	case "sc-bytes":
		return strconv.FormatInt(e.Bytes, 10)
	}
	return ""
}

// Get implements Event.
func (e FlowView) Get(f string) string {
	switch f {
	case "src_ip", "source.ip", "sourceip":
		return e.SrcIP
	case "dst_ip", "destination.ip", "destinationip":
		return e.DstIP
	case "src_port", "source.port", "sourceport":
		return port(e.SrcPort)
	case "dst_port", "destination.port", "destinationport":
		return port(e.DstPort)
	case "proto", "protocol":
		return e.Protocol
	case "direction":
		return e.Direction
	}
	return ""
}

var webFields = fieldSet("cs-method", "method", "cs-uri", "c-uri", "cs-uri-stem", "c-uri-stem", "cs-uri-query", "c-uri-query",
	"cs-host", "r-dns", "cs-hostname", "host", "sc-status", "status", "c-ip", "src_ip", "clientip", "sc-bytes")

var flowFields = fieldSet("src_ip", "source.ip", "sourceip", "dst_ip", "destination.ip", "destinationip",
	"src_port", "source.port", "sourceport", "dst_port", "destination.port", "destinationport", "proto", "protocol", "direction")

func fieldSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// Compiled is a rule ready to evaluate, or a rule Wayline cannot evaluate
// with the reason why.
type Compiled struct {
	Rule        *SigmaRule
	Kind        Kind
	Evaluatable bool
	Reason      string

	cond func(*evalState) bool
}

type evalState struct {
	ev       Event
	searches map[string]*search
	memo     map[string]bool
}

// Compile turns a parsed rule into an evaluable one. It never fails: a rule
// it cannot evaluate comes back with Evaluatable false and a Reason.
func Compile(r *SigmaRule) *Compiled {
	c := &Compiled{Rule: r}
	fail := func(format string, a ...any) *Compiled {
		c.Evaluatable, c.Reason, c.cond = false, fmt.Sprintf(format, a...), nil
		return c
	}
	var fields map[string]bool
	c.Kind, fields = kindOf(r.LogSource)
	if c.Kind == KindNone {
		return fail("logsource %s is not available from Wayline telemetry", describeLogSource(r.LogSource))
	}
	det := r.Detection
	if _, ok := det["timeframe"]; ok {
		return fail("timeframe aggregation is not supported")
	}
	condText, err := conditionText(det["condition"])
	if err != nil {
		return fail("%v", err)
	}
	searches := map[string]*search{}
	searchErrs := map[string]error{}
	var names []string
	for name, v := range det {
		if name == "condition" {
			continue
		}
		names = append(names, name)
		s, err := compileSearch(v, fields)
		if err != nil {
			searchErrs[name] = err
			continue
		}
		searches[name] = s
	}
	sort.Strings(names)
	p := &condParser{toks: tokenize(condText), names: names, errs: searchErrs}
	if p.err == nil && len(p.toks) == 0 {
		return fail("empty condition")
	}
	node := p.parseOr()
	if p.err == nil && p.pos < len(p.toks) {
		if p.toks[p.pos] == "|" {
			p.fail("aggregation in condition is not supported")
		} else {
			p.fail("unexpected %q in condition", p.toks[p.pos])
		}
	}
	if p.err != nil {
		return fail("%v", p.err)
	}
	c.Evaluatable = true
	c.cond = func(st *evalState) bool { return node(st) }
	c.searchTable(searches)
	return c
}

func (c *Compiled) searchTable(s map[string]*search) {
	inner := c.cond
	c.cond = func(st *evalState) bool {
		st.searches = s
		return inner(st)
	}
}

// Match reports whether ev satisfies the rule. A rule that is not evaluatable
// or an event of another kind never matches.
func (c *Compiled) Match(ev Event) bool {
	if !c.Evaluatable {
		return false
	}
	switch ev.(type) {
	case WebEvent:
		if c.Kind != KindWeb {
			return false
		}
	case FlowView:
		if c.Kind != KindFlow {
			return false
		}
	}
	return c.cond(&evalState{ev: ev, memo: map[string]bool{}})
}

func kindOf(ls LogSource) (Kind, map[string]bool) {
	switch {
	case ls.Category == "webserver" || ls.Category == "proxy":
		if ls.Product == "windows" && ls.Category != "proxy" {
			return KindNone, nil
		}
		return KindWeb, webFields
	case ls.Category == "" && (ls.Product == "apache" || ls.Product == "nginx"):
		return KindWeb, webFields
	case ls.Category == "firewall":
		return KindFlow, flowFields
	case ls.Category == "network_connection" && ls.Product == "":
		return KindFlow, flowFields
	}
	return KindNone, nil
}

func describeLogSource(ls LogSource) string {
	var parts []string
	for _, kv := range [][2]string{{"category", ls.Category}, {"product", ls.Product}, {"service", ls.Service}} {
		if kv[1] != "" {
			parts = append(parts, kv[0]+"="+kv[1])
		}
	}
	if len(parts) == 0 {
		return "(none)"
	}
	return strings.Join(parts, " ")
}

func conditionText(v any) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case []any:
		var parts []string
		for _, e := range x {
			s, ok := e.(string)
			if !ok {
				return "", errors.New("condition list holds a non-string")
			}
			parts = append(parts, "("+s+")")
		}
		if len(parts) == 0 {
			return "", errors.New("empty condition")
		}
		return strings.Join(parts, " or "), nil
	}
	return "", errors.New("detection has no condition")
}

// ---- searches ----

// search is a Sigma search identifier: alternatives (OR), each a set of
// field matchers (AND).
type search struct {
	alts [][]*fieldMatcher
}

func (s *search) match(ev Event) bool {
	for _, alt := range s.alts {
		ok := true
		for _, m := range alt {
			if !m.match(ev) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func compileSearch(v any, fields map[string]bool) (*search, error) {
	switch x := v.(type) {
	case map[string]any:
		alt, err := compileMap(x, fields)
		if err != nil {
			return nil, err
		}
		return &search{alts: [][]*fieldMatcher{alt}}, nil
	case []any:
		if len(x) == 0 {
			return nil, errors.New("empty search")
		}
		s := &search{}
		for _, e := range x {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, errors.New("keyword searches are not supported")
			}
			alt, err := compileMap(m, fields)
			if err != nil {
				return nil, err
			}
			s.alts = append(s.alts, alt)
		}
		return s, nil
	}
	return nil, errors.New("keyword searches are not supported")
}

func compileMap(m map[string]any, fields map[string]bool) ([]*fieldMatcher, error) {
	if len(m) == 0 {
		return nil, errors.New("empty selection")
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []*fieldMatcher
	for _, k := range keys {
		fm, err := compileField(k, m[k], fields)
		if err != nil {
			return nil, err
		}
		out = append(out, fm)
	}
	return out, nil
}

type fieldMatcher struct {
	field string
	all   bool
	preds []func(val string) bool
}

func (m *fieldMatcher) match(ev Event) bool {
	val := ev.Get(m.field)
	if len(val) > maxValueLen {
		val = val[:maxValueLen]
	}
	for _, p := range m.preds {
		ok := p(val)
		if m.all && !ok {
			return false
		}
		if !m.all && ok {
			return true
		}
	}
	return m.all
}

type modifiers struct {
	op                  string // "", contains, startswith, endswith, re, cidr, exists, lt, lte, gt, gte
	all, cased, windash bool
	reFlags             string
}

func compileField(spec string, raw any, fields map[string]bool) (*fieldMatcher, error) {
	parts := strings.Split(spec, "|")
	name := strings.ToLower(strings.TrimSpace(parts[0]))
	if !fields[name] {
		return nil, fmt.Errorf("field %s is not available from Wayline telemetry", parts[0])
	}
	var mod modifiers
	for _, p := range parts[1:] {
		switch p = strings.ToLower(strings.TrimSpace(p)); p {
		case "all":
			mod.all = true
		case "cased":
			mod.cased = true
		case "windash":
			mod.windash = true
		case "contains", "startswith", "endswith", "re", "cidr", "exists", "lt", "lte", "gt", "gte":
			if mod.op != "" {
				return nil, errors.New("conflicting modifiers on " + name)
			}
			mod.op = p
		case "i", "m", "s":
			mod.reFlags += p
		default:
			return nil, fmt.Errorf("modifier %s is not supported", p)
		}
	}
	if mod.reFlags != "" && mod.op != "re" {
		return nil, errors.New("regex flag without |re")
	}
	var vals []any
	switch x := raw.(type) {
	case []any:
		vals = x
	default:
		vals = []any{x}
	}
	if len(vals) == 0 || len(vals) > maxValues {
		return nil, errors.New("selection value list is empty or too long")
	}
	fm := &fieldMatcher{field: name, all: mod.all}
	if mod.op == "exists" {
		b, ok := raw.(bool)
		if !ok {
			return nil, errors.New("exists needs true or false")
		}
		fm.preds = []func(string) bool{func(v string) bool { return (v != "") == b }}
		return fm, nil
	}
	for _, v := range vals {
		p, err := compileValue(v, mod)
		if err != nil {
			return nil, err
		}
		fm.preds = append(fm.preds, p)
	}
	return fm, nil
}

func scalar(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int, int64, uint64, float64, bool:
		return fmt.Sprint(x), true
	}
	return "", false
}

func compileValue(v any, mod modifiers) (func(string) bool, error) {
	if v == nil {
		return func(s string) bool { return s == "" }, nil
	}
	s, ok := scalar(v)
	if !ok {
		return nil, errors.New("selection values must be scalars")
	}
	switch mod.op {
	case "re":
		if len(s) > maxRegexLen {
			return nil, errors.New("regular expression too long")
		}
		expr := s
		if mod.reFlags != "" {
			expr = "(?" + mod.reFlags + ")" + s
		}
		re, err := cachedRegexp(expr)
		if err != nil {
			return nil, errors.New("invalid regular expression")
		}
		return re.MatchString, nil
	case "cidr":
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, errors.New("invalid cidr value")
			}
			pfx = netip.PrefixFrom(a, a.BitLen())
		}
		pfx = pfx.Masked()
		return func(val string) bool {
			a, err := netip.ParseAddr(val)
			return err == nil && pfx.Contains(a.Unmap())
		}, nil
	case "lt", "lte", "gt", "gte":
		want, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, errors.New("numeric comparison needs a number")
		}
		return func(val string) bool {
			got, err := strconv.ParseFloat(val, 64)
			if err != nil {
				return false
			}
			switch mod.op {
			case "lt":
				return got < want
			case "lte":
				return got <= want
			case "gt":
				return got > want
			}
			return got >= want
		}, nil
	}
	if len(s) > maxPatternLen {
		return nil, errors.New("pattern too long")
	}
	variants := []string{s}
	if mod.windash {
		variants = windashVariants(s)
	}
	var preds []func(string) bool
	for _, vs := range variants {
		p, err := compilePattern(vs, mod)
		if err != nil {
			return nil, err
		}
		preds = append(preds, p)
	}
	if len(preds) == 1 {
		return preds[0], nil
	}
	return func(val string) bool {
		for _, p := range preds {
			if p(val) {
				return true
			}
		}
		return false
	}, nil
}

// windashVariants returns s with every dash-like character swapped between
// the forms Windows command lines accept: "-", "/", en dash, em dash and
// horizontal bar.
func windashVariants(s string) []string {
	forms := []string{"-", "/", "–", "—", "―"}
	dash := regexp.MustCompile(`[-/\x{2013}\x{2014}\x{2015}]`)
	if !dash.MatchString(s) {
		return []string{s}
	}
	out := make([]string, 0, len(forms))
	for _, f := range forms {
		out = append(out, dash.ReplaceAllLiteralString(s, f))
	}
	return out
}

type segment struct {
	lit  string
	kind byte // 0 literal, '*' any run, '?' any one
}

// parseWildcards splits a Sigma value on its unescaped * and ? wildcards.
func parseWildcards(s string) (segs []segment, wild bool) {
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			segs = append(segs, segment{lit: lit.String()})
			lit.Reset()
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\'):
			lit.WriteByte(s[i+1])
			i++
		case c == '*' || c == '?':
			flush()
			segs = append(segs, segment{kind: c})
			wild = true
		default:
			lit.WriteByte(c)
		}
	}
	flush()
	return segs, wild
}

func compilePattern(s string, mod modifiers) (func(string) bool, error) {
	segs, wild := parseWildcards(s)
	if !wild {
		var lit string
		for _, sg := range segs {
			lit += sg.lit
		}
		if !mod.cased {
			lit = strings.ToLower(lit)
		}
		norm := func(v string) string {
			if mod.cased {
				return v
			}
			return strings.ToLower(v)
		}
		switch mod.op {
		case "contains":
			return func(v string) bool { return strings.Contains(norm(v), lit) }, nil
		case "startswith":
			return func(v string) bool { return strings.HasPrefix(norm(v), lit) }, nil
		case "endswith":
			return func(v string) bool { return strings.HasSuffix(norm(v), lit) }, nil
		}
		return func(v string) bool { return norm(v) == lit }, nil
	}
	var b strings.Builder
	b.WriteString("(?s")
	if !mod.cased {
		b.WriteString("i")
	}
	b.WriteString(")")
	if mod.op != "contains" && mod.op != "endswith" {
		b.WriteString("^")
	}
	for _, sg := range segs {
		switch sg.kind {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(sg.lit))
		}
	}
	if mod.op != "contains" && mod.op != "startswith" {
		b.WriteString("$")
	}
	re, err := cachedRegexp(b.String())
	if err != nil {
		return nil, errors.New("invalid wildcard pattern")
	}
	return re.MatchString, nil
}

var (
	reMu    sync.Mutex
	reCache = map[string]*regexp.Regexp{}
)

// cachedRegexp compiles expr once and shares it across rules. Go's RE2 runs
// in linear time, so a hostile pattern cannot cause catastrophic backtracking.
func cachedRegexp(expr string) (*regexp.Regexp, error) {
	reMu.Lock()
	defer reMu.Unlock()
	if re, ok := reCache[expr]; ok {
		return re, nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	if len(reCache) < maxCacheSize {
		reCache[expr] = re
	}
	return re, nil
}

// ---- conditions ----

func tokenize(s string) []string {
	var toks []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			toks = append(toks, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		switch r {
		case ' ', '\t', '\n', '\r':
			flush()
		case '(', ')', '|':
			flush()
			toks = append(toks, string(r))
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return toks
}

type condParser struct {
	toks  []string
	pos   int
	names []string
	errs  map[string]error
	err   error
	depth int
}

type node = func(*evalState) bool

func (p *condParser) fail(format string, a ...any) node {
	if p.err == nil {
		p.err = fmt.Errorf(format, a...)
	}
	return func(*evalState) bool { return false }
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) isWord(w string) bool { return strings.EqualFold(p.peek(), w) }

func (p *condParser) parseOr() node {
	left := p.parseAnd()
	for p.err == nil && p.isWord("or") {
		p.pos++
		l, r := left, p.parseAnd()
		left = func(st *evalState) bool { return l(st) || r(st) }
	}
	return left
}

func (p *condParser) parseAnd() node {
	left := p.parseNot()
	for p.err == nil && p.isWord("and") {
		p.pos++
		l, r := left, p.parseNot()
		left = func(st *evalState) bool { return l(st) && r(st) }
	}
	return left
}

func (p *condParser) parseNot() node {
	if p.isWord("not") {
		p.pos++
		inner := p.parseNot()
		return func(st *evalState) bool { return !inner(st) }
	}
	return p.parseAtom()
}

func (p *condParser) parseAtom() node {
	t := p.peek()
	switch {
	case t == "":
		return p.fail("condition ends early")
	case t == "|":
		return p.fail("aggregation in condition is not supported")
	case t == "(":
		p.pos++
		p.depth++
		if p.depth > 64 {
			return p.fail("condition nests too deeply")
		}
		inner := p.parseOr()
		if p.peek() != ")" {
			return p.fail("missing closing parenthesis")
		}
		p.pos++
		p.depth--
		return inner
	case t == ")":
		return p.fail("unexpected closing parenthesis")
	case strings.EqualFold(t, "and"), strings.EqualFold(t, "or"):
		return p.fail("unexpected %q in condition", t)
	}
	if t == "1" || strings.EqualFold(t, "all") {
		if p.pos+1 < len(p.toks) && strings.EqualFold(p.toks[p.pos+1], "of") {
			return p.parseQuantifier(t == "1")
		}
	}
	p.pos++
	if _, ok := p.errs[t]; ok {
		return p.fail("search %s: %v", t, p.errs[t])
	}
	if !p.known(t) {
		return p.fail("condition names unknown search %s", t)
	}
	return lookup(t)
}

func (p *condParser) known(n string) bool {
	for _, k := range p.names {
		if k == n {
			return true
		}
	}
	return false
}

func lookup(name string) node {
	return func(st *evalState) bool {
		if v, ok := st.memo[name]; ok {
			return v
		}
		v := false
		if s := st.searches[name]; s != nil {
			v = s.match(st.ev)
		}
		st.memo[name] = v
		return v
	}
}

func (p *condParser) parseQuantifier(one bool) node {
	p.pos += 2
	pat := p.peek()
	if pat == "" || pat == "(" || pat == ")" || pat == "|" {
		return p.fail("quantifier needs a pattern")
	}
	p.pos++
	var matched []string
	for _, n := range p.names {
		if pat == "them" || globMatch(pat, n) {
			matched = append(matched, n)
		}
	}
	nodes := make([]node, 0, len(matched))
	for _, n := range matched {
		if e, bad := p.errs[n]; bad {
			return p.fail("search %s: %v", n, e)
		}
		nodes = append(nodes, lookup(n))
	}
	if len(nodes) == 0 {
		return func(*evalState) bool { return false }
	}
	if one {
		return func(st *evalState) bool {
			for _, n := range nodes {
				if n(st) {
					return true
				}
			}
			return false
		}
	}
	return func(st *evalState) bool {
		for _, n := range nodes {
			if !n(st) {
				return false
			}
		}
		return true
	}
}

// globMatch matches a Sigma search-name pattern where * is any run.
func globMatch(pat, s string) bool {
	parts := strings.Split(pat, "*")
	if len(parts) == 1 {
		return pat == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, p := range parts[1 : len(parts)-1] {
		i := strings.Index(s, p)
		if i < 0 {
			return false
		}
		s = s[i+len(p):]
	}
	return strings.HasSuffix(s, last)
}
