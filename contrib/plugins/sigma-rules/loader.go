package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	// maxFileBytes caps one rule file, local or from an archive.
	maxFileBytes = 4 << 20
	// maxArchiveBytes caps the compressed archive download.
	maxArchiveBytes = 64 << 20
	// maxInflatedBytes caps what the archive may inflate to, against gzip bombs.
	maxInflatedBytes = 1 << 30
	// maxKeptBytes and maxFiles bound what is retained from one source.
	maxKeptBytes = 64 << 20
	maxFiles     = 20000

	fetchTimeout = 30 * time.Second
	userAgent    = "wayline-plugin-sigma-rules"

	defaultRepo  = "SigmaHQ/sigma"
	defaultRef   = "master"
	defaultPaths = "rules/web/webserver_generic,rules/web/proxy_generic,rules/network/firewall"
)

// SourceFile is one rule file before parsing.
type SourceFile struct {
	Collection string
	Name       string // base file name, for diagnostics only
	Data       []byte
}

// SigmaRule is the parsed, standard-field view of one Sigma rule.
type SigmaRule struct {
	ID             string
	Title          string
	Status         string
	Description    string
	Level          string
	Tags           []string
	LogSource      LogSource
	Detection      map[string]any
	FalsePositives []string
	Collection     string
	File           string
}

// LogSource is the Sigma logsource block.
type LogSource struct {
	Category string
	Product  string
	Service  string
}

type rawRule struct {
	ID             string         `yaml:"id"`
	Title          string         `yaml:"title"`
	Status         string         `yaml:"status"`
	Description    string         `yaml:"description"`
	Level          string         `yaml:"level"`
	Tags           []string       `yaml:"tags"`
	LogSource      map[string]any `yaml:"logsource"`
	Detection      map[string]any `yaml:"detection"`
	FalsePositives any            `yaml:"falsepositives"`
	Action         string         `yaml:"action"`
}

// ParseRules parses every YAML document in f. A document that is not a
// detection rule (a global or correlation document, or one with no detection
// block) is skipped with an error naming the file only.
func ParseRules(f SourceFile) ([]*SigmaRule, []error) {
	var out []*SigmaRule
	var errs []error
	if len(f.Data) > maxFileBytes {
		return nil, []error{fmt.Errorf("rule file %s: larger than %d bytes", f.Name, maxFileBytes)}
	}
	dec := yaml.NewDecoder(bytes.NewReader(f.Data))
	for i := 0; ; i++ {
		var raw rawRule
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("rule file %s: invalid YAML", f.Name))
			break
		}
		if raw.Action != "" || len(raw.Detection) == 0 || strings.TrimSpace(raw.Title) == "" {
			errs = append(errs, fmt.Errorf("rule file %s: document %d is not a detection rule", f.Name, i+1))
			continue
		}
		r := &SigmaRule{
			ID: strings.TrimSpace(raw.ID), Title: strings.TrimSpace(raw.Title), Status: raw.Status,
			Description: strings.TrimSpace(raw.Description), Level: strings.ToLower(strings.TrimSpace(raw.Level)),
			Tags: raw.Tags, Detection: raw.Detection, Collection: f.Collection, File: f.Name,
			FalsePositives: stringList(raw.FalsePositives),
			LogSource: LogSource{
				Category: lowerStr(raw.LogSource["category"]), Product: lowerStr(raw.LogSource["product"]),
				Service: lowerStr(raw.LogSource["service"]),
			},
		}
		out = append(out, r)
	}
	return out, errs
}

func lowerStr(v any) string {
	s, _ := v.(string)
	return strings.ToLower(strings.TrimSpace(s))
}

func stringList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// RuleSet is the parsed content of every loaded file.
type RuleSet struct {
	Rules []*Compiled
}

// BuildRuleSet parses and compiles files. Duplicate ids keep the first rule,
// so a local file listed before upstream wins.
func BuildRuleSet(files []SourceFile) (*RuleSet, []error) {
	set := &RuleSet{}
	var errs []error
	seen := map[string]bool{}
	for _, f := range files {
		rules, es := ParseRules(f)
		errs = append(errs, es...)
		for _, r := range rules {
			key := r.ID
			if key == "" {
				key = "title:" + strings.ToLower(r.Title) + "@" + r.Collection
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			set.Rules = append(set.Rules, Compile(r))
		}
	}
	return set, errs
}

// ReadLocal reads rule files from dir (recursively) and the listed files.
// Symbolic links are not followed.
func ReadLocal(dir string, files []string) ([]SourceFile, error) {
	var out []SourceFile
	if dir != "" {
		root := filepath.Clean(dir)
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !d.Type().IsRegular() || !isYAMLName(d.Name()) {
				return nil
			}
			if len(out) >= maxFiles {
				return errors.New("too many rule files")
			}
			b, err := readCapped(p)
			if err != nil {
				return fmt.Errorf("cannot read rule file %s", d.Name())
			}
			col := filepath.Base(filepath.Dir(p))
			out = append(out, SourceFile{Collection: col, Name: d.Name(), Data: b})
			return nil
		})
		if err != nil {
			return nil, errors.New("cannot read rules directory: " + err.Error())
		}
	}
	for _, p := range files {
		b, err := readCapped(p)
		if err != nil {
			return nil, fmt.Errorf("cannot read rule file %s", filepath.Base(p))
		}
		out = append(out, SourceFile{Collection: "local", Name: filepath.Base(p), Data: b})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Collection+"/"+out[i].Name < out[j].Collection+"/"+out[j].Name })
	return out, nil
}

func isYAMLName(n string) bool {
	n = strings.ToLower(n)
	return strings.HasSuffix(n, ".yml") || strings.HasSuffix(n, ".yaml")
}

func readCapped(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFileBytes {
		return nil, errors.New("too large")
	}
	return b, nil
}

var (
	repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	refRe  = regexp.MustCompile(`^[A-Za-z0-9_./-]+$`)
)

// ArchiveURL returns the tarball URL for repo and ref, or an error when
// either is malformed.
func ArchiveURL(repo, ref string) (string, error) {
	if !repoRe.MatchString(repo) || strings.Contains(repo, "..") {
		return "", errors.New("SIGMA_REPO must be owner/name")
	}
	if !refRe.MatchString(ref) || strings.Contains(ref, "..") {
		return "", errors.New("SIGMA_REF holds invalid characters")
	}
	return "https://codeload.github.com/" + repo + "/tar.gz/" + ref, nil
}

// validateArchiveURL accepts https URLs, and http only for loopback hosts
// (hermetic tests), never with credentials.
func validateArchiveURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("SIGMA_ARCHIVE_URL must be an absolute URL without credentials")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return nil
		}
	}
	return errors.New("SIGMA_ARCHIVE_URL must be https (http only for loopback)")
}

// Fetcher downloads a repository tarball with a conditional request and keeps
// the last good rule files, so a failed refresh never drops the rules.
type Fetcher struct {
	URL    string
	Paths  []string // repository-relative directory prefixes to extract
	Client *http.Client

	mu    sync.Mutex
	etag  string
	files []SourceFile
}

func (f *Fetcher) client() *http.Client {
	if f.Client != nil {
		return f.Client
	}
	return &http.Client{Timeout: fetchTimeout}
}

// Fetch refreshes the archive. It returns the current files (the last good
// ones on failure) and the error, if any. Errors never carry the URL.
func (f *Fetcher) Fetch(ctx context.Context) ([]SourceFile, error) {
	f.mu.Lock()
	prevTag, prev := f.etag, f.files
	f.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.URL, nil)
	if err != nil {
		return prev, errors.New("rules archive: bad request")
	}
	req.Header.Set("User-Agent", userAgent)
	if prevTag != "" {
		req.Header.Set("If-None-Match", prevTag)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return prev, errors.New("rules archive: transport error")
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusNotModified:
		if prev == nil {
			return nil, errors.New("rules archive: unexpected 304")
		}
		return prev, nil
	case http.StatusOK:
	default:
		return prev, fmt.Errorf("rules archive: HTTP %d", resp.StatusCode)
	}
	files, err := ExtractArchive(io.LimitReader(resp.Body, maxArchiveBytes+1), f.Paths)
	if err != nil {
		return prev, err
	}
	f.mu.Lock()
	f.etag, f.files = resp.Header.Get("ETag"), files
	f.mu.Unlock()
	return files, nil
}

// ExtractArchive reads a gzip tarball in memory and returns the .yml/.yaml
// files under any of paths. The first path component of each entry (GitHub's
// "<repo>-<ref>/" directory) is dropped. No entry is written to disk, so
// hostile entry names cannot escape anything.
func ExtractArchive(r io.Reader, paths []string) ([]SourceFile, error) {
	cr := &countReader{r: r, max: maxArchiveBytes}
	zr, err := gzip.NewReader(cr)
	if err != nil {
		return nil, errors.New("rules archive: not a gzip stream")
	}
	tr := tar.NewReader(io.LimitReader(zr, maxInflatedBytes))
	var out []SourceFile
	kept := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if cr.exceeded {
				return nil, fmt.Errorf("rules archive: larger than %d bytes", maxArchiveBytes)
			}
			return nil, errors.New("rules archive: corrupt tar stream")
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		rel, ok := matchPath(h.Name, paths)
		if !ok || !isYAMLName(rel) {
			continue
		}
		if h.Size > maxFileBytes {
			continue
		}
		if len(out) >= maxFiles || kept+int(h.Size) > maxKeptBytes {
			return out, errors.New("rules archive: too many matching files, truncated")
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxFileBytes+1))
		if err != nil || len(b) > maxFileBytes {
			continue
		}
		kept += len(b)
		out = append(out, SourceFile{Collection: path.Base(path.Dir(rel)), Name: path.Base(rel), Data: b})
	}
	if cr.exceeded {
		return nil, fmt.Errorf("rules archive: larger than %d bytes", maxArchiveBytes)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Collection+"/"+out[i].Name < out[j].Collection+"/"+out[j].Name })
	return out, nil
}

// matchPath drops the leading archive directory and reports whether the rest
// lies under one of prefixes (on a path-segment boundary). Names that are
// absolute or climb out with ".." never match.
func matchPath(name string, prefixes []string) (string, bool) {
	name = strings.TrimPrefix(name, "./")
	i := strings.IndexByte(name, '/')
	if i < 0 {
		return "", false
	}
	rel := name[i+1:]
	if rel == "" || strings.HasPrefix(rel, "/") || path.Clean(rel) != rel || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	for _, p := range prefixes {
		p = strings.Trim(path.Clean(p), "/")
		if rel == p || strings.HasPrefix(rel, p+"/") {
			return rel, true
		}
	}
	return "", false
}

type countReader struct {
	r        io.Reader
	n, max   int64
	exceeded bool
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.n > c.max {
		c.exceeded = true
		return n, errors.New("archive too large")
	}
	return n, err
}
