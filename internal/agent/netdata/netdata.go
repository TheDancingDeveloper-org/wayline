// Package netdata collects host metrics for the agent. It prefers a local
// Netdata (auto-detected on 127.0.0.1:19999 or a configured URL) and falls
// back to reading /proc when Netdata is absent, unhealthy or restarting.
package netdata

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
)

// DefaultURL is where Netdata listens by default.
const DefaultURL = "http://127.0.0.1:19999"

// Metric sources reported in HostMetricSnapshot.Source.
const (
	SourceNetdata = "netdata"
	SourceProc    = "agent_proc"
)

const maxBody = 16 << 20

// Options configures a Collector.
type Options struct {
	Host     string           // reported host name; required
	URLs     []string         // Netdata base URLs to probe; DefaultURL when empty
	Disable  bool             // never probe Netdata
	Client   *http.Client     // optional; a 3s-timeout client by default
	ProcRoot string           // "/proc" by default
	Now      func() time.Time // optional clock
}

// Collector produces HostMetricSnapshots. It implements plugin.MetricSource.
type Collector struct {
	o Options

	mu      sync.Mutex
	prevCPU *cpuTimes
}

// New builds a Collector.
func New(o Options) *Collector {
	if len(o.URLs) == 0 && !o.Disable {
		o.URLs = []string{DefaultURL}
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 3 * time.Second}
	}
	if o.ProcRoot == "" {
		o.ProcRoot = "/proc"
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Collector{o: o}
}

// ID implements plugin.MetricSource.
func (c *Collector) ID() string { return "agent-metrics" }

// Collect implements plugin.MetricSource.
func (c *Collector) Collect(ctx context.Context, sink plugin.MetricSink) error {
	s, err := c.Snapshot(ctx)
	if err != nil {
		return err
	}
	return sink.PutMetrics(ctx, []plugin.HostMetricSnapshot{s})
}

// Snapshot takes one snapshot, from Netdata when one is healthy, else /proc.
func (c *Collector) Snapshot(ctx context.Context) (plugin.HostMetricSnapshot, error) {
	if !c.o.Disable {
		for _, u := range c.o.URLs {
			if s, err := c.fromNetdata(ctx, strings.TrimRight(u, "/")); err == nil {
				return s, nil
			}
		}
	}
	return c.fromProc()
}

// Detect reports the first healthy Netdata URL, or "".
func (c *Collector) Detect(ctx context.Context) string {
	if c.o.Disable {
		return ""
	}
	for _, u := range c.o.URLs {
		u = strings.TrimRight(u, "/")
		if c.probe(ctx, u) == nil {
			return u
		}
	}
	return ""
}

func (c *Collector) get(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.o.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		return nil, fmt.Errorf("netdata: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBody))
}

func (c *Collector) probe(ctx context.Context, base string) error {
	b, err := c.get(ctx, base+"/api/v1/info")
	if err != nil {
		return err
	}
	var info struct {
		Version string `json:"version"`
		UID     string `json:"uid"`
	}
	if err := json.Unmarshal(b, &info); err != nil {
		return fmt.Errorf("netdata: bad info: %w", err)
	}
	if info.Version == "" && info.UID == "" {
		return errors.New("netdata: info lacks version")
	}
	return nil
}

func (c *Collector) fromNetdata(ctx context.Context, base string) (plugin.HostMetricSnapshot, error) {
	if err := c.probe(ctx, base); err != nil {
		return plugin.HostMetricSnapshot{}, err
	}
	b, err := c.get(ctx, base+"/api/v1/allmetrics?format=prometheus")
	if err != nil {
		return plugin.HostMetricSnapshot{}, err
	}
	samples := ParsePrometheus(string(b))
	if len(samples) == 0 {
		return plugin.HostMetricSnapshot{}, errors.New("netdata: no metrics")
	}
	s := plugin.HostMetricSnapshot{
		Time: c.o.Now().UTC(), Host: c.o.Host, Source: SourceNetdata,
		NetdataDetected: true, NetdataURL: base, Extra: map[string]float64{},
	}
	var cpuSum float64
	var ramUsed, ramTotal float64
	var netRx, netTx float64
	for _, m := range samples {
		ctxL, dim := m.Labels["chart"], m.Labels["dimension"]
		switch {
		case ctxL == "system.cpu" && dim != "idle" && dim != "iowait":
			cpuSum += m.Value
		case ctxL == "system.ram":
			// Netdata reports MiB.
			v := m.Value * 1024 * 1024
			ramTotal += v
			if dim == "used" {
				ramUsed += v
			}
		case ctxL == "system.load" && dim == "load1":
			s.Load1 = m.Value
		case ctxL == "system.net" && dim == "received":
			netRx += m.Value
		case ctxL == "system.net" && dim == "sent":
			netTx += m.Value
		case ctxL == "netfilter.conntrack_sockets":
			s.ConntrackActive = int64(m.Value)
		case ctxL == "ipv4.tcpsock" || (ctxL == "ip.tcpsock" && s.TCPEstablished == 0):
			s.TCPEstablished = int64(m.Value)
		case strings.HasPrefix(ctxL, "net.") && (dim == "received" || dim == "sent"):
			s.Extra["iface."+strings.TrimPrefix(ctxL, "net.")+"."+dim+"_kbps"] = abs(m.Value)
		case strings.HasPrefix(ctxL, "ipv4.sockstat") || strings.HasPrefix(ctxL, "ipv6.sockstat"):
			s.Extra["sock."+strings.TrimPrefix(ctxL, "ip")+"."+dim] = m.Value
		}
	}
	s.CPUPercent = cpuSum
	s.MemUsedBytes, s.MemTotalBytes = int64(ramUsed), int64(ramTotal)
	// Netdata net charts are kilobits/s, signed (sent is negative).
	s.Extra["net_rx_kbps"], s.Extra["net_tx_kbps"] = abs(netRx), abs(netTx)
	if rx, tx, err := c.netDev(); err == nil {
		s.NetRxBytes, s.NetTxBytes = rx, tx
	}
	return s, nil
}

func abs(v float64) float64 {
	if v < 0 {
		return -v
	}
	return v
}

// Sample is one Prometheus text-format sample.
type Sample struct {
	Name   string
	Labels map[string]string
	Value  float64
}

// ParsePrometheus parses Prometheus text exposition, skipping bad lines.
func ParsePrometheus(text string) []Sample {
	var out []Sample
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		var name, rest string
		labels := map[string]string{}
		if i := strings.IndexByte(line, '{'); i >= 0 {
			j := strings.LastIndexByte(line, '}')
			if j < i {
				continue
			}
			name, rest = line[:i], strings.TrimSpace(line[j+1:])
			parseLabels(line[i+1:j], labels)
		} else {
			f := strings.Fields(line)
			if len(f) < 2 {
				continue
			}
			name, rest = f[0], strings.Join(f[1:], " ")
		}
		f := strings.Fields(rest)
		if len(f) == 0 {
			continue
		}
		v, err := strconv.ParseFloat(f[0], 64)
		if err != nil {
			continue
		}
		out = append(out, Sample{Name: name, Labels: labels, Value: v})
	}
	return out
}

func parseLabels(s string, into map[string]string) {
	for len(s) > 0 {
		eq := strings.IndexByte(s, '=')
		if eq < 0 || eq+1 >= len(s) || s[eq+1] != '"' {
			return
		}
		key := strings.TrimSpace(strings.TrimLeft(s[:eq], ", "))
		var b strings.Builder
		i := eq + 2
		for ; i < len(s); i++ {
			if s[i] == '\\' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if s[i] == '"' {
				break
			}
			b.WriteByte(s[i])
		}
		into[key] = b.String()
		if i >= len(s) {
			return
		}
		s = s[i+1:]
	}
}

// --- /proc fallback ---

type cpuTimes struct{ idle, total uint64 }

func (c *Collector) path(p ...string) string {
	return filepath.Join(append([]string{c.o.ProcRoot}, p...)...)
}

func (c *Collector) fromProc() (plugin.HostMetricSnapshot, error) {
	s := plugin.HostMetricSnapshot{Time: c.o.Now().UTC(), Host: c.o.Host, Source: SourceProc}
	var errs []error
	if ct, err := c.readCPU(); err == nil {
		c.mu.Lock()
		if c.prevCPU != nil && ct.total > c.prevCPU.total {
			dt := float64(ct.total - c.prevCPU.total)
			di := float64(ct.idle - c.prevCPU.idle)
			s.CPUPercent = 100 * (dt - di) / dt
		}
		c.prevCPU = &ct
		c.mu.Unlock()
	} else {
		errs = append(errs, err)
	}
	if used, total, err := c.readMem(); err == nil {
		s.MemUsedBytes, s.MemTotalBytes = used, total
	} else {
		errs = append(errs, err)
	}
	if b, err := os.ReadFile(c.path("loadavg")); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			s.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	} else {
		errs = append(errs, err)
	}
	if rx, tx, err := c.netDev(); err == nil {
		s.NetRxBytes, s.NetTxBytes = rx, tx
	} else {
		errs = append(errs, err)
	}
	if b, err := os.ReadFile(c.path("sys", "net", "netfilter", "nf_conntrack_count")); err == nil {
		s.ConntrackActive, _ = strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	}
	s.TCPEstablished = c.tcpEstablished()
	if len(errs) == 4 {
		return s, fmt.Errorf("proc metrics unavailable: %w", errors.Join(errs...))
	}
	return s, nil
}

func (c *Collector) readCPU() (cpuTimes, error) {
	f, err := os.Open(c.path("stat"))
	if err != nil {
		return cpuTimes{}, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 || fs[0] != "cpu" {
			continue
		}
		var t cpuTimes
		for i, v := range fs[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			if i >= 8 { // guest time is already counted in user
				break
			}
			t.total += n
			if i == 3 || i == 4 { // idle, iowait
				t.idle += n
			}
		}
		return t, nil
	}
	return cpuTimes{}, errors.New("no cpu line in stat")
}

func (c *Collector) readMem() (used, total int64, err error) {
	f, err := os.Open(c.path("meminfo"))
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()
	vals := map[string]int64{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fs := strings.Fields(v)
		if len(fs) == 0 {
			continue
		}
		n, _ := strconv.ParseInt(fs[0], 10, 64)
		vals[k] = n * 1024
	}
	total = vals["MemTotal"]
	if total == 0 {
		return 0, 0, errors.New("no MemTotal in meminfo")
	}
	avail, ok := vals["MemAvailable"]
	if !ok {
		avail = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	return total - avail, total, nil
}

// netDev sums received and sent bytes over non-loopback interfaces.
func (c *Collector) netDev() (rx, tx int64, err error) {
	f, err := os.Open(c.path("net", "dev"))
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		name, rest, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		if strings.TrimSpace(name) == "lo" {
			continue
		}
		fs := strings.Fields(rest)
		if len(fs) < 9 {
			continue
		}
		r, _ := strconv.ParseInt(fs[0], 10, 64)
		t, _ := strconv.ParseInt(fs[8], 10, 64)
		rx += r
		tx += t
	}
	return rx, tx, nil
}

// tcpEstablished counts ESTABLISHED (state 01) sockets in /proc/net/tcp{,6}.
func (c *Collector) tcpEstablished() int64 {
	var n int64
	for _, name := range []string{"tcp", "tcp6"} {
		f, err := os.Open(c.path("net", name))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fs := strings.Fields(sc.Text())
			if len(fs) > 3 && fs[3] == "01" {
				n++
			}
		}
		_ = f.Close()
	}
	return n
}
