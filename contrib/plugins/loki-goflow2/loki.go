// Package main implements a Wayline push plugin that reads goflow2 flow
// records from Loki and pushes them to Wayline as flow events.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const (
	defaultQuery = `{job="docker/goflow2"}`
	maxResponse  = 32 << 20
)

// flexInt decodes a JSON number or numeric string.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		fl, ferr := strconv.ParseFloat(s, 64)
		if ferr != nil {
			return err
		}
		n = int64(fl)
	}
	*f = flexInt(n)
	return nil
}

// flexProto decodes a protocol given as a number or a name.
type flexProto string

func (f *flexProto) UnmarshalJSON(b []byte) error {
	*f = flexProto(strings.Trim(strings.TrimSpace(string(b)), `"`))
	return nil
}

// goflowRecord is the subset of a goflow2 JSON line this plugin reads.
type goflowRecord struct {
	SrcAddr       string    `json:"src_addr"`
	DstAddr       string    `json:"dst_addr"`
	SrcPort       flexInt   `json:"src_port"`
	DstPort       flexInt   `json:"dst_port"`
	Proto         flexProto `json:"proto"`
	Bytes         flexInt   `json:"bytes"`
	Packets       flexInt   `json:"packets"`
	InBytes       flexInt   `json:"in_bytes"`
	InPackets     flexInt   `json:"in_packets"`
	TimeFlowStart flexInt   `json:"time_flow_start_ns"`
	TimeFlowEnd   flexInt   `json:"time_flow_end_ns"`
	TimeReceived  flexInt   `json:"time_received_ns"`
	SamplerAddr   string    `json:"sampler_address"`
}

// protocolName maps an IP protocol number or name to a lowercase name.
func protocolName(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	switch p {
	case "6", "tcp":
		return "tcp"
	case "17", "udp":
		return "udp"
	case "1", "icmp":
		return "icmp"
	case "58", "icmpv6", "ipv6-icmp":
		return "icmpv6"
	case "47":
		return "gre"
	case "50":
		return "esp"
	case "":
		return "unknown"
	}
	return p
}

func parseAddr(s string) (string, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// ParseFlow converts one goflow2 JSON line to a FlowEvent. entryTS is the
// Loki timestamp, used when the record carries none. observer is used when
// the record names no sampler.
func ParseFlow(line string, entryTS time.Time, observer string) (plugin.FlowEvent, error) {
	var r goflowRecord
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		return plugin.FlowEvent{}, errors.New("not a goflow2 JSON record")
	}
	src, ok1 := parseAddr(r.SrcAddr)
	dst, ok2 := parseAddr(r.DstAddr)
	if !ok1 || !ok2 {
		return plugin.FlowEvent{}, errors.New("record has no valid addresses")
	}
	// goflow2 often fills in_bytes/in_packets and leaves bytes/packets at 0.
	bytes, packets := int64(r.Bytes), int64(r.Packets)
	if bytes == 0 {
		bytes = int64(r.InBytes)
	}
	if packets == 0 {
		packets = int64(r.InPackets)
	}
	ts := entryTS
	var durMS int64
	switch {
	case r.TimeFlowEnd > 0:
		ts = time.Unix(0, int64(r.TimeFlowEnd)).UTC()
		if r.TimeFlowStart > 0 && r.TimeFlowEnd > r.TimeFlowStart {
			durMS = int64(r.TimeFlowEnd-r.TimeFlowStart) / int64(time.Millisecond)
		}
	case r.TimeReceived > 0:
		ts = time.Unix(0, int64(r.TimeReceived)).UTC()
	}
	obs := observer
	if sa, ok := parseAddr(r.SamplerAddr); ok {
		obs = sa
	}
	f := plugin.FlowEvent{
		Time: ts, Observer: obs, SrcIP: src, DstIP: dst,
		SrcPort: int(r.SrcPort), DstPort: int(r.DstPort),
		Protocol: protocolName(string(r.Proto)),
		Bytes:    max(bytes, 0), Packets: max(packets, 0), DurationMS: durMS,
	}
	return f, f.Validate()
}

// Entry is one Loki log line.
type Entry struct {
	TS   time.Time
	Line string
}

// LokiClient queries a Loki query_range endpoint.
type LokiClient struct {
	BaseURL string
	Query   string
	Token   pluginsdk.Token
	OrgID   string
	HTTP    *http.Client
}

type queryRangeResponse struct {
	Status string `json:"status"`
	Data   struct {
		Result []struct {
			Values [][]string `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// QueryRange returns up to limit entries with timestamps in [start, now),
// oldest first, merged across streams. Errors never include the URL or token.
func (c *LokiClient) QueryRange(ctx context.Context, start time.Time, limit int) ([]Entry, error) {
	q := url.Values{}
	q.Set("query", c.Query)
	q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
	q.Set("limit", strconv.Itoa(limit))
	q.Set("direction", "forward")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(c.BaseURL, "/")+"/loki/api/v1/query_range?"+q.Encode(), nil)
	if err != nil {
		return nil, errors.New("bad Loki URL")
	}
	req.Header.Set("Accept", "application/json")
	if c.Token.IsSet() {
		c.Token.Authorize(req)
	}
	if c.OrgID != "" {
		req.Header.Set("X-Scope-OrgID", c.OrgID)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, errors.New("loki request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("loki query_range: HTTP %d", resp.StatusCode)
	}
	var out queryRangeResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(&out); err != nil {
		return nil, errors.New("invalid Loki response")
	}
	var entries []Entry
	for _, s := range out.Data.Result {
		for _, v := range s.Values {
			if len(v) < 2 {
				continue
			}
			ns, err := strconv.ParseInt(v[0], 10, 64)
			if err != nil {
				continue
			}
			entries = append(entries, Entry{TS: time.Unix(0, ns).UTC(), Line: v[1]})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].TS.Before(entries[j].TS) })
	return entries, nil
}

// Pusher is the part of pluginsdk.Client the poller needs.
type Pusher interface {
	PushFlows(ctx context.Context, flows []plugin.FlowEvent) (int, error)
}

// Source is the part of LokiClient the poller needs.
type Source interface {
	QueryRange(ctx context.Context, start time.Time, limit int) ([]Entry, error)
}

// Poller reads new flow lines and pushes them, advancing a nanosecond
// watermark so a line is never pushed twice.
type Poller struct {
	Source   Source
	Pusher   Pusher
	Observer string
	Limit    int // entries per query; default 5000
	// Watermark is the timestamp of the newest entry already handled. The
	// next query starts one nanosecond later.
	Watermark time.Time
}

// Poll fetches and pushes everything newer than the watermark, paging until a
// query returns fewer than Limit entries. It returns the flows pushed. On a
// push failure the watermark stays put so the page is retried.
func (p *Poller) Poll(ctx context.Context) (int, error) {
	limit := p.Limit
	if limit <= 0 {
		limit = 5000
	}
	total := 0
	for {
		entries, err := p.Source.QueryRange(ctx, p.Watermark.Add(time.Nanosecond), limit)
		if err != nil {
			return total, err
		}
		if len(entries) == 0 {
			return total, nil
		}
		flows := make([]plugin.FlowEvent, 0, len(entries))
		for _, e := range entries {
			if f, err := ParseFlow(e.Line, e.TS, p.Observer); err == nil {
				flows = append(flows, f)
			}
		}
		if len(flows) > 0 {
			if _, err := p.Pusher.PushFlows(ctx, flows); err != nil {
				return total, err
			}
			total += len(flows)
		}
		// Lines that did not parse are skipped for good: the watermark
		// covers them too.
		p.Watermark = entries[len(entries)-1].TS
		if len(entries) < limit {
			return total, nil
		}
	}
}
