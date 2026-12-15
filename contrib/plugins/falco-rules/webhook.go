package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

const maxWebhookBody = 1 << 20

// IncidentPusher sends incidents to Wayline; *pluginsdk.Client implements it.
type IncidentPusher interface {
	PushIncidents(ctx context.Context, incidents []plugin.SecurityIncident) (int, error)
}

// falcoAlert is the JSON a Falco http_output posts.
type falcoAlert struct {
	Output       string         `json:"output"`
	Priority     string         `json:"priority"`
	Rule         string         `json:"rule"`
	Time         time.Time      `json:"time"`
	Hostname     string         `json:"hostname"`
	Tags         []string       `json:"tags"`
	OutputFields map[string]any `json:"output_fields"`
}

// addrFields are the output fields that can name the remote peer, in order.
var addrFields = []string{"fd.cip", "fd.sip", "fd.rip", "fd.lip"}

// hostFields name the workload that raised the alert.
var hostFields = []string{"k8s.pod.name", "container.name", "proc.name"}

// Webhook receives Falco http_output alerts and forwards them as incidents.
type Webhook struct {
	Push  IncidentPusher
	Token pluginsdk.Token
	// Fallback is the target for an alert with no usable address.
	Fallback netip.Addr
	Log      func(msg string, args ...any)
}

// ServeHTTP accepts POST with one alert object.
func (h *Webhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if h.Token.IsSet() && !h.Token.MatchesRequest(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var a falcoAlert
	if err := json.Unmarshal(body, &a); err != nil || strings.TrimSpace(a.Rule) == "" {
		http.Error(w, "not a Falco alert", http.StatusBadRequest)
		return
	}
	inc := h.incident(a)
	if _, err := h.Push.PushIncidents(r.Context(), []plugin.SecurityIncident{inc}); err != nil {
		if h.Log != nil {
			h.Log("webhook push failed", "err", err)
		}
		http.Error(w, "upstream error", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Webhook) incident(a falcoAlert) plugin.SecurityIncident {
	target := h.Fallback
	var peer string
	for _, f := range addrFields {
		s, _ := a.OutputFields[f].(string)
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err == nil && !ip.IsUnspecified() && !ip.IsLoopback() {
			target, peer = ip.Unmap(), f
			break
		}
	}
	if !target.IsValid() {
		target = netip.IPv4Unspecified()
	}
	summary := strings.TrimSpace(a.Output)
	if summary == "" {
		summary = a.Rule
	}
	if len(summary) > 900 {
		summary = clip(summary, 900)
	}
	var hosts []string
	for _, f := range hostFields {
		if s, _ := a.OutputFields[f].(string); s != "" {
			hosts = append(hosts, clip(s, 200))
			break
		}
	}
	if len(hosts) == 0 && a.Hostname != "" {
		hosts = []string{clip(a.Hostname, 200)}
	}
	inc := plugin.SecurityIncident{
		RuleID: ruleID(a.Rule), Category: categoryHost, Severity: severity(a.Priority), Target: target.String(),
		Summary: fmt.Sprintf("%s: %s", a.Rule, summary), Hosts: hosts, HitCount: 1, LastSeen: a.Time,
	}
	if peer == "" {
		inc.Note = "alert carried no peer address; reported against the fallback target"
	}
	if len(inc.RuleID) > 190 {
		inc.RuleID = inc.RuleID[:190]
	}
	return inc
}

// ListenWebhook serves h on addr until ctx is done. A non-loopback address
// needs a token: the endpoint accepts alerts into the security view.
func ListenWebhook(ctx context.Context, addr string, h *Webhook) error {
	if !h.Token.IsSet() && !loopbackAddr(addr) {
		return errors.New("FALCO_WEBHOOK_TOKEN is required unless FALCO_WEBHOOK_LISTEN is a loopback address")
	}
	mux := http.NewServeMux()
	mux.Handle("/", h)
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
