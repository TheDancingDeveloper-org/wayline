package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/TheDancingDeveloper-org/wayline/pkg/plugin"
	"github.com/TheDancingDeveloper-org/wayline/pkg/pluginsdk"
)

type fakePusher struct {
	got []plugin.SecurityIncident
	err error
}

func (f *fakePusher) PushIncidents(_ context.Context, in []plugin.SecurityIncident) (int, error) {
	f.got = append(f.got, in...)
	return len(in), f.err
}

const alertJSON = `{"output":"12:00:00: Warning Outbound connection (user=root)","priority":"Warning","rule":"Unexpected outbound connection destination",
 "time":"2026-03-10T12:00:00Z","hostname":"node-1","tags":["network"],
 "output_fields":{"fd.sip":"0.0.0.0","fd.cip":"203.0.113.9","k8s.pod.name":"web-1","container.name":"c"}}`

func post(h http.Handler, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestWebhookForwardsAlert(t *testing.T) {
	push := &fakePusher{}
	h := &Webhook{Push: push, Token: pluginsdk.NewToken("s3cret")}
	if r := post(h, "s3cret", alertJSON); r.Code != 202 {
		t.Fatalf("code = %d %s", r.Code, r.Body.String())
	}
	if len(push.got) != 1 {
		t.Fatalf("pushed = %+v", push.got)
	}
	i := push.got[0]
	if i.RuleID != "falco:unexpected-outbound-connection-destination" || i.Target != "203.0.113.9" || i.Severity != "medium" ||
		i.Category != categoryHost || len(i.Hosts) != 1 || i.Hosts[0] != "web-1" || !strings.Contains(i.Summary, "Outbound connection") {
		t.Errorf("incident = %+v", i)
	}
	if _, _, err := plugin.ParseTarget(i.Target); err != nil {
		t.Error(err)
	}
}

func TestWebhookAuthAndValidation(t *testing.T) {
	push := &fakePusher{}
	h := &Webhook{Push: push, Token: pluginsdk.NewToken("s3cret")}
	for name, c := range map[string]struct {
		token, body string
		want        int
	}{
		"no token":    {"", alertJSON, 401},
		"wrong token": {"nope", alertJSON, 401},
		"not json":    {"s3cret", "nope", 400},
		"no rule":     {"s3cret", `{"output":"x"}`, 400},
		"too large":   {"s3cret", `{"rule":"` + strings.Repeat("a", maxWebhookBody) + `"}`, 413},
	} {
		if r := post(h, c.token, c.body); r.Code != c.want {
			t.Errorf("%s: %d; want %d", name, r.Code, c.want)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 405 || len(push.got) != 0 {
		t.Errorf("GET = %d, pushed %d", rec.Code, len(push.got))
	}
	// Without a configured token the handler accepts alerts (loopback only, see ListenWebhook).
	if r := post(&Webhook{Push: push}, "", alertJSON); r.Code != 202 {
		t.Errorf("open handler = %d", r.Code)
	}
	failing := &Webhook{Push: &fakePusher{err: errors.New("down")}}
	if r := post(failing, "", alertJSON); r.Code != 502 {
		t.Errorf("push failure = %d", r.Code)
	}
}

func TestWebhookTargetFallback(t *testing.T) {
	push := &fakePusher{}
	h := &Webhook{Push: push, Fallback: netip.MustParseAddr("192.0.2.50")}
	post(h, "", `{"rule":"Terminal shell in container","priority":"Notice","output":"o","hostname":"node-2","output_fields":{"fd.cip":"127.0.0.1"}}`)
	post(&Webhook{Push: push}, "", `{"rule":"Terminal shell in container","priority":"Critical"}`)
	if len(push.got) != 2 {
		t.Fatalf("pushed = %+v", push.got)
	}
	if a := push.got[0]; a.Target != "192.0.2.50" || a.Severity != "low" || a.Hosts[0] != "node-2" || a.Note == "" {
		t.Errorf("fallback = %+v", a)
	}
	if b := push.got[1]; b.Target != "0.0.0.0" || b.Severity != "critical" || b.Summary == "" {
		t.Errorf("default = %+v", b)
	}
}

func TestListenWebhookRefusesOpenPublicListener(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := ListenWebhook(ctx, "0.0.0.0:0", &Webhook{Push: &fakePusher{}}); err == nil {
		t.Error("public listener without a token should be refused")
	}
	for addr, want := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "localhost:1": true, "0.0.0.0:1": false, ":1": false, "bad": false} {
		if loopbackAddr(addr) != want {
			t.Errorf("loopbackAddr(%q) != %v", addr, want)
		}
	}
}
