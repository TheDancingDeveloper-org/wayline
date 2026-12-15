package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	redacted    = "[redacted]"
	httpTimeout = 10 * time.Second
	maxBody     = 4 << 10
)

// scrub removes every secret from err's text and drops the request URL that
// net/http embeds in its errors, because a webhook URL or a Telegram bot URL
// is itself a credential. The result keeps the cause (timeout, refused...).
func scrub(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		err = fmt.Errorf("%s: %w", ue.Op, scrubCause(ue.Err))
	}
	msg := err.Error()
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, redacted)
		}
	}
	return errors.New(msg)
}

// scrubCause keeps the cause's text only, so wrapped values cannot leak.
func scrubCause(err error) error { return errors.New(err.Error()) }

func checkURL(raw, what string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("alerts: %s URL must be an absolute http(s) URL", what)
	}
	return u, nil
}

func post(ctx context.Context, c *http.Client, target string, body []byte, header map[string]string, secrets ...string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return scrub(err, secrets...)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "wayline-alerts")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return scrub(err, secrets...)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

func client(c *http.Client) *http.Client {
	if c != nil {
		return c
	}
	return &http.Client{
		Timeout: httpTimeout,
		// An alert endpoint has no business redirecting; following one could
		// forward the bearer token to another host.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Webhook posts alerts as JSON to a generic endpoint.
type Webhook struct {
	url    string
	token  string
	client *http.Client
}

var _ Notifier = (*Webhook)(nil)

// NewWebhook returns a Webhook notifier. token, when set, is sent as
// "Authorization: Bearer <token>". A nil client uses a short-timeout default
// that does not follow redirects.
func NewWebhook(rawURL, token string, c *http.Client) (*Webhook, error) {
	if _, err := checkURL(rawURL, "webhook"); err != nil {
		return nil, err
	}
	return &Webhook{url: rawURL, token: token, client: client(c)}, nil
}

// Name implements Notifier.
func (*Webhook) Name() string { return "webhook" }

// WebhookPayload is the JSON body POSTed to a webhook. Its shape is a public
// contract: add fields, do not rename them.
type WebhookPayload struct {
	Version  int      `json:"version"`
	Source   string   `json:"source"`
	Kind     Kind     `json:"kind"`
	Subject  string   `json:"subject"`
	Severity Severity `json:"severity"`
	Detail   string   `json:"detail,omitempty"`
	Time     string   `json:"time"` // RFC 3339, UTC
}

func payloadOf(a Alert) WebhookPayload {
	return WebhookPayload{Version: 1, Source: "wayline", Kind: a.Kind, Subject: a.Subject,
		Severity: a.Severity, Detail: a.Detail, Time: a.At.UTC().Format(time.RFC3339)}
}

// Notify implements Notifier.
func (w *Webhook) Notify(ctx context.Context, a Alert) error {
	body, err := json.Marshal(payloadOf(a))
	if err != nil {
		return err
	}
	h := map[string]string{}
	if w.token != "" {
		h["Authorization"] = "Bearer " + w.token
	}
	return post(ctx, w.client, w.url, body, h, w.token, w.url)
}

// Telegram sends alerts through the Telegram Bot API.
type Telegram struct {
	base   string // API base, no trailing slash
	token  string
	chat   string
	client *http.Client
}

var _ Notifier = (*Telegram)(nil)

// DefaultTelegramAPI is the public Bot API endpoint.
const DefaultTelegramAPI = "https://api.telegram.org"

// NewTelegram returns a Telegram notifier. apiBase may be empty for the public
// API; tests point it at a local server.
func NewTelegram(apiBase, botToken, chatID string, c *http.Client) (*Telegram, error) {
	if apiBase == "" {
		apiBase = DefaultTelegramAPI
	}
	if _, err := checkURL(apiBase, "telegram API"); err != nil {
		return nil, err
	}
	if botToken == "" || chatID == "" {
		return nil, errors.New("alerts: telegram needs a bot token and a chat id")
	}
	return &Telegram{base: strings.TrimRight(apiBase, "/"), token: botToken, chat: chatID, client: client(c)}, nil
}

// Name implements Notifier.
func (*Telegram) Name() string { return "telegram" }

// Notify implements Notifier.
func (t *Telegram) Notify(ctx context.Context, a Alert) error {
	body, err := json.Marshal(map[string]any{
		"chat_id":                  t.chat,
		"text":                     formatTelegram(a),
		"parse_mode":               "HTML",
		"disable_web_page_preview": true,
	})
	if err != nil {
		return err
	}
	// The token is part of the path, so it is scrubbed from any error.
	return post(ctx, t.client, t.base+"/bot"+t.token+"/sendMessage", body, nil, t.token, url.PathEscape(t.token))
}

var severityMark = map[Severity]string{
	SeverityInfo:     "ℹ️",
	SeverityWarning:  "⚠️",
	SeverityCritical: "🚨",
}

var kindTitle = map[Kind]string{
	KindDanglingDNS:         "Dangling Cloudflare DNS",
	KindUnmappedProxyHost:   "Unmapped proxy host",
	KindHTTP5xxSpike:        "5xx spike",
	KindAgentOffline:        "Agent offline",
	KindUnexpectedEgressASN: "Unexpected egress ASN",
}

// formatTelegram renders a as a short HTML message. Every dynamic part is
// escaped, because hosts and details can come from untrusted traffic.
func formatTelegram(a Alert) string {
	title := kindTitle[a.Kind]
	if title == "" {
		title = string(a.Kind)
	}
	mark := severityMark[a.Severity]
	if mark == "" {
		mark = severityMark[SeverityWarning]
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s <b>%s</b>\n<code>%s</code>", mark, html.EscapeString(title), html.EscapeString(a.Subject))
	if a.Detail != "" {
		b.WriteString("\n" + html.EscapeString(a.Detail))
	}
	fmt.Fprintf(&b, "\n<i>%s · Wayline</i>", a.At.UTC().Format("2006-01-02 15:04 UTC"))
	return b.String()
}
