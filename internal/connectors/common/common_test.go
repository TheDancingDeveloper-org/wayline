package common

import (
	"testing"
	"time"
)

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{"/a?b=c": "/a", "/x#f": "/x", "?q": "/", "/p": "/p"} {
		if got := StripQuery(in); got != want {
			t.Errorf("StripQuery(%q) = %q", in, got)
		}
	}
	if UpstreamID("HTTP://Svc.Lan:8080/x") != "upstream:svc.lan:8080" || UpstreamHost("[::1]:80") != "::1" {
		t.Error("upstream normalization")
	}
	if UpstreamPort("https://svc") != 443 || UpstreamPort("10.0.0.1:81") != 81 {
		t.Error("upstream port")
	}
	if IPOnly("10.0.0.1:80") != "10.0.0.1" || IPOnly("svc.lan") != "" || IPOnly("::ffff:10.0.0.1") != "10.0.0.1" {
		t.Error("IPOnly")
	}
	if DomainID("WWW.Example.org.") != "domain:www.example.org" {
		t.Error("DomainID")
	}
}

func TestBackoffBoundsAndRetryAfter(t *testing.T) {
	c := &Client{BaseDelay: time.Second, MaxDelay: 8 * time.Second, Jitter: func() float64 { return 0.999 }}
	for n, hi := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 8 * time.Second} {
		if d := c.Backoff(n, 0); d < hi/2 || d > hi {
			t.Errorf("attempt %d: %v outside [%v,%v]", n, d, hi/2, hi)
		}
	}
	if d := c.Backoff(0, 5*time.Second); d != 5*time.Second {
		t.Errorf("Retry-After ignored: %v", d)
	}
	if d := c.Backoff(0, time.Hour); d != 8*time.Second {
		t.Errorf("Retry-After not capped: %v", d)
	}
}
