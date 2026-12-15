package model

import (
	"errors"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	now := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)
	bad := []interface{ Validate() error }{
		Entity{ID: "x"},
		AddressBinding{EntityID: "e", IP: "nope", Source: "s", FirstSeen: now, LastSeen: now},
		AddressBinding{EntityID: "e", IP: "10.0.0.1", Source: "s", FirstSeen: now, LastSeen: now.Add(-time.Second)},
		FlowEvent{Time: now, Observer: "o", SrcIP: "10.0.0.1", DstIP: "10.0.0.2", Bytes: -1},
		HttpEvent{Time: now, Observer: "o", Host: "h", Status: 200, Path: "/x?token=abc"},
		RouteEdge{ID: "r", FromEntityID: "a", ToEntityID: "b", Port: 70000},
	}
	for i, v := range bad {
		if err := v.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d: err = %v; want ErrInvalid", i, err)
		}
	}
	good := []interface{ Validate() error }{
		Entity{ID: "x", Kind: "host"},
		AddressBinding{EntityID: "e", IP: "2001:db8::1", Source: "s", FirstSeen: now, LastSeen: now},
		HttpEvent{Time: now, Observer: "o", Host: "h", Status: 404, Path: "/x"},
	}
	for i, v := range good {
		if err := v.Validate(); err != nil {
			t.Errorf("good case %d: %v", i, err)
		}
	}
	if NormalizeIP("::ffff:10.0.0.1") != "10.0.0.1" {
		t.Error("NormalizeIP did not unmap")
	}
}
