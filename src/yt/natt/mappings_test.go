package natt

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"

	"github.com/huin/goupnp/soap"
)

type busyRouter struct {
	igdService
	before   uint16
	attempts []uint16
	lease    uint32
	desc     string
	any      uint16
}

func (r *busyRouter) AddPortMappingCtx(_ context.Context, _ string, port uint16, _ string, _ uint16, _ string, _ bool, desc string, lease uint32) error {
	r.attempts = append(r.attempts, port)
	r.desc = desc
	r.lease = lease
	if port < r.before {
		var f soap.SOAPFaultError
		f.Detail.UPnPError.Errorcode = 718
		return &f
	}
	return nil
}
func (r *busyRouter) AddAnyPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) (uint16, error) {
	if r.any == 0 {
		return 0, errors.New("not available")
	}
	return r.any, nil
}
func TestIGDPortConflicts(t *testing.T) {
	b := binding{protocol: "UDP", port: 23100}
	local := netip.MustParseAddr("192.168.1.12")
	for _, r := range []*busyRouter{{before: 23100}, {before: 23102}, {before: 23110, any: 49000}} {
		got, err := addIGD(context.Background(), r, "3c", b, local)
		if err != nil {
			t.Fatal(err)
		}
		want := r.before
		if r.any != 0 {
			want = r.any
		}
		if got != want || r.lease != 3600 || r.desc != "yggtail-3c" {
			t.Fatal(got, r)
		}
		for i, port := range r.attempts {
			if port != 23100+uint16(i) || i >= 10 {
				t.Fatal(r.attempts)
			}
		}
	}
}
func TestPublicMappingsUseOnlyIPv4CapableTransportListeners(t *testing.T) {
	entries := []string{"tls://[::]:23100", "tls://[::]:23100", "quic://192.168.1.10:29000", "tls://127.0.0.1:1234", "quic://[2001:db8::1]:5000", "ws://192.168.1.10:80"}
	want := []binding{{"TCP", netip.IPv6Unspecified(), 23100}, {"UDP", netip.MustParseAddr("192.168.1.10"), 29000}}
	if got := parseBindings(entries); !slices.Equal(got, want) {
		t.Fatal(got)
	}
}
