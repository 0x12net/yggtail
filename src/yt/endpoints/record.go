// Package endpoints authenticates and exchanges a member's transport addresses.
package endpoints

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/invite"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/manifest"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/overlay"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/statefile"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
	"golang.org/x/sys/unix"
)

const Context = "yggtail-endpoint-v2"
const Version = 2
const MaxRecord = wirelimits.MaxEndpointRecord

type Record struct {
	V         int      `json:"v"`
	ID        string   `json:"id"`
	Key       string   `json:"key"`
	Seq       uint64   `json:"seq"`
	Endpoints []string `json:"endpoints"`
	NAT       string   `json:"nat"`
	Punch     bool     `json:"punch,omitempty"`
}

var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func allowed(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !overlay.Contains(a) && a.Zone() == ""
}
func Public(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err != nil || allowed(a) && !a.Unmap().IsPrivate() && !carrierNAT.Contains(a.Unmap())
}
func Valid(raw string) bool {
	if err := invite.ValidateURI(raw); err != nil {
		return false
	}
	u, _ := url.Parse(raw)
	// Records are dialed pinned to the record key; a key in the URI is not part of an endpoint.
	if u.Port() == "" || u.RawQuery != "" {
		return false
	}
	h := u.Hostname()
	if a, err := netip.ParseAddr(h); err == nil {
		return allowed(a)
	}
	if len(h) > 253 {
		return false
	}
	for _, part := range strings.Split(strings.TrimSuffix(h, "."), ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return false
		}
		for _, c := range strings.ToLower(part) {
			alpha := c >= 'a' && c <= 'z'
			digit := c >= '0' && c <= '9'
			if !alpha && !digit && c != '-' {
				return false
			}
		}
	}
	return true
}

// Verify parses and verifies one record of network id whose key passes
// member.
func Verify(raw []byte, id string, member func(string) bool) (Record, error) {
	return VerifyIf(raw, id, func(key string, _ uint64) bool { return member(key) })
}

// VerifyIf is Verify with the cheap checks first: accept sees the claimed key
// and seq after the payload is parsed and before the signature is checked, so
// a caller can refuse non-members and records that are not newer without an
// ML-DSA-65 verification.
func VerifyIf(raw []byte, id string, accept func(key string, seq uint64) bool) (Record, error) {
	var r Record
	if len(raw) > MaxRecord {
		return r, fmt.Errorf("endpoint record exceeds %d bytes", MaxRecord)
	}
	e, err := manifest.ParseEnvelope(raw)
	if err != nil {
		return r, err
	}
	if err = json.Unmarshal(e.Payload, &r); err != nil {
		return r, err
	}
	if _, err := keys.ParseNodeID(r.Key); err != nil {
		return r, err
	}
	if r.V != Version || r.ID != id || r.Seq == 0 || r.Endpoints == nil || len(r.Endpoints) > wirelimits.MaxEndpoints || len(e.Sigs) != 1 || !accept(r.Key, r.Seq) {
		return r, errors.New("invalid endpoint identity, sequence or address list")
	}
	if !slices.Contains([]string{"none", "cone", "symmetric", "unknown"}, r.NAT) {
		return r, errors.New("invalid NAT type")
	}
	if _, err = e.Signers(Context, []string{r.Key}); err != nil {
		return r, err
	}
	r.Endpoints = slices.DeleteFunc(r.Endpoints, func(s string) bool { return !Valid(s) })
	return r, nil
}
func Issue(dir, id string, key *keys.MLDSA65Identity, uris []string, nat string, punch bool) (Record, []byte, error) {
	if key == nil || len(uris) > wirelimits.MaxEndpoints {
		return Record{}, nil, errors.New("invalid endpoint identity or address list")
	}
	path := filepath.Join(dir, "seq")
	var prev uint64
	b, err := os.ReadFile(path)
	if err == nil {
		prev, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return Record{}, nil, err
	}
	if prev == math.MaxUint64 {
		return Record{}, nil, errors.New("endpoint sequence exhausted")
	}
	r := Record{V: Version, ID: id, Key: key.IDHex(), Seq: max(prev+1, uint64(time.Now().UnixMilli())), Endpoints: uris, NAT: nat, Punch: punch}
	if r.Endpoints == nil {
		r.Endpoints = []string{}
	}
	payload, err := json.Marshal(r)
	if err != nil {
		return r, nil, err
	}
	raw, err := manifest.SignEnvelope(Context, payload, key)
	if err != nil {
		return r, nil, err
	}
	if len(raw) > MaxRecord {
		return r, nil, fmt.Errorf("endpoint record exceeds %d bytes", MaxRecord)
	}
	err = statefile.Write(path, []byte(strconv.FormatUint(r.Seq, 10)+"\n"), 0600)
	return r, raw, err
}

// LocalIPs returns stable unicast interface addresses, globally reachable first.
func LocalIPs(tun string) ([]netip.Addr, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	var public, private []netip.Addr
	for _, l := range links {
		a := l.Attrs()
		if a.Flags&net.FlagUp == 0 || a.Flags&net.FlagLoopback != 0 || a.Name == tun {
			continue
		}
		skip := false
		for _, p := range []string{"yggtail-", "docker", "veth", "br-", "virbr"} {
			if strings.HasPrefix(a.Name, p) {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		addresses, err := netlink.AddrList(l, netlink.FAMILY_ALL)
		if err != nil {
			return nil, err
		}
		for _, item := range addresses {
			ip, ok := netip.AddrFromSlice(item.IP)
			ip = ip.Unmap()
			if !ok || !allowed(ip) || ip.Is6() && item.Flags&(unix.IFA_F_TEMPORARY|unix.IFA_F_DEPRECATED) != 0 {
				continue
			}
			if ip.IsPrivate() || carrierNAT.Contains(ip) {
				private = append(private, ip)
			} else {
				public = append(public, ip)
			}
		}
	}
	slices.SortFunc(public, netip.Addr.Compare)
	slices.SortFunc(private, netip.Addr.Compare)
	return append(public, private...), nil
}

// Endpoint is an own address with the composition step that produced it (section 6.5.1).
type Endpoint struct {
	URI    string `json:"uri"`
	Source string `json:"source"`
	Scope  string `json:"scope"`
}

// Scope is public for a global unicast IP or a DNS name and lan otherwise.
func Scope(raw string) string {
	if Public(raw) {
		return "public"
	}
	return "lan"
}
func URIs(list []Endpoint) []string {
	uris := make([]string, len(list))
	for i, e := range list {
		uris[i] = e.URI
	}
	return uris
}

func Collect(advertise, listeners, mappings, observed []string, local []netip.Addr, defaultPort int) []Endpoint {
	result := []Endpoint{}
	seen := map[string]bool{}
	ports := map[string]string{}
	source := "advertise"
	add := func(s string) {
		if len(result) < wirelimits.MaxEndpoints && !seen[s] && Valid(s) {
			result = append(result, Endpoint{s, source, Scope(s)})
			seen[s] = true
		}
	}
	for _, s := range listeners {
		u, err := url.Parse(s)
		if err == nil && ports[u.Scheme] == "" {
			ports[u.Scheme] = u.Port()
		}
	}
	for _, s := range advertise {
		if strings.Contains(s, "://") {
			add(s)
			continue
		}
		host, port, err := net.SplitHostPort(s)
		if err != nil {
			host = s
			port = ""
		}
		for _, scheme := range []string{"quic", "tls"} {
			p := port
			if p == "" {
				p = ports[scheme]
			}
			if p == "" {
				p = strconv.Itoa(defaultPort)
			}
			add(scheme + "://" + net.JoinHostPort(host, p))
		}
	}
	source = "upnp"
	for _, s := range mappings {
		add(s)
	}
	source = "observed"
	for _, s := range observed {
		add(s)
	}
	var global, priv []string
	for _, s := range listeners {
		u, err := url.Parse(s)
		if err != nil {
			continue
		}
		a, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			continue
		}
		ips := []netip.Addr{a}
		if a.IsUnspecified() {
			ips = local
		}
		for _, ip := range ips {
			if a.Is4() && !ip.Is4() {
				continue
			}
			uri := u.Scheme + "://" + net.JoinHostPort(ip.String(), u.Port())
			if Public(uri) {
				global = append(global, uri)
			} else {
				priv = append(priv, uri)
			}
		}
	}
	source = "local"
	for _, s := range append(global, priv...) {
		add(s)
	}
	return result
}
