package manifest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/yggdrasil-network/yggdrasil-go/src/address"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

const MaxPayload = wirelimits.MaxManifestPayload
const Version = 3

type Manifest struct {
	V        int           `json:"v"`
	Network  Network       `json:"network"`
	RootKeys []keys.RootID `json:"root_keys"`
	Nodes    []Node        `json:"nodes"`
	ACL      []Rule        `json:"acl"`
}
type Network struct {
	ID          string   `json:"id"`
	BaseDomain  string   `json:"base_domain"`
	Nameservers []string `json:"nameservers,omitempty"`
	Serial      uint64   `json:"serial"`
}
type Node struct {
	Name    string   `json:"name"`
	Key     string   `json:"key"`
	Tags    []string `json:"tags,omitempty"`
	Domains []string `json:"domains,omitempty"`
}
type Rule struct {
	From  []string `json:"from"`
	To    []string `json:"to"`
	Ports []string `json:"ports"`
}

var label = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

// ValidID reports whether s is a network id: 24 bits as 6 lowercase hex characters.
func ValidID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 3 && strings.ToLower(s) == s
}

// RawID returns the 3 bytes of a valid network id.
func RawID(s string) ([3]byte, bool) {
	var id [3]byte
	if !ValidID(s) {
		return id, false
	}
	b, _ := hex.DecodeString(s)
	return [3]byte(b), true
}

// NewID picks a random network id (RFC 4193 style).
func NewID() (string, error) {
	var b [3]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// NetworkPrefix returns fd<id>::/32 for a valid id.
func NetworkPrefix(id string) (netip.Prefix, bool) {
	raw, ok := RawID(id)
	if !ok {
		return netip.Prefix{}, false
	}
	var a [16]byte
	p := address.NetworkPrefix(raw)
	copy(a[:], p[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 32), true
}

// DefaultPort is 0x5a00 plus the last byte of the network id.
func DefaultPort(id string) int {
	raw, _ := RawID(id)
	return 0x5a00 + int(raw[2])
}

// NodeAddr returns the node address of key in network id.
func NodeAddr(id string, key ed25519.PublicKey) (netip.Addr, bool) {
	raw, ok := RawID(id)
	if !ok || len(key) != ed25519.PublicKeySize {
		return netip.Addr{}, false
	}
	return netip.AddrFrom16(*nodeAddr(raw, types.NodeID(key))), true
}

// NodeSubnet returns the /64 of key in network id.
func NodeSubnet(id string, key ed25519.PublicKey) (netip.Prefix, bool) {
	raw, ok := RawID(id)
	if !ok || len(key) != ed25519.PublicKeySize {
		return netip.Prefix{}, false
	}
	var a [16]byte
	s := nodeSubnet(raw, types.NodeID(key))
	copy(a[:], s[:])
	return netip.PrefixFrom(netip.AddrFrom16(a), 64), true
}

// Test hooks: collisions cannot be produced with real keys.
var nodeAddr, nodeSubnet = address.NodeAddrForID, address.NodeSubnetForID

func validDNS(s string) bool {
	if len(s) > 253 {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !label.MatchString(part) {
			return false
		}
	}
	return true
}
func ValidBaseDomain(s string) bool { return validDNS(s) && strings.Count(s, ".") < 10 }

func ValidateRoots(roots []keys.RootID) error {
	if len(roots) < 1 || len(roots) > wirelimits.MaxSignatures {
		return errors.New("expected 1 to 8 root keys")
	}
	seen := map[keys.RootID]bool{}
	for _, s := range roots {
		if _, err := keys.ParseRootID(s.String()); err != nil {
			return fmt.Errorf("invalid root ID: %w", err)
		}
		if seen[s] {
			return errors.New("duplicate root key")
		}
		seen[s] = true
	}
	return nil
}

func (m *Manifest) Validate() ([]string, error) {
	if m.V != Version {
		return nil, errors.New("unsupported manifest version")
	}
	n := m.Network
	if !ValidID(n.ID) {
		return nil, errors.New("network.id must be 6 lowercase hex characters")
	}
	if !ValidBaseDomain(n.BaseDomain) {
		return nil, errors.New("invalid network.base_domain")
	}
	if n.Serial == 0 {
		return nil, errors.New("network.serial must be positive")
	}
	if len(n.Nameservers) > 4 {
		return nil, errors.New("too many network nameservers")
	}
	prefix, _ := NetworkPrefix(n.ID)
	for _, s := range n.Nameservers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			ap, perr := netip.ParseAddrPort(s)
			if perr != nil || ap.Port() == 0 {
				return nil, fmt.Errorf("invalid nameserver %q", s)
			}
			a = ap.Addr()
		}
		// A zone would also defeat the prefix check below: Prefix.Contains
		// is false for any zoned address.
		if a.Zone() != "" || a.Unmap().IsUnspecified() {
			return nil, fmt.Errorf("invalid nameserver %q: no zone or unspecified address", s)
		}
		if prefix.Contains(a.Unmap()) {
			return nil, fmt.Errorf("nameserver %q is inside the network prefix %s", s, prefix)
		}
	}
	if err := ValidateRoots(m.RootKeys); err != nil {
		return nil, err
	}
	if len(m.Nodes) < 1 || len(m.Nodes) > 250 {
		return nil, errors.New("expected 1 to 250 nodes")
	}
	if m.ACL == nil || len(m.ACL) > 250 {
		return nil, errors.New("acl must be an array with at most 250 rules")
	}
	names, tags, usedKeys := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, r := range m.RootKeys {
		usedKeys[r.String()] = true
	}
	raw, _ := RawID(n.ID)
	addrs, subnets := map[address.Address]string{}, map[address.Subnet]string{}
	for _, node := range m.Nodes {
		if !label.MatchString(node.Name) || names[node.Name] {
			return nil, fmt.Errorf("invalid or duplicate node name %q", node.Name)
		}
		names[node.Name] = true
		nodeID, err := keys.ParseNodeID(node.Key)
		if err != nil || usedKeys[node.Key] {
			return nil, fmt.Errorf("invalid or duplicate node ID for %s", node.Name)
		}
		usedKeys[node.Key] = true
		a, s := *nodeAddr(raw, nodeID), *nodeSubnet(raw, nodeID)
		if other, ok := addrs[a]; ok {
			return nil, fmt.Errorf("nodes %s and %s have the same address; generate a new key for one of them", other, node.Name)
		}
		if other, ok := subnets[s]; ok {
			return nil, fmt.Errorf("nodes %s and %s have the same subnet; generate a new key for one of them", other, node.Name)
		}
		addrs[a], subnets[s] = node.Name, node.Name
		if len(node.Tags) > 32 || len(node.Domains) > 64 {
			return nil, fmt.Errorf("too many tags or domains for %s", node.Name)
		}
		for _, tag := range node.Tags {
			if !label.MatchString(tag) {
				return nil, fmt.Errorf("invalid tag %q", tag)
			}
			tags[tag] = true
		}
	}
	var warnings []string
	if !strings.Contains(n.BaseDomain, ".") {
		warnings = append(warnings, fmt.Sprintf("single-label base_domain %q: every node with dns.system \"resolved\" routes that whole top-level domain to the network", n.BaseDomain))
	}
	if len(n.Nameservers) == 0 {
		warnings = append(warnings, "network.nameservers is empty: nodes without systemd-resolved and without local dns.nameservers cannot resolve external names")
	}
	exact, wildcards := map[string]string{}, map[string]string{}
	for _, node := range m.Nodes {
		for _, s := range node.Domains {
			if strings.HasPrefix(s, "re:") {
				return nil, fmt.Errorf("domain %q: regular expressions are not supported, use exact names or wildcards", s)
			}
			name, wild := strings.CutPrefix(s, "*.")
			if !validDNS(name) {
				return nil, fmt.Errorf("invalid domain %q", s)
			}
			for _, zone := range []string{n.BaseDomain, "ip6.arpa", "in-addr.arpa"} {
				if name == zone || strings.HasSuffix(name, "."+zone) {
					return nil, fmt.Errorf("domain %q of %s lies in %s, which the resolver reserves", s, node.Name, zone)
				}
			}
			owners := exact
			if wild {
				owners = wildcards
				if !strings.Contains(name, ".") {
					warnings = append(warnings, fmt.Sprintf("single-label wildcard %q: every node with dns.system \"resolved\" routes that whole top-level domain to %s", s, node.Name))
				}
			}
			if owner, ok := owners[name]; ok && owner != node.Name {
				return nil, fmt.Errorf("domain %q belongs to both %s and %s", s, owner, node.Name)
			}
			owners[name] = node.Name
		}
	}
	if len(m.ACL) == 0 {
		warnings = append(warnings, "empty acl denies all traffic")
	}
	for i, r := range m.ACL {
		for _, list := range [][]string{r.From, r.To, r.Ports} {
			if len(list) < 1 || len(list) > 64 {
				return nil, fmt.Errorf("acl[%d] requires 1 to 64 entries per field", i)
			}
		}
		for _, selectors := range [][]string{r.From, r.To} {
			for _, s := range selectors {
				target := strings.TrimPrefix(s, "subnet:")
				if target == "*" {
					continue
				}
				if tag, ok := strings.CutPrefix(target, "tag:"); ok && tags[tag] {
					continue
				}
				if names[target] {
					continue
				}
				return nil, fmt.Errorf("unknown selector %q", s)
			}
		}
		for _, s := range r.Ports {
			if !ValidPort(s) {
				return nil, fmt.Errorf("invalid port %q", s)
			}
		}
	}
	return warnings, nil
}

func ValidPort(s string) bool {
	if s == "*" || s == "icmp" {
		return true
	}
	proto, ports, ok := strings.Cut(s, "/")
	if !ok || proto != "udp" && proto != "tcp" {
		return false
	}
	if ports == "*" {
		return true
	}
	start, end, ranged := strings.Cut(ports, "-")
	lo, err := strconv.ParseUint(start, 10, 16)
	if err != nil || lo == 0 {
		return false
	}
	if !ranged {
		return true
	}
	hi, err := strconv.ParseUint(end, 10, 16)
	return err == nil && hi >= lo
}

// Clone returns an independent snapshot suitable for sharing with consumers.
func (m *Manifest) Clone() *Manifest {
	if m == nil {
		return nil
	}
	out := *m
	out.Network.Nameservers = slices.Clone(m.Network.Nameservers)
	out.RootKeys = slices.Clone(m.RootKeys)
	out.Nodes = slices.Clone(m.Nodes)
	for i, n := range m.Nodes {
		out.Nodes[i].Tags = slices.Clone(n.Tags)
		out.Nodes[i].Domains = slices.Clone(n.Domains)
	}
	out.ACL = slices.Clone(m.ACL)
	for i, r := range m.ACL {
		out.ACL[i] = Rule{From: slices.Clone(r.From), To: slices.Clone(r.To), Ports: slices.Clone(r.Ports)}
	}
	return &out
}
