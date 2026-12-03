// Package manifest defines and validates the signed network membership document.
package manifest

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/yggdrasil-network/yggdrasil-go/src/yt/keys"
)

const MaxPayload = 40 * 1024

type Manifest struct {
	Network  Network  `json:"network"`
	RootKeys []string `json:"root_keys"`
	Nodes    []Node   `json:"nodes"`
	ACL      []Rule   `json:"acl"`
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

func ValidID(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 1 && b[0]%2 == 0 && strings.ToLower(s) == s
}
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

func ValidateRoots(roots []string) error {
	if len(roots) < 1 || len(roots) > 8 {
		return errors.New("expected 1 to 8 root keys")
	}
	seen := map[string]bool{}
	for _, s := range roots {
		if _, err := keys.ParsePublic(s); err != nil {
			return fmt.Errorf("invalid root key: %w", err)
		}
		if seen[s] {
			return errors.New("duplicate root key")
		}
		seen[s] = true
	}
	return nil
}

func (m *Manifest) Validate() ([]string, error) {
	n := m.Network
	if !ValidID(n.ID) {
		return nil, errors.New("network.id must be an even lowercase hex byte")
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
	for _, s := range n.Nameservers {
		if _, err := netip.ParseAddr(s); err == nil {
			continue
		}
		if a, err := netip.ParseAddrPort(s); err != nil || a.Port() == 0 {
			return nil, fmt.Errorf("invalid nameserver %q", s)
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
	domains := map[string]string{}
	for _, r := range m.RootKeys {
		usedKeys[r] = true
	}
	for _, node := range m.Nodes {
		if !label.MatchString(node.Name) || names[node.Name] {
			return nil, fmt.Errorf("invalid or duplicate node name %q", node.Name)
		}
		names[node.Name] = true
		if _, err := keys.ParsePublic(node.Key); err != nil || usedKeys[node.Key] {
			return nil, fmt.Errorf("invalid or duplicate key for %s", node.Name)
		}
		usedKeys[node.Key] = true
		if len(node.Tags) > 32 || len(node.Domains) > 64 {
			return nil, fmt.Errorf("too many tags or domains for %s", node.Name)
		}
		for _, tag := range node.Tags {
			if !label.MatchString(tag) {
				return nil, fmt.Errorf("invalid tag %q", tag)
			}
			tags[tag] = true
		}
		domains[node.Name+"."+n.BaseDomain] = node.Name
	}
	var warnings []string
	type pattern struct{ node, value string }
	var patterns []pattern
	for _, node := range m.Nodes {
		for _, s := range node.Domains {
			switch {
			case strings.HasPrefix(s, "re:"):
				expr := strings.TrimPrefix(s, "re:")
				if utf8.RuneCountInString(expr) > 256 {
					return nil, errors.New("regular expression exceeds 256 characters")
				}
				if _, err := regexp.Compile(expr); err != nil {
					return nil, err
				}
				if _, warning := RegexSuffix(s); warning != "" {
					warnings = append(warnings, warning)
				}
			case strings.HasPrefix(s, "*."):
				if !validDNS(s[2:]) {
					return nil, fmt.Errorf("invalid wildcard domain %q", s)
				}
			default:
				if !validDNS(s) {
					return nil, fmt.Errorf("invalid domain %q", s)
				}
				if owner, ok := domains[s]; ok && owner != node.Name {
					return nil, fmt.Errorf("domain %q belongs to both %s and %s", s, owner, node.Name)
				}
				domains[s] = node.Name
				continue
			}
			for _, p := range patterns {
				if p.node == node.Name {
					continue
				}
				// Regex intersections may be non-obvious. Surface potential
				// conflicts for the administrator to review.
				if strings.HasPrefix(p.value, "re:") || strings.HasPrefix(s, "re:") || strings.HasSuffix(p.value[1:], s[1:]) || strings.HasSuffix(s[1:], p.value[1:]) {
					warnings = append(warnings, fmt.Sprintf("potential domain overlap between %s and %s", node.Name, p.node))
					break
				}
			}
			patterns = append(patterns, pattern{node.Name, s})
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
