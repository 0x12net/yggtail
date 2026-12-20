package config

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hjson/hjson-go/v4"
)

//go:embed default.hjson
var Template string

// AdminTemplate is the commented admin.hjson that net init creates.
//
//go:embed admin.hjson
var AdminTemplate string

type Config struct {
	Listen    []string  `json:"listen"`
	Advertise []string  `json:"advertise"`
	NAT       NAT       `json:"nat"`
	Multicast Multicast `json:"multicast"`
	Links     Links     `json:"links"`
	Tun       Tun       `json:"tun"`
	Subnet    Subnet    `json:"subnet"`
	DNS       DNS       `json:"dns"`
	Firewall  string    `json:"firewall"`
	Admin     string    `json:"admin"`
	LogLevel  string    `json:"log_level"`
}

type NAT struct {
	UPnP         bool `json:"upnp"`
	HolePunching bool `json:"hole_punching"`
}
type Multicast struct {
	Enabled bool     `json:"enabled"`
	Exclude []string `json:"exclude"`
	Include []string `json:"include"`
}
type Links struct {
	Persistent        int    `json:"persistent"`
	DirectIdleTimeout string `json:"direct_idle_timeout"`
}
type Tun struct {
	Name string `json:"name"`
	MTU  int    `json:"mtu"`
}

// Subnet is the LAN behind a subnet router.
type Subnet struct {
	Interfaces []string `json:"interfaces"`
}
type DNS struct {
	Enabled     bool     `json:"enabled"`
	Listen      string   `json:"listen"`
	System      string   `json:"system"`
	Nameservers []string `json:"nameservers"`
}

func Default() Config {
	return Config{
		Listen: []string{}, Advertise: []string{},
		NAT:       NAT{UPnP: true, HolePunching: true},
		Multicast: Multicast{Enabled: true, Exclude: []string{"yggtail-*", "docker*", "veth*", "br-*", "virbr*", "lo"}, Include: []string{}},
		Links:     Links{Persistent: 3, DirectIdleTimeout: "5m"},
		Tun:       Tun{MTU: 65535}, Subnet: Subnet{Interfaces: []string{}}, DNS: DNS{Enabled: true, Listen: "auto", System: "resolved", Nameservers: []string{}},
		Firewall: "nftables", LogLevel: "info",
	}
}

// Load reads and validates the file. A missing file is an error; see
// LoadOptional for the instance's own config path.
func Load(file string) (Config, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return Config{}, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", file, err)
	}
	return cfg, nil
}

// LoadOptional is Load for the instance's own config path, which may be
// absent: then it returns Default and found is false.
func LoadOptional(file string) (cfg Config, found bool, err error) {
	cfg, err = Load(file)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), false, nil
	}
	return cfg, err == nil, err
}

func Parse(data []byte) (Config, error) {
	cfg := Default()
	opts := hjson.DefaultDecoderOptions()
	opts.DisallowDuplicateKeys = true
	opts.UseJSONNumber = true
	var fields map[string]any
	if err := hjson.UnmarshalWithOptions(data, &fields, opts); err != nil {
		return Config{}, err
	}
	if fields == nil {
		return Config{}, errors.New("config must be an object")
	}
	defaultData, err := json.Marshal(cfg)
	if err != nil {
		return Config{}, err
	}
	var schema map[string]any
	if err := json.Unmarshal(defaultData, &schema); err != nil {
		return Config{}, err
	}
	if err := checkFields(fields, schema, ""); err != nil {
		return Config{}, err
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return Config{}, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Config{}, err
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Check the original spelling and reject nulls before overlaying defaults.
// encoding/json alone silently accepts case-insensitive keys and null scalars.
func checkFields(fields, schema map[string]any, prefix string) error {
	for key, value := range fields {
		expected, ok := schema[key]
		if !ok {
			return fmt.Errorf("unknown config key %s%s", prefix, key)
		}
		if value == nil {
			return fmt.Errorf("%s%s cannot be null", prefix, key)
		}
		if nested, ok := expected.(map[string]any); ok {
			obj, ok := value.(map[string]any)
			if !ok {
				return fmt.Errorf("%s%s must be an object", prefix, key)
			}
			if err := checkFields(obj, nested, prefix+key+"."); err != nil {
				return err
			}
		}
		if list, ok := value.([]any); ok {
			for i, item := range list {
				if _, ok := item.(string); !ok {
					return fmt.Errorf("%s%s[%d] must be a string", prefix, key, i)
				}
			}
		}
	}
	return nil
}

var tunName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,15}$`)

func (c Config) validate() error {
	// The kernel expands "%d" and rejects "." and ".."; nft must match the name it creates.
	if c.Tun.Name != "" && (!tunName.MatchString(c.Tun.Name) || c.Tun.Name == "." || c.Tun.Name == "..") {
		return fmt.Errorf("invalid tun.name %q: 1-15 letters, digits, '_', '.' or '-'", c.Tun.Name)
	}
	// lo exists on every machine; the kernel refuses a TUN of that name.
	if c.Tun.Name == "lo" {
		return errors.New(`invalid tun.name "lo": the loopback interface`)
	}
	for i, name := range c.Subnet.Interfaces {
		if !tunName.MatchString(name) || name == "." || name == ".." || name == "lo" || name == c.Tun.Name {
			return fmt.Errorf("invalid subnet.interfaces entry %q: 1-15 letters, digits, '_', '.' or '-', not lo or tun.name", name)
		}
		if strings.HasPrefix(name, "yggtail-") {
			return fmt.Errorf("invalid subnet.interfaces entry %q: yggtail-* names a tun interface of yggtail, not a LAN", name)
		}
		if slices.Contains(c.Subnet.Interfaces[:i], name) {
			return fmt.Errorf("subnet.interfaces lists %q twice", name)
		}
	}
	if c.Tun.MTU < 1280 || c.Tun.MTU > 65535 {
		return errors.New("tun.mtu must be between 1280 and 65535")
	}
	if c.Links.Persistent < 0 {
		return errors.New("links.persistent must be nonnegative")
	}
	if d, err := time.ParseDuration(c.Links.DirectIdleTimeout); err != nil || d <= 0 {
		return errors.New("links.direct_idle_timeout must be a positive duration")
	}
	if !slices.Contains([]string{"nftables", "none"}, c.Firewall) {
		return fmt.Errorf("unknown firewall %q", c.Firewall)
	}
	if !slices.Contains([]string{"error", "warn", "info", "debug"}, c.LogLevel) {
		return fmt.Errorf("unknown log_level %q", c.LogLevel)
	}
	if !slices.Contains([]string{"resolved", "resolv.conf", "off"}, c.DNS.System) {
		return fmt.Errorf("unknown dns.system %q", c.DNS.System)
	}
	if c.DNS.Listen != "auto" {
		port, ok := strings.CutPrefix(c.DNS.Listen, "auto:")
		if !ok || !validPort(port) {
			return fmt.Errorf("invalid dns.listen %q", c.DNS.Listen)
		}
	}
	for _, server := range c.DNS.Nameservers {
		if !validNameserver(server) {
			return fmt.Errorf("invalid DNS nameserver %q: expected IP or IP:port without a zone, not unspecified", server)
		}
	}
	if c.Admin != "" {
		if _, err := AdminPath(c.Admin); err != nil {
			return err
		}
	}
	for _, entry := range c.Listen {
		if err := ValidateEndpoint(entry, true); err != nil {
			return fmt.Errorf("listen %q: %w", entry, err)
		}
	}
	for _, entry := range c.Advertise {
		if err := ValidateEndpoint(entry, false); err != nil {
			return fmt.Errorf("advertise %q: %w", entry, err)
		}
	}
	for _, patterns := range [][]string{c.Multicast.Exclude, c.Multicast.Include} {
		for _, pattern := range patterns {
			if _, err := path.Match(pattern, ""); err != nil {
				return fmt.Errorf("invalid multicast interface glob %q: %w", pattern, err)
			}
		}
	}
	return nil
}

// Warnings lists settings that are valid but do not do what they say.
func (c Config) Warnings() []string {
	var out []string
	if len(c.Subnet.Interfaces) > 0 && c.Firewall == "none" {
		out = append(out, `subnet.interfaces is enforced only with firewall "nftables": with "none" the kernel forwards between tun and every interface`)
	}
	return out
}

// A zoned address would pass the resolver's guard against forwarding to
// its own address, because netip.Prefix.Contains is false for zoned
// addresses; an unspecified address reaches the local machine.
func validNameserver(server string) bool {
	addr, err := netip.ParseAddr(server)
	if err != nil {
		ap, err := netip.ParseAddrPort(server)
		if err != nil || ap.Port() == 0 {
			return false
		}
		addr = ap.Addr()
	}
	return addr.Zone() == "" && !addr.Unmap().IsUnspecified()
}

// AdminPath returns the socket path of an admin URI, which must be
// unix:// with an absolute path.
func AdminPath(uri string) (string, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "unix" || u.Host != "" || !filepath.IsAbs(u.Path) {
		return "", errors.New("admin requires an absolute unix socket URI")
	}
	return u.Path, nil
}

func validPort(port string) bool {
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}

func ValidateEndpoint(entry string, listen bool) error {
	if strings.Contains(entry, "://") {
		u, err := url.Parse(entry)
		if err != nil {
			return err
		}
		if u.Scheme != "quic" && u.Scheme != "tls" {
			return fmt.Errorf("unsupported scheme %q (only quic and tls)", u.Scheme)
		}
		if u.User != nil || u.Hostname() == "" {
			return errors.New("expected a host")
		}
		if !validPort(u.Port()) {
			return errors.New("expected a port from 1 to 65535")
		}
		return nil
	}
	if _, err := netip.ParseAddr(entry); err == nil {
		return nil
	}
	host := entry
	if strings.Contains(entry, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(entry)
		if err != nil || !validPort(port) {
			return errors.New("expected host:port")
		}
		if _, err := netip.ParseAddr(host); err == nil {
			return nil
		}
	}
	if listen {
		return errors.New("expected a listen address")
	}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("invalid host")
		}
		for _, c := range label {
			letter := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
			digit := c >= '0' && c <= '9'
			if !letter && !digit && c != '-' {
				return errors.New("invalid host")
			}
		}
	}
	return nil
}
