// Package config loads local yggtail instance settings.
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
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hjson/hjson-go/v4"
)

//go:embed default.hjson
var Template string

type Config struct {
	Listen    []string  `json:"listen"`
	Advertise []string  `json:"advertise"`
	NAT       NAT       `json:"nat"`
	Multicast Multicast `json:"multicast"`
	Links     Links     `json:"links"`
	Tun       Tun       `json:"tun"`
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
type DNS struct {
	Enabled         bool     `json:"enabled"`
	Listen          string   `json:"listen"`
	SystemdResolved string   `json:"systemd_resolved"`
	Nameservers     []string `json:"nameservers"`
}

func Default() Config {
	return Config{
		Listen: []string{}, Advertise: []string{},
		NAT:       NAT{UPnP: true, HolePunching: true},
		Multicast: Multicast{Enabled: true, Exclude: []string{"yggtail-*", "docker*", "veth*", "br-*", "virbr*", "lo"}, Include: []string{}},
		Links:     Links{Persistent: 3, DirectIdleTimeout: "5m"},
		Tun:       Tun{MTU: 65535}, DNS: DNS{Enabled: true, Listen: "auto", SystemdResolved: "domains", Nameservers: []string{"network", "system"}},
		Firewall: "nftables", LogLevel: "info",
	}
}

func Load(file string) (Config, error) {
	data, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", file, err)
	}
	return cfg, nil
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

func (c Config) validate() error {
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
	if !slices.Contains([]string{"domains", "all", "off"}, c.DNS.SystemdResolved) {
		return fmt.Errorf("unknown dns.systemd_resolved %q", c.DNS.SystemdResolved)
	}
	if c.DNS.Listen != "auto" {
		port, ok := strings.CutPrefix(c.DNS.Listen, "auto:")
		if !ok || !validPort(port) {
			return fmt.Errorf("invalid dns.listen %q", c.DNS.Listen)
		}
	}
	for _, server := range c.DNS.Nameservers {
		if server == "network" || server == "system" {
			continue
		}
		if _, err := netip.ParseAddr(server); err == nil {
			continue
		}
		if addr, err := netip.ParseAddrPort(server); err != nil || addr.Port() == 0 {
			return fmt.Errorf("invalid DNS nameserver %q", server)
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
		websocketScheme := "wss"
		if listen {
			websocketScheme = "ws"
		}
		if u.Scheme != "quic" && u.Scheme != "tls" && u.Scheme != websocketScheme {
			return fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		if u.User != nil || u.Hostname() == "" {
			return errors.New("expected a host")
		}
		defaultWSSPort := u.Scheme == "wss" && u.Port() == "" && !strings.HasSuffix(u.Host, ":")
		if !defaultWSSPort && !validPort(u.Port()) {
			return errors.New("expected a port from 1 to 65535")
		}
		if u.Scheme == "ws" {
			addr, err := netip.ParseAddr(u.Hostname())
			if err != nil || addr.Unmap().IsUnspecified() {
				return errors.New("ws requires a specific listen address")
			}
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
