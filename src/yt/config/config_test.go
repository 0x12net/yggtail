package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/hjson/hjson-go/v4"
)

func TestTemplate(t *testing.T) {
	var template, defaults map[string]any
	if err := hjson.Unmarshal([]byte(Template), &template); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(Default())
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &defaults); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(template, defaults) {
		t.Fatalf("template differs from defaults:\n%v\n%v", template, defaults)
	}
	got, err := Parse([]byte(Template))
	if err != nil || !reflect.DeepEqual(got, Default()) {
		t.Fatalf("Parse(template) = %+v, %v", got, err)
	}
}

func TestPartial(t *testing.T) {
	got, err := Parse([]byte("{nat:{ upnp: false }\n dns:{nameservers:[\"192.0.2.1\"], system:\"resolv.conf\"}\n log_level: debug\n}"))
	want := Default()
	want.NAT.UPnP = false
	want.DNS.Nameservers = []string{"192.0.2.1"}
	want.DNS.System = "resolv.conf"
	want.LogLevel = "debug"
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Parse = %+v, %v", got, err)
	}
	missing := filepath.Join(t.TempDir(), "config.hjson")
	if _, err = Load(missing); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Load(missing file) = %v", err)
	}
	got, found, err := LoadOptional(missing)
	if err != nil || found || !reflect.DeepEqual(got, Default()) {
		t.Fatalf("LoadOptional(missing file) = %+v, %v, %v", got, found, err)
	}
	if err := os.WriteFile(missing, []byte("{log_level: debug\n}"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, found, err = LoadOptional(missing); err != nil || !found || got.LogLevel != "debug" {
		t.Fatalf("LoadOptional(file) = %+v, %v, %v", got, found, err)
	}
	if err := os.WriteFile(missing, []byte("{typo: 1\n}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, found, err = LoadOptional(missing); err == nil || found {
		t.Fatalf("LoadOptional(invalid file) = %v, %v", found, err)
	}
}

func TestInvalid(t *testing.T) {
	for _, input := range []string{`{unknown:true}`, `{NAT:{}}`, `{nat:{unknown:false}}`, `{nat:null}`, `{listen:[null]}`, `{listen:1}`, `{tun:{mtu:1250}}`, `{dns:{systemd_resolved:"off"}}`, `{dns:{system:"all"}}`, `{dns:{system:"domains"}}`, `{firewall:"off"}`, `{links:{direct_idle_timeout:"soon"}}`, `{nat:{upnp:true,upnp:false}}`, `{log_level:"verbose"}`, `{tun:{name:"ygg%d"}}`, `{tun:{name:"\u0001"}}`, `{tun:{name:"yggtail-a1b2c3de"}}`, `{tun:{name:"."}}`, `{tun:{name:"a b"}}`, `{tun:{name:"lo"}}`, `{admin:"/run/x.sock"}`, `{admin:"unix://host/run/x.sock"}`, `{admin:"unix://run/x.sock"}`, `{admin:"tcp://127.0.0.1:9001"}`, `{admin:"unix://"}`} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted invalid %s", input)
		}
	}
	if cfg, err := Parse([]byte(`{admin:"unix:///run/x.sock"}`)); err != nil || cfg.Admin != "unix:///run/x.sock" {
		t.Errorf("rejected admin socket: %v", err)
	}
	if path, err := AdminPath("unix:///run/x.sock"); err != nil || path != "/run/x.sock" {
		t.Errorf("AdminPath = %q, %v", path, err)
	}
	for _, name := range []string{"yggtail-a1b2c3", "ygg_0.mesh-15ch", "t", "lo0", "loop"} {
		if _, err := Parse([]byte(`{tun:{name:"` + name + `"}}`)); err != nil {
			t.Errorf("rejected %s: %v", name, err)
		}
	}
}

func TestEndpointConfig(t *testing.T) {
	for _, input := range []string{`{listen:["::","[::]:443","quic://[::]:23235","tls://127.0.0.1:8443"]}`, `{advertise:["vpn.example.com","tls://203.0.113.5:443","tls://vpn.example.com:443"]}`, `{dns:{listen:"auto:5353", nameservers:["[2001:db8::1]:53","192.0.2.1","192.0.2.2:5353"]}}`} {
		if _, err := Parse([]byte(input)); err != nil {
			t.Errorf("%s: %v", input, err)
		}
	}
	for _, input := range []string{`{listen:["tcp://localhost:80"]}`, `{listen:["ws://127.0.0.1:8080"]}`, `{listen:["wss://[::]:443"]}`, `{advertise:["wss://vpn.example.com/path"]}`, `{advertise:["wss://vpn.example.com:443"]}`, `{advertise:["ws://127.0.0.1:80"]}`, `{advertise:["socks://127.0.0.1:1080"]}`, `{advertise:["tls://vpn.example.com"]}`, `{advertise:["host:99999"]}`, `{dns:{listen:"auto:0"}}`, `{dns:{nameservers:["dns.example.com"]}}`, `{dns:{nameservers:["system"]}}`, `{dns:{nameservers:["network"]}}`, `{dns:{nameservers:["192.0.2.1:0"]}}`, `{dns:{nameservers:["fe80::1%eth0"]}}`, `{dns:{nameservers:["[fe80::1%eth0]:53"]}}`, `{dns:{nameservers:["0.0.0.0"]}}`, `{dns:{nameservers:["0.0.0.0:53"]}}`, `{dns:{nameservers:["::"]}}`, `{dns:{nameservers:["[::]:53"]}}`, `{dns:{nameservers:["::ffff:0.0.0.0"]}}`} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}

// subnet.interfaces names the LAN interfaces a subnet router forwards from
// (D-26): interface names only, not lo or tun, each once; empty by default.
func TestSubnetInterfaces(t *testing.T) {
	if got := Default().Subnet.Interfaces; got == nil || len(got) != 0 {
		t.Fatalf("default %v", got)
	}
	cfg, err := Parse([]byte(`{subnet:{interfaces:["lan0","br-lan.10"]}}`))
	if err != nil || !reflect.DeepEqual(cfg.Subnet.Interfaces, []string{"lan0", "br-lan.10"}) {
		t.Fatalf("Parse = %v, %v", cfg.Subnet.Interfaces, err)
	}
	for _, input := range []string{`{subnet:{interfaces:["lo"]}}`, `{subnet:{interfaces:["eth*"]}}`, `{subnet:{interfaces:[""]}}`, `{subnet:{interfaces:[".."]}}`, `{subnet:{interfaces:["a\"b"]}}`, `{subnet:{interfaces:["sixteen-chars-xx"]}}`, `{subnet:{interfaces:["lan0","lan0"]}}`, `{tun:{name:"mesh"},subnet:{interfaces:["mesh"]}}`, `{subnet:{interfaces:["yggtail-d4e5f6"]}}`, `{subnet:{interfaces:"lan0"}}`, `{subnet:{iface:["lan0"]}}`} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted invalid %s", input)
		}
	}
}

// subnet.interfaces without the nftables firewall is valid but has no effect.
func TestWarnings(t *testing.T) {
	cfg, err := Parse([]byte(`{firewall:"none",subnet:{interfaces:["lan0"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if w := cfg.Warnings(); len(w) != 1 || !strings.Contains(w[0], "subnet.interfaces") {
		t.Fatalf("warnings %q", w)
	}
	cfg.Firewall = "nftables"
	if w := cfg.Warnings(); len(w) != 0 {
		t.Fatalf("warnings %q", w)
	}
}
