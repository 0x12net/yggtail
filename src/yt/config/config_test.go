package config

import (
	"encoding/json"
	"path/filepath"
	"reflect"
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
	got, err = Load(filepath.Join(t.TempDir(), "config.hjson"))
	if err != nil || !reflect.DeepEqual(got, Default()) {
		t.Fatalf("missing file = %+v, %v", got, err)
	}
}

func TestInvalid(t *testing.T) {
	for _, input := range []string{`{unknown:true}`, `{NAT:{}}`, `{nat:{unknown:false}}`, `{nat:null}`, `{listen:[null]}`, `{listen:1}`, `{tun:{mtu:1250}}`, `{dns:{systemd_resolved:"off"}}`, `{dns:{system:"all"}}`, `{dns:{system:"domains"}}`, `{firewall:"off"}`, `{links:{direct_idle_timeout:"soon"}}`, `{nat:{upnp:true,upnp:false}}`, `{log_level:"verbose"}`, `{tun:{name:"ygg%d"}}`, `{tun:{name:"\u0001"}}`, `{tun:{name:"yggtail-a1b2c3de"}}`, `{tun:{name:"."}}`, `{tun:{name:"a b"}}`} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted invalid %s", input)
		}
	}
	for _, name := range []string{"yggtail-a1b2c3", "ygg_0.mesh-15ch", "t"} {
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
	for _, input := range []string{`{listen:["tcp://localhost:80"]}`, `{listen:["ws://127.0.0.1:8080"]}`, `{listen:["wss://[::]:443"]}`, `{advertise:["wss://vpn.example.com/path"]}`, `{advertise:["wss://vpn.example.com:443"]}`, `{advertise:["ws://127.0.0.1:80"]}`, `{advertise:["socks://127.0.0.1:1080"]}`, `{advertise:["tls://vpn.example.com"]}`, `{advertise:["host:99999"]}`, `{dns:{listen:"auto:0"}}`, `{dns:{nameservers:["dns.example.com"]}}`, `{dns:{nameservers:["system"]}}`, `{dns:{nameservers:["network"]}}`, `{dns:{nameservers:["192.0.2.1:0"]}}`} {
		if _, err := Parse([]byte(input)); err == nil {
			t.Errorf("accepted %s", input)
		}
	}
}
