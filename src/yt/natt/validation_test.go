package natt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/huin/goupnp"
	natpmp "github.com/jackpal/go-nat-pmp"
)

const igdDesc = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>%s</controlURL><eventSubURL>/evt</eventSubURL><SCPDURL>/scpd.xml</SCPDURL>
</service></serviceList></device></root>`

// fakeIGD serves a WANIPConnection:1 device that reports external as its WAN
// address and counts AddPortMapping requests.
func fakeIGD(t *testing.T, external, control string) (*url.URL, *int) {
	added := new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/desc.xml" {
			fmt.Fprintf(w, igdDesc, control)
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		action := r.Header.Get("SOAPAction")
		action = strings.Trim(action[strings.Index(action, "#")+1:], `"`)
		body := ""
		switch action {
		case "GetExternalIPAddress":
			body = "<NewExternalIPAddress>" + external + "</NewExternalIPAddress>"
		case "AddPortMapping":
			*added++
		}
		w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
		fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:%sResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">%s</u:%sResponse></s:Body></s:Envelope>`, action, body, action)
	}))
	t.Cleanup(srv.Close)
	loc, _ := url.Parse(srv.URL + "/desc.xml")
	return loc, added
}

type fakePMP struct {
	external [4]byte
	err      error
}

func (f fakePMP) GetExternalAddress() (*natpmp.GetExternalAddressResult, error) {
	return &natpmp.GetExternalAddressResult{ExternalIPAddress: f.external}, f.err
}
func (f fakePMP) AddPortMapping(_ string, internal, _ int, lease int) (*natpmp.AddPortMappingResult, error) {
	return &natpmp.AddPortMappingResult{InternalPort: uint16(internal), MappedExternalPort: uint16(internal), PortMappingLifetimeInSeconds: uint32(lease)}, nil
}

// stubNetwork sets the default-route gateway and the IGD discovered at loc.
func stubNetwork(t *testing.T, gw string, loc *url.URL, pmp pmpClient) {
	route, discover, client := defaultRoute, discoverIGD, newPMP
	t.Cleanup(func() { defaultRoute, discoverIGD, newPMP = route, discover, client })
	defaultRoute = func() (netip.Addr, netip.Addr, bool) {
		return netip.MustParseAddr(gw), netip.MustParseAddr("127.0.0.1"), true
	}
	discoverIGD = func(ctx context.Context) []goupnp.MaybeRootDevice {
		if loc == nil {
			return nil
		}
		root, err := goupnp.DeviceByURLCtx(ctx, loc)
		return []goupnp.MaybeRootDevice{{Root: root, Location: loc, LocalAddr: net.IPv4(127, 0, 0, 1), Err: err}}
	}
	newPMP = func(netip.Addr, netip.Addr) pmpClient { return pmp }
}
func published(leases map[leaseID]lease) []string {
	var out []string
	for _, l := range leases {
		out = append(out, l.endpoint)
	}
	slices.Sort(out)
	return out
}

func TestMappingsOnlyFromDefaultGatewayWithPublicIP(t *testing.T) {
	binds := []binding{{"UDP", netip.IPv4Unspecified(), 23235}}
	noPMP := fakePMP{err: errors.New("no NAT-PMP")}
	for _, c := range []struct {
		name, gw, external, control string
		want                        []string
	}{
		{"valid", "127.0.0.1", "93.184.216.34", "/ctl", []string{"quic://93.184.216.34:23235"}},
		{"foreign location", "192.168.1.1", "93.184.216.34", "/ctl", nil},
		{"foreign control URL", "127.0.0.1", "93.184.216.34", "http://192.168.1.66:5000/ctl", nil},
		{"private IP", "127.0.0.1", "192.168.0.2", "/ctl", nil},
		{"CGNAT IP", "127.0.0.1", "100.64.1.2", "/ctl", nil},
		{"documentation IP", "127.0.0.1", "203.0.113.5", "/ctl", nil},
	} {
		loc, added := fakeIGD(t, c.external, c.control)
		stubNetwork(t, c.gw, loc, noPMP)
		if got := published(createMappings(context.Background(), "a1b2c3", binds)); !slices.Equal(got, c.want) {
			t.Errorf("%s: published %v, want %v", c.name, got, c.want)
		}
		if c.want == nil && c.gw != "127.0.0.1" && *added != 0 {
			t.Errorf("%s: mapping requested from a foreign IGD", c.name)
		}
	}
	for _, c := range []struct {
		external [4]byte
		want     []string
	}{
		{[4]byte{93, 184, 216, 34}, []string{"quic://93.184.216.34:23235"}},
		{[4]byte{10, 0, 0, 1}, nil},
		{[4]byte{127, 0, 0, 1}, nil},
		{[4]byte{169, 254, 1, 1}, nil},
		{[4]byte{240, 0, 0, 1}, nil},
	} {
		stubNetwork(t, "192.168.1.1", nil, fakePMP{external: c.external})
		if got := published(createMappings(context.Background(), "a1b2c3", binds)); !slices.Equal(got, c.want) {
			t.Errorf("NAT-PMP %v: published %v, want %v", c.external, got, c.want)
		}
	}
}

func TestMappedEndpointsNeedMemberObservedIP(t *testing.T) {
	now := time.Now()
	mapped := []string{"quic://93.184.216.34:23235", "tls://93.184.216.34:23235", "quic://198.51.100.7:23235"}
	obs := func(ip string, at time.Time) Observation {
		return Observation{Source: netip.MustParseAddr("192.0.2.9"), Address: netip.AddrPortFrom(netip.MustParseAddr(ip), 40000), Transport: "quic", At: at}
	}
	if got := Confirmed(mapped, nil, now); got != nil {
		t.Fatal("unconfirmed mapping published:", got)
	}
	if got := Confirmed(mapped, []Observation{obs("93.184.216.34", now.Add(-12*time.Minute))}, now); got != nil {
		t.Fatal("stale observation confirmed:", got)
	}
	// The observed port differs from the mapped one; only the IP must match.
	if got := Confirmed(mapped, []Observation{obs("::ffff:93.184.216.34", now), obs("192.0.2.1", now)}, now); !slices.Equal(got, mapped[:2]) {
		t.Fatal(got)
	}
}
