package natt

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/huin/goupnp"
	igd "github.com/huin/goupnp/dcps/internetgateway2"
)

// SSDP search; tests point it at a responder on loopback and shorten the
// times.
var (
	ssdpGroup = "239.255.255.250:1900"
	ssdpWait  = 5 * time.Second // MX is 2 s; slow LANs answer late
	// discoverTimeout bounds the search and all description fetches together.
	discoverTimeout = 12 * time.Second
)

// maxFetches is how many distinct gateway Locations one search fetches. A LAN
// host can spoof answers from the gateway's IP; each fetch costs a dial to the
// gateway, so a flood must not turn into a port scan or a long stall. The cap
// is on fetches, not on answers read: the search listens for its whole time
// budget, so a few spoofed answers sent before the router's own do not hide
// it. A flood of more than maxFetches answers ahead of the router still can,
// which the remembered Location of [mapper] and the retry cover.
const maxFetches = 128

// igdTargets are the search targets; an IGD:2 also answers IGD:1.
var igdTargets = []string{
	"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
	"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
}

// searchFetchTimeout bounds one description fetch during discovery: fetches
// run one at a time, so a few spoofed Locations that point at filtered ports
// must not use the whole deadline before the router's own is tried. The
// router's description is small and local.
var searchFetchTimeout = 2 * time.Second

// descriptionLimit bounds a device description and a SOAP answer.
const descriptionLimit = 256 << 10

var errRedirect = errors.New("gateway HTTP redirect refused")

// gatewayHTTP talks to the gateway only: no proxy, no redirects, a timeout and
// a bounded body. goupnp's default client follows redirects and reads without
// limit.
var gatewayHTTP = &http.Client{
	Timeout:       soapTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	Transport: boundedTransport{&http.Transport{
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  soapTimeout,
		MaxResponseHeaderBytes: 16 << 10,
	}},
}

type boundedTransport struct{ base http.RoundTripper }

func (t boundedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(r)
	if err == nil {
		resp.Body = &boundedBody{resp.Body, descriptionLimit}
	}
	return resp, err
}

var errBodyTooLarge = errors.New("gateway answer too large")

type boundedBody struct {
	io.ReadCloser
	left int64
}

func (b *boundedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errBodyTooLarge
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.ReadCloser.Read(p)
	b.left -= int64(n)
	return n, err
}

type gatewayDevice struct {
	root     *goupnp.RootDevice
	location *url.URL
}

// discoverIGD yields the gateway's root devices in the order their SSDP
// answers arrive, fetching each description only when the previous one was not
// used; the caller stops at the first device with a usable WAN service.
// Answers from any other host, and Locations that do not point to the gateway,
// are dropped before any HTTP request, so a LAN host cannot make the node
// fetch a URL of its choice. The search keeps listening while descriptions are
// fetched, so a quick answer with a dead Location does not hide the router's
// own later answer.
func discoverIGD(ctx context.Context, gw, src netip.Addr) iter.Seq[gatewayDevice] {
	return func(yield func(gatewayDevice) bool) {
		ctx, cancel := context.WithTimeout(ctx, discoverTimeout)
		defer cancel()
		for loc := range searchSSDP(ctx, gw, src) {
			root, err := fetchDescription(ctx, loc, searchFetchTimeout)
			if err != nil {
				continue
			}
			if !yield(gatewayDevice{root, loc}) {
				return
			}
		}
	}
}

// searchSSDP sends M-SEARCH from src and delivers the distinct Locations the
// gateway answers with, at most maxFetches, until ssdpWait or ctx ends.
func searchSSDP(ctx context.Context, gw, src netip.Addr) <-chan *url.URL {
	out := make(chan *url.URL, maxFetches)
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0)))
	if err != nil {
		close(out)
		return out
	}
	dst, err := net.ResolveUDPAddr("udp4", ssdpGroup)
	if err != nil {
		_ = conn.Close()
		close(out)
		return out
	}
	for range 2 {
		for _, st := range igdTargets {
			msg := "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: " + st + "\r\n\r\n"
			_, _ = conn.WriteTo([]byte(msg), dst)
		}
	}
	go func() {
		defer close(out)
		defer conn.Close()
		deadline := time.Now().Add(ssdpWait)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = conn.SetReadDeadline(deadline)
		stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
		defer stop()
		var seen []string
		buf := make([]byte, 2048)
		for ctx.Err() == nil && time.Now().Before(deadline) {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					return
				}
				continue
			}
			loc := gatewayLocation(buf[:n], from, gw)
			if loc == nil || len(seen) >= maxFetches || slices.Contains(seen, loc.String()) {
				continue
			}
			seen = append(seen, loc.String())
			out <- loc // never blocks: the buffer holds maxFetches
		}
	}()
	return out
}

// gatewayLocation parses one SSDP answer and returns its Location if both the
// sender and the Location host are the gateway. The host must be the
// gateway's IPv4 literal (any port); names, IPv6 forms and userinfo are
// refused.
func gatewayLocation(packet []byte, from netip.AddrPort, gw netip.Addr) *url.URL {
	if from.Addr().Unmap() != gw {
		return nil
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(packet)), nil)
	if err != nil {
		return nil
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !slices.Contains(igdTargets, resp.Header.Get("ST")) {
		return nil
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Scheme != "http" || loc.User != nil || !atHost(loc, gw) {
		return nil
	}
	return loc
}

// knownDevice fetches the description at loc, the Location that last gave a
// usable WAN service, by unicast, without a search. loc must still point to
// the gateway; the caller falls back to discovery when it returns false.
func knownDevice(ctx context.Context, loc *url.URL, gw netip.Addr) (gatewayDevice, bool) {
	if loc == nil || loc.Scheme != "http" || loc.User != nil || !atHost(loc, gw) {
		return gatewayDevice{}, false
	}
	root, err := fetchDescription(ctx, loc, soapTimeout)
	if err != nil {
		return gatewayDevice{}, false
	}
	return gatewayDevice{root, loc}, true
}

// fetchDescription reads a root device description with gatewayHTTP.
func fetchDescription(ctx context.Context, loc *url.URL, timeout time.Duration) (*goupnp.RootDevice, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, loc.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := gatewayHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device description: HTTP %s", resp.Status)
	}
	root := new(goupnp.RootDevice)
	decoder := xml.NewDecoder(resp.Body)
	decoder.DefaultSpace = goupnp.DeviceXMLNamespace
	if err := decoder.Decode(root); err != nil {
		return nil, fmt.Errorf("device description: %w", err)
	}
	base := loc
	if root.URLBaseStr != "" {
		if base, err = url.Parse(root.URLBaseStr); err != nil {
			return nil, fmt.Errorf("device description: %w", err)
		}
	}
	root.SetURLBase(base)
	return root, nil
}

// atHost reports whether the URL's host is the gateway's IPv4 address
// literally: an IPv4-mapped IPv6 or zoned form is not accepted.
func atHost(u *url.URL, gw netip.Addr) bool {
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && a.Is4() && a == gw
}

// igdClient picks the first WAN connection service of the device and makes it
// use gatewayHTTP.
func igdClient(d gatewayDevice) (igdService, *url.URL) {
	if v, _ := igd.NewWANIPConnection2ClientsFromRootDevice(d.root, d.location); len(v) > 0 {
		v[0].SOAPClient.HTTPClient = *gatewayHTTP
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	if v, _ := igd.NewWANIPConnection1ClientsFromRootDevice(d.root, d.location); len(v) > 0 {
		v[0].SOAPClient.HTTPClient = *gatewayHTTP
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	if v, _ := igd.NewWANPPPConnection1ClientsFromRootDevice(d.root, d.location); len(v) > 0 {
		v[0].SOAPClient.HTTPClient = *gatewayHTTP
		return v[0], &v[0].SOAPClient.EndpointURL
	}
	return nil, nil
}
