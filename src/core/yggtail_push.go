package core

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/yggdrasil-network/yggdrasil-go/src/ironwood/types"
	"io"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/yggdrasil-network/yggdrasil-go/src/yt/wirelimits"
)

// ManifestPushALPN is the application protocol of the manifest push (yggtail,
// section 6.7). A connection that negotiates it never becomes a link.
const ManifestPushALPN = "yggtail-manifest-v1"

// MaxPushedEnvelope bounds the envelope of one push.
const MaxPushedEnvelope = wirelimits.MaxManifestEnvelope

// ManifestPushTimeout bounds one push exchange on both sides.
const ManifestPushTimeout = 10 * time.Second

// ManifestPush offers ManifestPushALPN on the tls and quic listeners.
// Without it, listeners behave as upstream.
type ManifestPush bool

func (ManifestPush) isSetupOption() {}

// SetManifestPushHandler receives push connections. The handler owns the
// connection until it returns; core closes it afterwards. Without a handler,
// push connections are closed at once.
func (c *Core) SetManifestPushHandler(f func(conn net.Conn, remote net.Addr)) {
	if f == nil {
		c.pushHandler.Store(nil)
	} else {
		c.pushHandler.Store(&f)
	}
}

// pushServerConfig negotiates the push protocol only with clients that offer
// it, so link clients, which offer no ALPN, see the upstream handshake.
func pushServerConfig(base *tls.Config) func(*tls.ClientHelloInfo) (*tls.Config, error) {
	return func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if !slices.Contains(hello.SupportedProtos, ManifestPushALPN) {
			return nil, nil
		}
		config := base.Clone()
		config.GetConfigForClient = nil
		config.NextProtos = []string{ManifestPushALPN}
		return config, nil
	}
}

func requireHybridTLS(config *tls.Config) {
	config.MinVersion = tls.VersionTLS13
	config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
}

// setPushClient makes the handshake fail unless the server negotiates the push
// protocol and its certificate is self-signed with key. TLS proves possession
// of the certificate key, and the check runs before the client sends anything.
func setPushClient(config *tls.Config, key ed25519.PublicKey, suite types.IdentitySuite) {
	config.NextProtos = []string{ManifestPushALPN}
	requireHybridTLS(config)
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.Version != tls.VersionTLS13 || cs.CurveID != tls.X25519MLKEM768 {
			return errors.New("hybrid TLS required")
		}
		if cs.NegotiatedProtocol != ManifestPushALPN {
			return errors.New("server does not accept manifest pushes")
		}
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no server certificate")
		}
		cert := cs.PeerCertificates[0]
		return checkIdentityCertificate(cert, suite, types.NodeID(key))
	}
}

// divertManifestPush hands a push connection to the handler before the link
// handshake. It returns false for a link connection. The whole push, TLS
// handshake included, ends by deadline (the admission deadline, or
// ManifestPushTimeout from now without one): past it the connection is
// closed whatever deadline the handler sets.
func (c *Core) divertManifestPush(conn net.Conn, deadline time.Time) bool {
	if !c.manifestPush {
		return false
	}
	if deadline.IsZero() {
		deadline = time.Now().Add(ManifestPushTimeout)
	}
	var proto string
	switch tc := conn.(type) {
	case *tls.Conn:
		ctx, cancel := context.WithDeadline(c.ctx, deadline)
		err := tc.HandshakeContext(ctx)
		cancel()
		if err != nil {
			c.log.Debugf("TLS handshake with %s failed: %s", conn.RemoteAddr(), err)
			return true
		}
		proto = tc.ConnectionState().NegotiatedProtocol
	case *linkQUICStream:
		proto = tc.ConnectionState().TLS.NegotiatedProtocol
	}
	if proto != ManifestPushALPN {
		return false
	}
	expire := time.AfterFunc(time.Until(deadline), func() { _ = conn.Close() })
	defer expire.Stop()
	if h := c.pushHandler.Load(); h != nil {
		(*h)(conn, conn.RemoteAddr())
	}
	closePush(conn)
	return true
}

// closePush lets a QUIC verdict reach the client before the connection is
// closed: closing a QUIC connection discards unacknowledged stream data.
func closePush(conn net.Conn) {
	if qs, ok := conn.(*linkQUICStream); ok {
		_ = qs.Stream.Close()
		select {
		case <-qs.Conn.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}
	_ = conn.Close()
}

// PushManifest pushes envelope to the node at u, which must prove key, and
// returns its verdict: 0 accepted, 1 not newer, 2 rejected (section 6.7).
// quic uses the shared transport, so the push leaves the listening port.
func (c *Core) PushManifest(ctx context.Context, u *url.URL, key ed25519.PublicKey, envelope []byte) (byte, error) {
	if len(key) != ed25519.PublicKeySize {
		return 0, errors.New("invalid key")
	}
	var proto linkProtocol
	switch strings.ToLower(u.Scheme) {
	case "tls":
		proto = c.links.tls
	case "quic":
		proto = c.links.quic
	default:
		return 0, ErrLinkUnrecognisedSchema
	}
	ctx, cancel := context.WithTimeout(ctx, ManifestPushTimeout)
	defer cancel()
	conn, err := proto.dial(ctx, u, linkInfo{}, linkOptions{tlsSNI: u.Query().Get("sni"), pushKey: key})
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return ExchangeManifestPush(ctx, conn, envelope)
}

// DialManifestPush pushes like Core.PushManifest without a node: the admin
// machine dials from an ephemeral socket and presents no certificate.
func DialManifestPush(ctx context.Context, u *url.URL, key ed25519.PublicKey, envelope []byte) (byte, error) {
	if len(key) != ed25519.PublicKeySize {
		return 0, errors.New("invalid key")
	}
	return DialManifestPushWithSuite(ctx, u, types.NodeID(key), envelope, types.Ed25519Suite{})
}

// DialManifestPushWithSuite verifies the server certificate against the pinned node ID.
func DialManifestPushWithSuite(ctx context.Context, u *url.URL, id types.NodeID, envelope []byte, suite types.IdentitySuite) (byte, error) {
	ctx, cancel := context.WithTimeout(ctx, ManifestPushTimeout)
	defer cancel()
	config := &tls.Config{InsecureSkipVerify: true, ServerName: u.Hostname()}
	if sni := u.Query().Get("sni"); sni != "" {
		config.ServerName = sni
	}
	setPushClient(config, id[:], suite)
	var conn net.Conn
	switch strings.ToLower(u.Scheme) {
	case "tls":
		tc, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", u.Host)
		if err != nil {
			return 0, err
		}
		conn = tc
	case "quic":
		qc, err := quic.DialAddr(ctx, u.Host, config, &quic.Config{MaxIdleTimeout: ManifestPushTimeout})
		if err != nil {
			return 0, err
		}
		qs, err := qc.OpenStreamSync(ctx)
		if err != nil {
			_ = qc.CloseWithError(1, "stream error")
			return 0, err
		}
		conn = newLinkQUICStream(qc, qs, qc.LocalAddr())
	default:
		return 0, ErrLinkUnrecognisedSchema
	}
	defer conn.Close()
	return ExchangeManifestPush(ctx, conn, envelope)
}

// ExchangeManifestPush sends len(u32 BE) || envelope and reads the one-byte verdict.
func ExchangeManifestPush(ctx context.Context, conn net.Conn, envelope []byte) (byte, error) {
	if len(envelope) > MaxPushedEnvelope {
		return 0, fmt.Errorf("envelope exceeds %d bytes", MaxPushedEnvelope)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	msg := binary.BigEndian.AppendUint32(nil, uint32(len(envelope)))
	if _, err := conn.Write(append(msg, envelope...)); err != nil {
		return 0, err
	}
	var verdict [1]byte
	if _, err := io.ReadFull(conn, verdict[:]); err != nil {
		return 0, fmt.Errorf("no verdict: %w", err)
	}
	if verdict[0] > 2 {
		return 0, fmt.Errorf("unknown verdict %d", verdict[0])
	}
	return verdict[0], nil
}

// ReadManifestPush reads the envelope of a push on the server side. ok is
// false when the declared length exceeds MaxPushedEnvelope; the body is then
// not read.
func ReadManifestPush(conn net.Conn) (envelope []byte, ok bool, err error) {
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, false, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n > uint32(MaxPushedEnvelope) {
		return nil, false, nil
	}
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, conn, int64(n)); err != nil {
		return nil, false, err
	}
	return buf.Bytes(), true, nil
}
