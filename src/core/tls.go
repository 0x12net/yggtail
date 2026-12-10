package core

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
)

func (c *Core) generateTLSConfig(cert *tls.Certificate) (*tls.Config, error) {
	config := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		ClientAuth:   tls.NoClientCert,
		GetClientCertificate: func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return cert, nil
		},
		VerifyPeerCertificate: c.verifyTLSCertificate,
		VerifyConnection:      c.verifyTLSConnection,
		InsecureSkipVerify:    true,
		MinVersion:            tls.VersionTLS13,
	}
	if c.authHandshake || c.manifestPush { // yggtail: require hybrid key exchange on overlay connections.
		requireHybridTLS(config)
	}
	if c.manifestPush { // yggtail: negotiate the push protocol only with clients that offer it.
		config.GetConfigForClient = pushServerConfig(config)
	}
	return config, nil
}

func (c *Core) verifyTLSCertificate(_ [][]byte, _ [][]*x509.Certificate) error {
	return nil
}

func (c *Core) verifyTLSConnection(state tls.ConnectionState) error {
	// yggtail: inline-key links and pushes never fall back to a classical
	// key exchange or classical server certificate.
	if c.inlineIdentity() {
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
			return fmt.Errorf("hybrid TLS required")
		}
		if len(state.PeerCertificates) > 0 {
			cert := state.PeerCertificates[0]
			suite := c.identity.Suite()
			id, ok := suite.CertificateID(cert.PublicKey)
			if !ok {
				return fmt.Errorf("peer certificate uses the wrong identity suite")
			}
			return checkIdentityCertificate(cert, suite, id)
		}
	}
	return nil
}
