package dnsop

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"

	"github.com/miekg/dns"
)

// TLSConfig is DNS over TLS to the server, as external-dns does it for its
// rfc2136 provider (--rfc2136-use-tls, --rfc2136-skip-tls-verify, --tls-ca,
// --tls-client-cert, --tls-client-cert-key).
type TLSConfig struct {
	UseTLS                bool
	SkipTLSVerify         bool
	CAFilePath            string
	ClientCertFilePath    string
	ClientCertKeyFilePath string
}

// newDNSClient is external-dns makeClient: TCP, or with UseTLS a tcp-tls client
// whose server name is the host it dials, TLS 1.3 and ALPN "dot" per RFC 9103.
func (t TLSConfig) newDNSClient(host string) (*dns.Client, error) {
	c := &dns.Client{Net: "tcp"}
	if !t.UseTLS {
		return c, nil
	}
	cfg, err := newTLSConfig(t.ClientCertFilePath, t.ClientCertKeyFilePath, t.CAFilePath, host, t.SkipTLSVerify, tls.VersionTLS13)
	if err != nil {
		return nil, err
	}
	if cfg.NextProtos == nil {
		cfg.NextProtos = []string{"dot"}
	}
	c.Net = "tcp-tls"
	c.TLSConfig = cfg
	return c, nil
}

// newTLSConfig is external-dns pkg/tlsutils.NewTLSConfig. A nil RootCAs means
// the system roots.
func newTLSConfig(certPath, keyPath, caPath, serverName string, insecure bool, minVersion uint16) (*tls.Config, error) {
	if (certPath != "" && keyPath == "") || (certPath == "" && keyPath != "") {
		return nil, errors.New("either both cert and key or none must be provided")
	}
	var certificates []tls.Certificate
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("could not load TLS cert: %w", err)
		}
		certificates = append(certificates, cert)
	}
	var rootCAs *x509.CertPool
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("error reading %s: %w", caPath, err)
		}
		rootCAs = x509.NewCertPool()
		if !rootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("could not parse PEM certificates from %s", caPath)
		}
	}
	return &tls.Config{
		MinVersion:         minVersion,
		Certificates:       certificates,
		RootCAs:            rootCAs,
		InsecureSkipVerify: insecure, //nolint:gosec // opt-in, as external-dns --rfc2136-skip-tls-verify
		ServerName:         serverName,
	}, nil
}
