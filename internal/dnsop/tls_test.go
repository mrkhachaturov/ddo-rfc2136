package dnsop

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// serveDoT starts a DoT server for example.com. with a certificate for
// localhost (no IP SAN), signed by a CA written to the returned path. It answers AXFR with
// zoneRRs and UPDATE with NOERROR, both TSIG-verified, and records the ALPN
// and TLS version each connection negotiated.
func serveDoT(t *testing.T, key, secret string) (addr, caPath string, seen chan tls.ConnectionState) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{"localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPath = filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	seen = make(chan tls.ConnectionState, 4)
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}},
		NextProtos:   []string{"dot"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			seen <- cs
			return nil
		},
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}

	mux := dns.NewServeMux()
	mux.HandleFunc("example.com.", func(w dns.ResponseWriter, r *dns.Msg) {
		if r.IsTsig() == nil || w.TsigStatus() != nil {
			m := new(dns.Msg)
			_ = w.WriteMsg(m.SetRcode(r, dns.RcodeRefused))
			return
		}
		if r.Opcode == dns.OpcodeUpdate {
			m := new(dns.Msg)
			m.SetReply(r)
			m.SetTsig(key, dns.HmacSHA256, tsigFudge, time.Now().Unix())
			_ = w.WriteMsg(m)
			return
		}
		tr := new(dns.Transfer)
		ch := make(chan *dns.Envelope, 1)
		ch <- &dns.Envelope{RR: zoneRRs(t)}
		close(ch)
		_ = tr.Out(w, r, ch)
	})
	srv := &dns.Server{
		Listener: l, Net: "tcp-tls", Handler: mux, TsigSecret: map[string]string{key: secret},
		// The default accept func answers anything but QUERY/NOTIFY with NOTIMP.
		MsgAcceptFunc: func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
	}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l.Addr().String(), caPath, seen
}

func dotClient(t *testing.T, key, secret, caPath string) *TSIGClient {
	t.Helper()
	return NewTSIGClient(key, secret, dns.HmacSHA256, false,
		TLSConfig{UseTLS: true, CAFilePath: caPath}, 3*time.Second, 3*time.Second)
}

func TestTSIGClient_DoT_UpdateAndAXFR(t *testing.T) {
	const key, secret = "ddo.", "c2VjcmV0"
	addr, ca, seen := serveDoT(t, key, secret)
	_, port := hostPort(t, addr)
	host := "localhost"
	c := dotClient(t, key, secret, ca)

	res := c.AXFR(host, port, "example.com")
	if !res.OK || len(res.Records) != 1 {
		t.Fatalf("AXFR over TLS: %+v", res)
	}
	upd := c.Update(host, port, "example.com", nil, []Change{{Op: "add", Record: Record{Name: "app.example.com", Type: "A", TTL: 60, Value: "10.0.0.6"}}})
	if !upd.OK {
		t.Fatalf("UPDATE over TLS: %+v", upd)
	}
	for i := 0; i < 2; i++ {
		cs := <-seen
		if cs.Version != tls.VersionTLS13 || cs.NegotiatedProtocol != "dot" || cs.ServerName != "localhost" {
			t.Fatalf("connection %d: version=%x alpn=%q sni=%q", i, cs.Version, cs.NegotiatedProtocol, cs.ServerName)
		}
	}
}

// The server name is the host as written, so an IP literal the certificate does
// not name must fail verification rather than silently connect.
func TestTSIGClient_DoT_RejectsWrongName(t *testing.T) {
	const key, secret = "ddo.", "c2VjcmV0"
	addr, ca, _ := serveDoT(t, key, secret)
	ip, port := hostPort(t, addr)
	c := dotClient(t, key, secret, ca)

	if res := c.AXFR(ip, port, "example.com"); res.OK {
		t.Fatalf("AXFR to an address the certificate does not name must fail, got %+v", res)
	}
	if res := c.Update(ip, port, "example.com", nil, nil); res.OK {
		t.Fatalf("UPDATE to an address the certificate does not name must fail, got %+v", res)
	}
}
