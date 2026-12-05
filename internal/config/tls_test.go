package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_TLSOnHMAC(t *testing.T) {
	withHMACEnv(t)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RFC2136_USE_TLS", "true")
	t.Setenv("RFC2136_TLS_CA", ca)
	t.Setenv("RFC2136_PORT", "853")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected: %v", err)
	}
	if !cfg.UseTLS || cfg.TLSCA != ca || cfg.Port != 853 {
		t.Fatalf("bad parse: %+v", cfg)
	}
}

func TestLoad_TLSRejected(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"gss-tsig", map[string]string{"RFC2136_USE_TLS": "true"}, "RFC2136_USE_TLS is set but RFC2136_AUTH_MODE=gss-tsig"},
		{"ca without tls", map[string]string{"RFC2136_TLS_CA": "/x"}, "RFC2136_TLS_CA is set but RFC2136_USE_TLS is off"},
		{"skip without tls", map[string]string{"RFC2136_SKIP_TLS_VERIFY": "true"}, "RFC2136_SKIP_TLS_VERIFY is set but RFC2136_USE_TLS is off"},
		{"cert without key", map[string]string{"RFC2136_USE_TLS": "true", "RFC2136_TLS_CLIENT_CERT": "/x"}, "must be set together"},
		{"missing ca file", map[string]string{"RFC2136_USE_TLS": "true", "RFC2136_TLS_CA": "/nonexistent/ca.pem"}, "RFC2136_TLS_CA:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "gss-tsig" {
				os.Clearenv()
				withRequiredEnv(t)
			} else {
				withHMACEnv(t)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}
