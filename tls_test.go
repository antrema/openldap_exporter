package main

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	log "log/slog"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"gopkg.in/ldap.v2"
)

func TestVerifyPeer(t *testing.T) {
	ca := newTestCA(t, "test CA")
	otherCA := newTestCA(t, "other CA")
	inOneDay := time.Now().Add(24 * time.Hour).Truncate(time.Second)
	oneDayAgo := time.Now().Add(-24 * time.Hour).Truncate(time.Second)

	tests := []struct {
		name       string
		leaf       *testLeaf
		roots      *x509.CertPool
		serverName string
		wantErr    bool
	}{
		{"valid", ca.issue(t, inOneDay, "ldap1.example.com"), ca.pool(), "ldap1.example.com", false},
		{"expired", ca.issue(t, oneDayAgo, "ldap1.example.com"), ca.pool(), "ldap1.example.com", true},
		{"unknown CA", otherCA.issue(t, inOneDay, "ldap1.example.com"), ca.pool(), "ldap1.example.com", true},
		{"wrong name", ca.issue(t, inOneDay, "ldap2.example.com"), ca.pool(), "ldap1.example.com", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen *x509.Certificate
			err := verifyPeer([]*x509.Certificate{tt.leaf.cert}, tt.roots, tt.serverName,
				func(c *x509.Certificate) { seen = c })
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if seen == nil || !seen.NotAfter.Equal(tt.leaf.cert.NotAfter) {
				t.Fatalf("certificate not recorded before the check")
			}
		})
	}
}

func TestVerifyPeerNoCertificate(t *testing.T) {
	if err := verifyPeer(nil, x509.NewCertPool(), "ldap1", nil); err == nil {
		t.Fatal("want an error when the server sends no certificate")
	}
}

// TestNewTLSConfigHandshake runs a real TLS handshake on loopback TCP, to check
// that VerifyConnection is called with InsecureSkipVerify set.
func TestNewTLSConfigHandshake(t *testing.T) {
	ca := newTestCA(t, "test CA")
	notAfter := time.Now().Add(-time.Hour).Truncate(time.Second)
	leaf := ca.issue(t, notAfter, "ldap1.example.com")
	caFile := writePEM(t, t.TempDir(), "ca.crt", "CERTIFICATE", ca.cert.Raw)

	for _, tt := range []struct {
		name       string
		serverName string
	}{
		{"expired certificate", "ldap1.example.com"},
		{"expired certificate and wrong name", "other.example.com"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var seen time.Time
			cfg, err := newTLSConfig(caFile, tt.serverName, func(c *x509.Certificate) { seen = c.NotAfter })
			if err != nil {
				t.Fatal(err)
			}
			clientConn, serverConn := tcpPair(t)
			defer func() { _ = clientConn.Close() }()
			go func() {
				defer func() { _ = serverConn.Close() }()
				srv := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{{
					Certificate: [][]byte{leaf.der},
					PrivateKey:  leaf.key,
				}}})
				_ = srv.Handshake()
			}()
			if err := tls.Client(clientConn, cfg).Handshake(); err == nil {
				t.Fatal("want a handshake error for a not valid certificate")
			}
			if !seen.Equal(notAfter) {
				t.Fatalf("NotAfter = %v, want %v", seen, notAfter)
			}
		})
	}
}

func TestLoadRoots(t *testing.T) {
	dir := t.TempDir()
	if _, err := loadRoots(filepath.Join(dir, "missing.crt")); err == nil {
		t.Error("want an error for a missing file")
	}
	bad := filepath.Join(dir, "bad.crt")
	if err := os.WriteFile(bad, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRoots(bad); err == nil {
		t.Error("want an error for a file with no PEM certificate")
	}
	if pool, err := loadRoots(""); err != nil || pool == nil {
		t.Errorf("want the system pool, got %v, %v", pool, err)
	}
}

func TestServerNameFromAddr(t *testing.T) {
	for addr, want := range map[string]string{
		"ldap1.example.com:389": "ldap1.example.com",
		"127.0.0.1:389":         "127.0.0.1",
		"ldap1.example.com":     "ldap1.example.com",
		"[::1]:389":             "::1",
	} {
		if got := serverNameFromAddr(addr); got != want {
			t.Errorf("serverNameFromAddr(%q) = %q, want %q", addr, got, want)
		}
	}
}

func TestRecordCert(t *testing.T) {
	notAfter := time.Date(2026, 12, 28, 9, 18, 40, 0, time.UTC)
	recordCert(&x509.Certificate{NotAfter: notAfter})
	if got := testutil.ToFloat64(tlsCertNotAfterGauge); got != float64(notAfter.Unix()) {
		t.Fatalf("gauge = %v, want %v", got, notAfter.Unix())
	}
}

func TestSetReplicationValue(t *testing.T) {
	s := &Scraper{log: log.Default()}
	q := &query{searchAttr: monitorReplicationFilter, metric: monitorReplicationGauge}
	entry := ldap.NewEntry("dc=example,dc=com", map[string][]string{
		"contextCSN": {"20261208225224.558010Z#000000#000#000000"},
	})
	s.setReplicationValue([]*ldap.Entry{entry}, q)

	want := time.Date(2026, 12, 8, 22, 52, 24, 0, time.UTC).Unix()
	got := testutil.ToFloat64(monitorReplicationGauge.WithLabelValues("000", "gt"))
	if got != float64(want) {
		t.Fatalf("gt = %v, want %v", got, want)
	}
}

// tcpPair returns two connected loopback TCP connections. Unlike net.Pipe,
// they are buffered, so both sides of a TLS handshake can write at once.
func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := ln.Accept()
	if err != nil {
		_ = client.Close()
		t.Fatal(err)
	}
	return client, server
}
