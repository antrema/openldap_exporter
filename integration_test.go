//go:build integration

package main

import (
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"os/exec"
	"strings"
	"testing"
	"time"

	log "log/slog"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

const (
	testImage  = "openldap-exporter-test-slapd"
	testSuffix = "dc=example,dc=com"
	monitorDN  = "cn=monitor,dc=example,dc=com"
	monitorPW  = "monitorpw"
)

// TestIntegration runs the scraper against a real slapd in Docker.
// Run it with: go test -tags integration ./...
func TestIntegration(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not found")
	}
	ca := newTestCA(t, "test CA")
	otherCA := newTestCA(t, "other CA")
	notAfter := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Second)
	leaf := ca.issue(t, notAfter, "localhost")

	certDir := t.TempDir()
	caFile := writePEM(t, certDir, "ca.crt", "CERTIFICATE", ca.cert.Raw)
	writePEM(t, certDir, "server.crt", "CERTIFICATE", leaf.der)
	writePEM(t, certDir, "server.key", "EC PRIVATE KEY", keyDER(t, leaf.key))
	otherCAFile := writePEM(t, t.TempDir(), "other.crt", "CERTIFICATE", otherCA.cert.Raw)

	addr := startSlapd(t, certDir)

	s := &Scraper{
		Net:  "tcp",
		Addr: addr,
		User: monitorDN,
		Pass: monitorPW,
		Sync: []string{testSuffix},
		log:  log.Default(),
	}
	s.addReplicationQueries()

	t.Run("StartTLS with the right CA", func(t *testing.T) {
		s.TLSConfig = mustTLSConfig(t, caFile, "localhost")
		tlsCertNotAfterGauge.Set(0)
		if !s.scrapeOnce() {
			t.Fatal("scrape failed")
		}
		if got := testutil.ToFloat64(tlsCertNotAfterGauge); got != float64(notAfter.Unix()) {
			t.Errorf("not_after = %v, want %v", got, notAfter.Unix())
		}
		current := monitorCounterObjectGauge.WithLabelValues("cn=Current,cn=Connections,cn=Monitor")
		if got := testutil.ToFloat64(current); got < 1 {
			t.Errorf("current connections = %v, want >= 1", got)
		}
		if got := testutil.ToFloat64(monitorReplicationGauge.WithLabelValues("000", "gt")); got == 0 {
			t.Error("contextCSN not read")
		}
		bind := monitorOperationInitiatedGauge.WithLabelValues("cn=Bind,cn=Operations,cn=Monitor")
		if got := testutil.ToFloat64(bind); got < 1 {
			t.Errorf("initiated binds = %v, want >= 1", got)
		}
	})

	t.Run("StartTLS with an unknown CA", func(t *testing.T) {
		s.TLSConfig = mustTLSConfig(t, otherCAFile, "localhost")
		tlsCertNotAfterGauge.Set(0)
		before := testutil.ToFloat64(starttlsCounter.WithLabelValues("fail"))
		if s.scrapeOnce() {
			t.Fatal("scrape worked with an unknown CA")
		}
		if got := testutil.ToFloat64(starttlsCounter.WithLabelValues("fail")); got != before+1 {
			t.Errorf("starttls fail = %v, want %v", got, before+1)
		}
		if got := testutil.ToFloat64(tlsCertNotAfterGauge); got != float64(notAfter.Unix()) {
			t.Errorf("not_after = %v, want %v even when the check fails", got, notAfter.Unix())
		}
	})

	t.Run("StartTLS with a wrong server name", func(t *testing.T) {
		s.TLSConfig = mustTLSConfig(t, caFile, "ldap.example.com")
		if s.scrapeOnce() {
			t.Fatal("scrape worked with a wrong server name")
		}
	})

	t.Run("no StartTLS on a server that needs TLS", func(t *testing.T) {
		s.TLSConfig = nil
		if s.scrapeOnce() {
			t.Fatal("bind worked without TLS")
		}
	})
}

func mustTLSConfig(t *testing.T, caFile, serverName string) *tls.Config {
	t.Helper()
	cfg, err := newTLSConfig(caFile, serverName, recordCert)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// startSlapd builds and runs the test slapd, and returns its address when
// it accepts connections.
func startSlapd(t *testing.T, certDir string) string {
	t.Helper()
	docker(t, "build", "-q", "-t", testImage, "testdata/slapd")
	id := docker(t, "run", "-d", "--rm", "-p", "127.0.0.1::389", "-v", certDir+":/certs:ro", testImage)
	t.Cleanup(func() {
		if t.Failed() {
			out, _ := exec.Command("docker", "logs", id).CombinedOutput()
			t.Logf("slapd logs:\n%s", out)
		}
		_ = exec.Command("docker", "rm", "-f", id).Run()
	})
	port := docker(t, "port", id, "389/tcp")
	addr := strings.Replace(strings.Split(port, "\n")[0], "0.0.0.0", "127.0.0.1", 1)

	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		// The Docker port accepts connections before slapd is ready, so ask
		// slapd itself for its root DSE.
		err := exec.Command("docker", "exec", id,
			"ldapsearch", "-x", "-H", "ldap:///", "-b", "", "-s", "base").Run()
		if err == nil {
			return addr
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatalf("slapd did not start on %s", addr)
	return ""
}

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func keyDER(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
