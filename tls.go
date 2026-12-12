package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
)

// newTLSConfig returns a TLS config for StartTLS. It checks the server
// certificate chain and name, and gives the leaf certificate to onCert
// before the check, so that an expired certificate is still seen.
func newTLSConfig(caFile, serverName string, onCert func(*x509.Certificate)) (*tls.Config, error) {
	roots, err := loadRoots(caFile)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		// The default check stops before VerifyConnection when the
		// certificate is not valid. VerifyConnection does the same check
		// itself, after it records the certificate.
		InsecureSkipVerify: true, //nolint:gosec // checked in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			return verifyPeer(cs.PeerCertificates, roots, serverName, onCert)
		},
	}, nil
}

// loadRoots reads the CA certificates from a PEM file, or returns the
// system pool when the file name is empty.
func loadRoots(caFile string) (*x509.CertPool, error) {
	if caFile == "" {
		return x509.SystemCertPool()
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no PEM certificate found in %s", caFile)
	}
	return pool, nil
}

// verifyPeer gives the leaf certificate to onCert, then checks its chain
// against roots and its name against serverName.
func verifyPeer(certs []*x509.Certificate, roots *x509.CertPool, serverName string, onCert func(*x509.Certificate)) error {
	if len(certs) == 0 {
		return errors.New("server sent no certificate")
	}
	leaf := certs[0]
	if onCert != nil {
		onCert(leaf)
	}
	intermediates := x509.NewCertPool()
	for _, cert := range certs[1:] {
		intermediates.AddCert(cert)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		DNSName:       serverName,
	})
	return err
}

// serverNameFromAddr returns the host part of a host:port address.
func serverNameFromAddr(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}
