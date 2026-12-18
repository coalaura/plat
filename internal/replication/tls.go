package replication

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"plat/internal/storage"
)

type TLSFiles struct {
	Certificate  string `yaml:"certificate"`
	Key          string `yaml:"key"`
	AllowEd25519 bool   `yaml:"allow_ed25519,omitempty"`
}

type MasterConfig struct {
	Enabled        bool     `yaml:"enabled"`
	TLS            TLSFiles `yaml:"tls"`
	TrustedClients string   `yaml:"trusted_clients"`
}

type ClientConfig struct {
	Address       string   `yaml:"address"`
	TLS           TLSFiles `yaml:"tls"`
	TrustedMaster string   `yaml:"trusted_master"`
}

func (c MasterConfig) NewMaster(data *storage.Storage) (*Master, error) {
	err := c.Prepare()
	if err != nil {
		return nil, err
	}

	settings, err := loadTLS(c.TLS)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	authorized := make(map[string]string)

	err = loadTrustedClients(c.TrustedClients, pool, authorized)
	if err != nil {
		return nil, err
	}

	if len(authorized) == 0 {
		log.Printf("No trusted slave certificates in %s; copy slave public certificates there and restart to authorize replication\n", c.TrustedClients)
	}

	settings.ClientAuth = tls.RequireAndVerifyClientCert
	settings.ClientCAs = pool
	settings.VerifyConnection = c.TLS.verifyPeer("slave", authorized)

	statuses := make(map[string]*health, len(authorized))

	for id, name := range authorized {
		statuses[id] = &health{status: Status{Name: name}}
	}

	master := &Master{
		Storage:  data,
		TLS:      settings,
		statuses: statuses,
	}

	return master, nil
}

func (c ClientConfig) TLSConfig() (*tls.Config, error) {
	err := c.Prepare()
	if err != nil {
		return nil, err
	}

	settings, err := loadTLS(c.TLS)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	authorized := make(map[string]string, 1)

	err = loadTrustFile(c.TrustedMaster, pool, authorized)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("copy the master's public certificate to %q: %w", c.TrustedMaster, err)
	}

	if err != nil {
		return nil, fmt.Errorf("load trusted master certificate %q: %w", c.TrustedMaster, err)
	}

	settings.RootCAs = pool
	settings.ServerName = MasterServerName
	settings.VerifyConnection = c.TLS.verifyPeer("master", authorized)

	return settings, nil
}

func (f TLSFiles) verifyPeer(role string, authorized map[string]string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if state.Version != tls.VersionTLS13 || state.CurveID != tls.MLKEM1024 {
			return errors.New("replication requires TLS 1.3 with standalone ML-KEM-1024")
		}

		if state.NegotiatedProtocol != ProtocolName {
			return errors.New("replication protocol negotiation failed")
		}

		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
			return fmt.Errorf("%s certificate is not verified", role)
		}

		leaf := state.PeerCertificates[0]
		if _, ok := authorized[Fingerprint(leaf)]; !ok {
			return fmt.Errorf("%s certificate is not authorized", role)
		}

		return f.checkIdentity(leaf)
	}
}

func (f TLSFiles) checkIdentity(leaf *x509.Certificate) error {
	// The leaf key determines the TLS CertificateVerify signature, independently of the issuer's signature.
	if leaf.PublicKeyAlgorithm == x509.MLDSA {
		switch leaf.SignatureAlgorithm {
		case x509.MLDSA44, x509.MLDSA65, x509.MLDSA87:
			return nil
		}
	}

	if leaf.PublicKeyAlgorithm == x509.Ed25519 && leaf.SignatureAlgorithm == x509.PureEd25519 {
		if !f.AllowEd25519 {
			return errors.New("replication requires ML-DSA; rotate the Ed25519 identity or temporarily set tls.allow_ed25519: true during migration")
		}

		return nil
	}

	return errors.New("replication requires an ML-DSA key and certificate signature")
}

func Fingerprint(certificate *x509.Certificate) string {
	digest := sha256.Sum256(certificate.Raw)
	return hex.EncodeToString(digest[:])
}

func loadTLS(files TLSFiles) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(files.Certificate, files.Key)
	if err != nil {
		return nil, err
	}

	err = files.checkIdentity(certificate.Leaf)
	if err != nil {
		return nil, fmt.Errorf("replication identity %q: %w", files.Certificate, err)
	}

	settings := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.MLKEM1024},
		SessionTicketsDisabled: true,
		Certificates:           []tls.Certificate{certificate},
		NextProtos:             []string{ProtocolName},
	}

	return settings, nil
}

func loadTrustedClients(directory string, pool *x509.CertPool, authorized map[string]string) error {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}

	for _, entry := range entries {
		extension := strings.ToLower(filepath.Ext(entry.Name()))
		if entry.IsDir() || (extension != ".crt" && extension != ".pem") {
			continue
		}

		err = loadTrustFile(filepath.Join(directory, entry.Name()), pool, authorized)
		if err != nil {
			return err
		}
	}

	return nil
}

func loadTrustFile(path string, pool *x509.CertPool, authorized map[string]string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	count := 0

	for len(data) > 0 {
		block, rest := pem.Decode(data)
		if block == nil {
			if len(bytes.TrimSpace(data)) != 0 {
				return fmt.Errorf("invalid certificate PEM in %q", path)
			}

			break
		}

		if block.Type != "CERTIFICATE" {
			return fmt.Errorf("expected only public certificates in %q", path)
		}

		certificate, parseErr := x509.ParseCertificate(block.Bytes)
		if parseErr != nil {
			return fmt.Errorf("parse certificate in %q: %w", path, parseErr)
		}

		pool.AddCert(certificate)
		authorized[Fingerprint(certificate)] = filepath.Base(path)

		count++
		data = rest
	}

	if count == 0 {
		return fmt.Errorf("no certificates in %q", path)
	}

	return nil
}
