package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"os"
	"strings"
	"time"
)

// CertPair holds an X.509 certificate, RSA-2048 private key, and their PEM encodings.
type CertPair struct {
	Cert    *x509.Certificate
	Key     *rsa.PrivateKey
	CertPEM []byte
	KeyPEM  []byte
}

// CertInfo describes an X.509 certificate in JSON-friendly form.
type CertInfo struct {
	Subject           string    `json:"subject"`
	CommonName        string    `json:"common_name"`
	Issuer            string    `json:"issuer"`
	Serial            string    `json:"serial"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	DaysRemaining     int       `json:"days_remaining"`
	Expired           bool      `json:"expired"`
	KeyType           string    `json:"key_type"`
	KeyBits           int       `json:"key_bits"`
	SHA256Fingerprint string    `json:"sha256_fingerprint"`
}

// GenerateRSACertPair generates a self-signed RSA-2048 SHA-256 certificate pair for AS2 stations/partners.
func GenerateRSACertPair(commonName string, validDays int) (*CertPair, error) {
	if commonName == "" {
		commonName = "as2-station"
	}
	if validDays <= 0 || validDays > 36500 {
		return nil, fmt.Errorf("validDays must be between 1 and 36500, got %d", validDays)
	}
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	// RFC 5280: serial number must be positive (1..2^159-1).
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 159)
	serialLimit.Sub(serialLimit, big.NewInt(1))
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now().UTC().Add(-5 * time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"as2send"},
		},
		NotBefore:             now,
		NotAfter:              now.AddDate(0, 0, validDays),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	return &CertPair{
		Cert:    cert,
		Key:     priv,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
	}, nil
}

// CertFingerprint returns the SHA-256 hex fingerprint of an X.509 certificate.
func CertFingerprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// LoadCertsBytes parses all CERTIFICATE PEM blocks from raw bytes.
func LoadCertsBytes(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := raw
	for len(rest) > 0 {
		blk, next := pem.Decode(rest)
		if blk == nil {
			break
		}
		rest = next
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("no CERTIFICATE PEM block found")
	}
	return certs, nil
}

// LoadCerts reads and parses all PEM-encoded X.509 certificates from disk.
func LoadCerts(path string) ([]*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	certs, err := LoadCertsBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return certs, nil
}

// LoadCertBytes parses the first CERTIFICATE PEM block from raw bytes,
// skipping non-certificate blocks such as private keys or EC parameters.
func LoadCertBytes(raw []byte) (*x509.Certificate, error) {
	certs, err := LoadCertsBytes(raw)
	if err != nil {
		return nil, err
	}
	return certs[0], nil
}

// LoadCert reads and parses a PEM-encoded X.509 certificate from disk.
func LoadCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cert, err := LoadCertBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cert, nil
}

// LoadCertAndKey reads a PEM-encoded X.509 certificate and PKCS#8, PKCS#1, or SEC 1 EC private key,
// skipping unrelated PEM blocks (e.g. combined cert+key bundles) and verifying key-pair correspondence.
func LoadCertAndKey(certPath, keyPath string) (*x509.Certificate, crypto.PrivateKey, error) {
	cert, err := LoadCert(certPath)
	if err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, nil, err
	}
	var key crypto.PrivateKey
	var lastParseErr error
	foundKeyBlock := false
	rest := raw
	for len(rest) > 0 {
		blk, next := pem.Decode(rest)
		if blk == nil {
			break
		}
		rest = next
		if !strings.Contains(blk.Type, "PRIVATE KEY") {
			continue
		}
		foundKeyBlock = true
		k, pErr := parsePrivateKeyDER(blk.Bytes)
		if pErr == nil {
			key = k
			break
		}
		lastParseErr = pErr
	}
	if !foundKeyBlock {
		return nil, nil, fmt.Errorf("no private key PEM block in %s", keyPath)
	}
	if key == nil {
		return nil, nil, fmt.Errorf("parse private key %s: %w", keyPath, lastParseErr)
	}
	if err := verifyCertMatchesKey(cert, key, certPath, keyPath); err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func parsePrivateKeyDER(der []byte) (crypto.PrivateKey, error) {
	if k, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return k, nil
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	return nil, fmt.Errorf("unsupported private key format (expected PKCS#8, PKCS#1 RSA, or SEC 1 EC)")
}

func verifyCertMatchesKey(cert *x509.Certificate, key crypto.PrivateKey, certPath, keyPath string) error {
	pubHolder, ok := key.(interface{ Public() crypto.PublicKey })
	if !ok {
		return nil
	}
	eq, ok := pubHolder.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return nil
	}
	if !eq.Equal(cert.PublicKey) {
		return fmt.Errorf("private key in %s does not match certificate public key in %s", keyPath, certPath)
	}
	return nil
}

// InspectCert extracts structured metadata from a parsed X.509 certificate.
func InspectCert(cert *x509.Certificate) CertInfo {
	if cert == nil {
		return CertInfo{}
	}
	now := time.Now().UTC()
	rem := cert.NotAfter.Sub(now)
	days := int(math.Floor(rem.Hours() / 24))
	keyType := cert.PublicKeyAlgorithm.String()
	keyBits := 0
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		keyType = "RSA"
		keyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		keyType = "ECDSA"
		keyBits = pub.Curve.Params().BitSize
	}
	return CertInfo{
		Subject:           cert.Subject.String(),
		CommonName:        cert.Subject.CommonName,
		Issuer:            cert.Issuer.String(),
		Serial:            cert.SerialNumber.Text(16),
		NotBefore:         cert.NotBefore.UTC(),
		NotAfter:          cert.NotAfter.UTC(),
		DaysRemaining:     days,
		Expired:           now.After(cert.NotAfter),
		KeyType:           keyType,
		KeyBits:           keyBits,
		SHA256Fingerprint: CertFingerprint(cert),
	}
}
