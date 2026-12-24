package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGenerateLoadInspectRoundtrip(t *testing.T) {
	if _, err := GenerateRSACertPair("partner.example", 0); err == nil {
		t.Fatalf("expected error for validDays=0")
	}
	if _, err := GenerateRSACertPair("partner.example", 106752); err == nil {
		t.Fatalf("expected error for overflowing validDays")
	}
	pair, err := GenerateRSACertPair("partner.example", 365)
	if err != nil {
		t.Fatalf("GenerateRSACertPair: %v", err)
	}
	// LoadCerts parses multi-cert PEM bundles and errors cleanly on missing/invalid files.
	bundleDir := t.TempDir()
	bundleFile := filepath.Join(bundleDir, "bundle.pem")
	_ = os.WriteFile(bundleFile, append(append([]byte{}, pair.CertPEM...), pair.CertPEM...), 0644)
	if cs, err := LoadCerts(bundleFile); err != nil || len(cs) != 2 {
		t.Fatalf("LoadCerts(bundle) got %d certs err=%v", len(cs), err)
	}
	if _, err := LoadCerts(filepath.Join(bundleDir, "missing.pem")); err == nil {
		t.Fatalf("expected error for missing file")
	}
	badFile := filepath.Join(bundleDir, "bad.pem")
	_ = os.WriteFile(badFile, []byte("not a pem"), 0644)
	if _, err := LoadCerts(badFile); err == nil {
		t.Fatalf("expected error for invalid PEM")
	}
	if CertFingerprint(nil) != "" {
		t.Fatalf("expected empty fingerprint for nil cert")
	}
	fp := CertFingerprint(pair.Cert)
	if len(fp) != 64 {
		t.Fatalf("unexpected fingerprint length %d", len(fp))
	}

	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	keyPath := filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pair.CertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pair.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	c, k, err := LoadCertAndKey(certPath, keyPath)
	if err != nil {
		t.Fatalf("LoadCertAndKey PKCS8: %v", err)
	}
	if !c.Equal(pair.Cert) || k == nil {
		t.Fatalf("loaded cert/key mismatch")
	}

	// Verify PKCS#1 private key fallback works too.
	pkcs1 := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(pair.Key),
	})
	pkcs1Path := filepath.Join(dir, "pkcs1.pem")
	if err := os.WriteFile(pkcs1Path, pkcs1, 0600); err != nil {
		t.Fatal(err)
	}
	if _, k1, err := LoadCertAndKey(certPath, pkcs1Path); err != nil || k1 == nil {
		t.Fatalf("LoadCertAndKey PKCS1 failed: %v", err)
	}

	info := InspectCert(c)
	if info.CommonName != "partner.example" || info.KeyType != "RSA" || info.KeyBits != 2048 || info.Expired {
		t.Fatalf("unexpected CertInfo: %+v", info)
	}
	if info.SHA256Fingerprint != fp || info.DaysRemaining < 360 {
		t.Fatalf("unexpected fingerprint/validity: %+v", info)
	}
	if empty := InspectCert(nil); empty.CommonName != "" {
		t.Fatalf("expected empty CertInfo for nil")
	}

	// Error paths
	if _, err := LoadCertBytes([]byte("not pem")); err == nil {
		t.Fatalf("expected error for invalid PEM")
	}
	badPath := filepath.Join(dir, "bad.pem")
	_ = os.WriteFile(badPath, []byte("junk"), 0600)
	if _, err := LoadCert(badPath); err == nil {
		t.Fatalf("expected error for bad cert file")
	}
	if _, _, err := LoadCertAndKey(certPath, badPath); err == nil {
		t.Fatalf("expected error for bad key PEM")
	}
	badKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("corrupt")})
	_ = os.WriteFile(badPath, badKeyPEM, 0600)
	if _, _, err := LoadCertAndKey(certPath, badPath); err == nil {
		t.Fatalf("expected error for invalid ASN.1 key bytes")
	}
	if _, _, err := LoadCertAndKey(filepath.Join(dir, "missing.pem"), keyPath); err == nil {
		t.Fatalf("expected error for missing cert file")
	}
	if _, _, err := LoadCertAndKey(certPath, filepath.Join(dir, "missing.key")); err == nil {
		t.Fatalf("expected error for missing key file")
	}

	// Default commonName fallback when empty string is passed.
	defPair, err := GenerateRSACertPair("", 10)
	if err != nil {
		t.Fatalf("GenerateRSACertPair default CN: %v", err)
	}
	if defPair.Cert.Subject.CommonName != "as2-station" {
		t.Fatalf("expected default CN as2-station, got %q", defPair.Cert.Subject.CommonName)
	}

	// ECDSA + expired certificate branch in InspectCert.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(99),
		Subject:      pkix.Name{CommonName: "expired-ec.example"},
		NotBefore:    time.Now().Add(-72 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCert, err := x509.ParseCertificate(ecDER)
	if err != nil {
		t.Fatal(err)
	}
	ecInfo := InspectCert(ecCert)
	if ecInfo.KeyType != "ECDSA" || ecInfo.KeyBits != 256 || !ecInfo.Expired || ecInfo.DaysRemaining >= 0 {
		t.Fatalf("unexpected ECDSA expired CertInfo: %+v", ecInfo)
	}

	// SEC 1 EC private key + combined cert/key PEM bundle + mismatched key detection.
	ecDERKey, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ecDER})
	ecCombined := append(append([]byte{}, ecCertPEM...), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDERKey})...)
	ecBundlePath := filepath.Join(dir, "ec_bundle.pem")
	if err := os.WriteFile(ecBundlePath, ecCombined, 0600); err != nil {
		t.Fatal(err)
	}
	loadedEC, loadedECKey, err := LoadCertAndKey(ecBundlePath, ecBundlePath)
	if err != nil || !loadedEC.Equal(ecCert) || loadedECKey == nil {
		t.Fatalf("LoadCertAndKey SEC 1 EC bundle failed: err=%v", err)
	}
	if _, _, err := LoadCertAndKey(certPath, ecBundlePath); err == nil {
		t.Fatalf("expected error when private key does not match certificate")
	}
	if _, err := LoadCertBytes([]byte("-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n")); err == nil {
		t.Fatalf("expected error when PEM contains no CERTIFICATE block")
	}
	_ = pem.EncodeToMemory
}
