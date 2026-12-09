package certs

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateLoadInspectRoundtrip(t *testing.T) {
	pair, err := GenerateRSACertPair("partner.example", 0)
	if err != nil {
		t.Fatalf("GenerateRSACertPair: %v", err)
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
}
