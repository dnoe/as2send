package as2

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func writePairTempFiles(t *testing.T, dir, prefix string, pair *certs.CertPair) (certPath, keyPath string) {
	t.Helper()
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pair.CertPEM, 0600); err != nil {
		t.Fatal(err)
	}
	keyDER := x509.MarshalPKCS1PrivateKey(pair.Key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func TestOpenSSLCMSInterop3DESCertlessAndSignedMIME(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not found in PATH; skipping external CMS interop test")
	}

	dir := t.TempDir()
	station, err := certs.GenerateRSACertPair("openssl-st", 365)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := certs.GenerateRSACertPair("openssl-prt", 365)
	if err != nil {
		t.Fatal(err)
	}
	stCertPath, stKeyPath := writePairTempFiles(t, dir, "station", station)
	prtCertPath, prtKeyPath := writePairTempFiles(t, dir, "partner", partner)

	// 1. EncryptCMS(Cipher3DES) -> openssl cms -decrypt
	pt3des := []byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850)
	env3DES, err := EncryptCMS(pt3des, station.Cert, Cipher3DES)
	if err != nil {
		t.Fatalf("EncryptCMS 3DES: %v", err)
	}
	envPath := filepath.Join(dir, "go_3des.der")
	if err := os.WriteFile(envPath, env3DES, 0600); err != nil {
		t.Fatal(err)
	}
	decCmd := exec.Command("openssl", "cms", "-decrypt", "-inform", "DER", "-in", envPath, "-recip", stCertPath, "-inkey", stKeyPath, "-binary")
	decOut, decErr := decCmd.CombinedOutput()
	if decErr != nil {
		t.Fatalf("openssl cms -decrypt failed on Go 3DES EnvelopedData: %v\noutput: %s", decErr, string(decOut))
	}
	if !bytes.Equal(decOut, pt3des) {
		t.Fatalf("openssl decrypted 3DES mismatch:\ngot:  %q\nwant: %q", decOut, pt3des)
	}

	// 2. openssl cms -encrypt -des3 (and -aes256) -> DecryptCMS + encrypted-unsigned MIC check
	inMIMEPath := filepath.Join(dir, "inner.mime")
	if err := os.WriteFile(inMIMEPath, pt3des, 0600); err != nil {
		t.Fatal(err)
	}
	ossl3DESPath := filepath.Join(dir, "ossl_3des.der")
	encCmd := exec.Command("openssl", "cms", "-encrypt", "-des3", "-binary", "-in", inMIMEPath, "-outform", "DER", "-out", ossl3DESPath, stCertPath)
	if out, err := encCmd.CombinedOutput(); err != nil {
		t.Fatalf("openssl cms -encrypt -des3 failed: %v\n%s", err, string(out))
	}
	ossl3DES, _ := os.ReadFile(ossl3DESPath)
	wantMIC, _ := ComputeMIC(pt3des, "sha-256")
	hdrsEnc := make(http.Header)
	hdrsEnc.Set("AS2-From", "OSSL-PRT")
	hdrsEnc.Set("AS2-To", "OSSL-ST")
	hdrsEnc.Set("Message-ID", "<ossl-3des-unsigned@example.com>")
	hdrsEnc.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`)
	hdrsEnc.Set("Disposition-Notification-To", "OSSL-PRT")
	resEnc, err := ProcessInbound(InboundRequest{
		Headers:     hdrsEnc,
		RawBody:     ossl3DES,
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil || resEnc.Disposition != "processed" || resEnc.EncryptionCipher != "3des-cbc" {
		t.Fatalf("ProcessInbound on OpenSSL 3DES failed: res=%+v err=%v", resEnc, err)
	}
	if resEnc.DualMIC.RawMIC != wantMIC {
		t.Fatalf("encrypted-unsigned MIC mismatch vs OpenSSL inner MIME: got=%q want=%q", resEnc.DualMIC.RawMIC, wantMIC)
	}

	// 3. openssl cms -sign -nocerts (certless SignedData) -> ProcessInbound verifies with PartnerCert!
	sigArgs := []string{"cms", "-sign", "-nocerts", "-binary", "-signer", prtCertPath, "-inkey", prtKeyPath, "-in", inMIMEPath, "-outform", "SMIME"}
	// Try -md sha512 if supported by local OpenSSL build.
	if out512, err := exec.Command("openssl", append(append([]string{}, sigArgs...), "-md", "sha512")...).CombinedOutput(); err == nil {
		checkOpenSSLSMIMEInbound(t, out512, station, partner, "sha-512")
	} else {
		smimeOut, err := exec.Command("openssl", sigArgs...).CombinedOutput()
		if err != nil {
			t.Fatalf("openssl cms -sign -nocerts failed: %v\n%s", err, string(smimeOut))
		}
		checkOpenSSLSMIMEInbound(t, smimeOut, station, partner, "")
	}

	// 4. OpenSSL 3 AuthEnvelopedData (-aes256-gcm) bidirectional interop (skip if OpenSSL lacks -aes256-gcm).
	goGCM, err := EncryptCMS([]byte(sampleX12850), station.Cert, CipherAES256GCM)
	if err != nil {
		t.Fatalf("EncryptCMS AES256GCM: %v", err)
	}
	goGCMPath := filepath.Join(dir, "go_gcm.der")
	_ = os.WriteFile(goGCMPath, goGCM, 0600)
	osslGCMPath := filepath.Join(dir, "ossl_gcm.der")
	if encOut, gErr := exec.Command("openssl", "cms", "-encrypt", "-aes256-gcm", "-binary", "-in", inMIMEPath, "-outform", "DER", "-out", osslGCMPath, stCertPath).CombinedOutput(); gErr == nil {
		osslGCMDER, _ := os.ReadFile(osslGCMPath)
		decGCM, algGCM, dErr := DecryptCMS(osslGCMDER, station.Cert, station.Key)
		if dErr != nil || algGCM != "aes256-gcm" || !bytes.Equal(decGCM, pt3des) {
			t.Fatalf("DecryptCMS failed on OpenSSL -aes256-gcm: alg=%q err=%v", algGCM, dErr)
		}
		osslDecGCM, err := exec.Command("openssl", "cms", "-decrypt", "-inform", "DER", "-in", goGCMPath, "-recip", stCertPath, "-inkey", stKeyPath, "-binary").CombinedOutput()
		if err != nil || !bytes.Equal(osslDecGCM, []byte(sampleX12850)) {
			t.Fatalf("OpenSSL decrypt failed on Go AuthEnvelopedData: err=%v out=%s", err, string(osslDecGCM))
		}
	} else {
		t.Logf("skipping OpenSSL -aes256-gcm check (not supported by local openssl): %s", strings.TrimSpace(string(encOut)))
	}
}

func checkOpenSSLSMIMEInbound(t *testing.T, smimeRaw []byte, station, partner *certs.CertPair, wantAlg string) {
	t.Helper()
	hdrBytes, bodyBytes, _, err := SplitRawMIMEEntity(smimeRaw)
	if err != nil {
		t.Fatalf("split OpenSSL SMIME output: %v\nraw:\n%s", err, string(smimeRaw))
	}
	ct := ExtractRawHeader(hdrBytes, "Content-Type")
	if ct == "" {
		t.Fatalf("missing Content-Type in OpenSSL SMIME output: %q", string(hdrBytes))
	}
	hdrs := make(http.Header)
	hdrs.Set("AS2-From", "OSSL-PRT")
	hdrs.Set("AS2-To", "OSSL-ST")
	hdrs.Set("Message-ID", "<ossl-certless-signed@example.com>")
	hdrs.Set("Content-Type", ct)
	hdrs.Set("Disposition-Notification-To", "OSSL-PRT")

	res, err := ProcessInbound(InboundRequest{
		Headers:     hdrs,
		RawBody:     bodyBytes,
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil {
		t.Fatalf("ProcessInbound on OpenSSL certless SignedData failed: %v", err)
	}
	if res.Disposition != "processed" || !res.Signed || !res.SignatureVerify.Verified || !res.SignatureVerify.TrustedByPartner {
		t.Fatalf("expected OpenSSL certless signature to verify cleanly, got disp=%q sig=%+v err=%q", res.Disposition, res.SignatureVerify, res.Error)
	}
	if wantAlg != "" && res.SignatureVerify.DigestAlgorithm != wantAlg {
		t.Fatalf("DigestAlgorithm=%q want %q", res.SignatureVerify.DigestAlgorithm, wantAlg)
	}
	if !strings.Contains(string(res.DecryptedPayload), "PO-2026-8841") {
		t.Fatalf("unexpected DecryptedPayload: %q", string(res.DecryptedPayload))
	}
}
