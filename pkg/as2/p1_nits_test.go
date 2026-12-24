package as2

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"
)

func TestP1NitsCMSAndMDN(t *testing.T) {
	// 1. ECDSA SignDetachedCMS MUST omit Parameters on ecdsa-with-SHA256 (RFC 5758 §3.2, NIT-CVP).
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "ecdsa-signer"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	ecDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	ecCert, err := x509.ParseCertificate(ecDER)
	if err != nil {
		t.Fatal(err)
	}
	sigDER, err := SignDetachedCMS([]byte("Content-Type: text/plain\r\n\r\nhello"), ecCert, ecKey, "sha-256")
	if err != nil {
		t.Fatalf("ECDSA SignDetachedCMS failed: %v", err)
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(sigDER, &ci); err != nil {
		t.Fatal(err)
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	if len(sd.SignerInfos[0].SignatureAlgorithm.Parameters.FullBytes) != 0 {
		t.Fatalf("ECDSA SignerInfo.signatureAlgorithm must omit NULL params, got %x", sd.SignerInfos[0].SignatureAlgorithm.Parameters.FullBytes)
	}
	if vr := VerifyDetachedCMS(sigDER, []byte("Content-Type: text/plain\r\n\r\nhello"), ecCert); !vr.Verified || !vr.TrustedByPartner {
		t.Fatalf("ECDSA VerifyDetachedCMS failed: %+v", vr)
	}

	// 2. IsErrorDisposition strips RFC 2822 comments and handles failed/rejected (NIT-CVQ).
	if !IsErrorDisposition("automatic-action/MDN-sent-automatically; processed/error (pkcs7): authentication-failed") {
		t.Fatalf("expected error disposition with RFC 2822 comment to return true")
	}
	if !IsErrorDisposition("failed") {
		t.Fatalf("expected semicolon-less 'failed' to return true")
	}
	if IsErrorDisposition("processed") {
		t.Fatalf("expected bare 'processed' to return false")
	}

	// 3. BuildMDN must not double-prefix full automatic-action/... disposition.
	ct, body, err := BuildMDN(MDNOptions{
		AS2To:             "STATION",
		OriginalMessageID: "<1@example.com>",
		Disposition:       "automatic-action/MDN-sent-automatically; processed",
	})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Count(body, []byte("Disposition: automatic-action/MDN-sent-automatically; processed")) != 1 || bytes.Contains(body, []byte("processed; ")) {
		t.Fatalf("double-prefixed automatic-action in MDN:\n%s", string(body))
	}

	// 4. ParseMDN rejects duplicate message/disposition-notification subparts.
	mdnParsed, err := ParseMDN(ct, body, nil)
	if err != nil || mdnParsed.Disposition != "automatic-action/MDN-sent-automatically; processed" {
		t.Fatalf("ParseMDN failed: %+v err=%v", mdnParsed, err)
	}
	dupBody := strings.Replace(string(body), "--as2hook_mdn_", "--as2hook_mdn_", 1)
	if idx := strings.LastIndex(dupBody, "--"); idx > 0 {
		smuggled := dupBody[:idx] + "\r\nContent-Type: message/disposition-notification\r\n\r\nDisposition: automatic-action/MDN-sent-automatically; processed\r\n" + dupBody[idx:]
		if _, err := ParseMDN(ct, []byte(smuggled), nil); err == nil {
			t.Fatalf("expected duplicate/malformed MDN subpart rejection")
		}
	}

	// 5. ExtractMultipartParts rejects missing closing --boundary--.
	trunc := "--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b1\r\nContent-Type: text/plain\r\n\r\nbye\r\n"
	if _, _, _, _, err := ExtractMultipartParts(`multipart/mixed; boundary="b1"`, []byte(trunc)); err == nil {
		t.Fatalf("expected missing closing boundary error")
	}

	// 6. unwrapBinaryOrBase64 honors quoted-printable even when first byte is '0' (0x30).
	qp := []byte("0=3D1")
	if got := string(unwrapBinaryOrBase64(qp, "quoted-printable")); got != "0=1" {
		t.Fatalf("expected QP decode '0=1', got %q", got)
	}

	// 7. computeBinaryHeaderDualMIC canonicalizes headers without touching binary DER body.
	hdr := []byte("Content-Type: application/pkcs7-mime; smime-type=compressed-data\nContent-Transfer-Encoding: binary")
	binBody := []byte{0x30, 0x0a, 0x02, 0x01, 0x0a}
	p1 := append(append(append([]byte{}, hdr...), "\r\n\r\n"...), binBody...)
	dual := computeBinaryHeaderDualMIC(p1, hdr, binBody, "sha-256")
	if !dual.CRLFViolation || dual.RawMIC == dual.CanonicalMIC {
		t.Fatalf("expected header-only CRLF violation, got %+v", dual)
	}
	if got := canonicalizeForMIC(p1, hdr, binBody, true); !bytes.HasSuffix(got, binBody) {
		t.Fatalf("canonicalizeForMIC corrupted binary body")
	}
	if got := canonicalizeForMIC([]byte("a\nb"), nil, nil, false); string(got) != "a\r\nb" {
		t.Fatalf("canonicalizeForMIC text got %q", string(got))
	}
	if d2 := computeInboundDualMIC([]byte("a\nb"), "bad-alg", false); d2.Algorithm != "sha-256" || !d2.CRLFViolation {
		t.Fatalf("computeInboundDualMIC fallback got %+v", d2)
	}
	if d3 := computeInboundDualMIC([]byte("a\nb"), "bad-alg", true); d3.Algorithm != "sha-256" || d3.CRLFViolation {
		t.Fatalf("computeInboundDualMIC skipCanon got %+v", d3)
	}

	// 8. Reject explicit AES-GCM icvLen=0 and CA signer certs (NIT-CVP).
	badGCMParams, _ := asn1.Marshal(struct {
		Nonce  []byte
		ICVLen int
	}{Nonce: make([]byte, 12), ICVLen: 0})
	if _, err := decryptCMSSymmetric(oidEncryptionAES256GCM, 32, asn1.RawValue{FullBytes: badGCMParams}, make([]byte, 32), make([]byte, 16), make([]byte, 12), nil); err == nil {
		t.Fatalf("expected explicit icvLen=0 rejection")
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "ca-signer"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &ecKey.PublicKey, ecKey)
	caCert, _ := x509.ParseCertificate(caDER)
	caSig, err := SignDetachedCMS([]byte("hi"), caCert, ecKey, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	if vr := VerifyDetachedCMS(caSig, []byte("hi"), caCert); vr.Verified || !strings.Contains(vr.Error, "CA certificate") {
		t.Fatalf("expected CA signer rejection, got %+v", vr)
	}
	if _, err := decryptCMSSymmetric(asn1.ObjectIdentifier{1, 2, 3, 4}, 16, asn1.RawValue{}, make([]byte, 16), nil, nil, nil); err == nil {
		t.Fatalf("expected unsupported cipher OID error")
	}
	if _, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3, 4}}, 16); err == nil {
		t.Fatalf("expected unsupported key alg error")
	}
	if _, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{Algorithm: oidRSAESOAEP, Parameters: asn1.RawValue{FullBytes: []byte{0x01, 0x02}}}, 16); err == nil {
		t.Fatalf("expected invalid RSA-OAEP params error")
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES256GCM, 32, asn1.RawValue{FullBytes: []byte{0x01}}, make([]byte, 32), nil, nil, nil); err == nil {
		t.Fatalf("expected invalid AES-GCM params error")
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES256CBC, 32, asn1.RawValue{}, make([]byte, 32), make([]byte, 16), nil, nil); err == nil {
		t.Fatalf("expected invalid CBC IV error")
	}
	if got := extractRFC3798HeaderBlocks([]byte("A: 1\r\n\r\nB: 2\r\n\r\nIGNORED: 3\r\n")); bytes.Contains(got, []byte("IGNORED")) {
		t.Fatalf("expected 3rd block stripped, got %q", string(got))
	}
	if got := peekCipherName(nil); got != "unknown" {
		t.Fatalf("unexpected peekCipherName(nil)=%q", got)
	}
	if got := peekCipherName([]byte{0x30, 0x03, 0x02, 0x01, 0x00}); got != "unknown" {
		t.Fatalf("unexpected peekCipherName(invalid)=%q", got)
	}
	if _, ok := isStrictDER(nil); ok {
		t.Fatalf("expected nil not to be strict DER")
	}
	if _, ok := isStrictDER([]byte{0x30, 0x80, 0x00, 0x00}); ok {
		t.Fatalf("expected indefinite BER not to be strict DER")
	}
	if _, err := flattenConstructedOctetBytes([]byte{0x02, 0x01, 0x00}); err == nil {
		t.Fatalf("expected flattenConstructedOctetBytes tag error")
	}
	if _, err := flattenConstructedOctetBytes([]byte{0x04, 0x05, 0x01}); err == nil {
		t.Fatalf("expected flattenConstructedOctetBytes truncated error")
	}
	if _, err := extractEncryptedContentBytes(asn1.RawValue{}); err == nil {
		t.Fatalf("expected missing encryptedContent error")
	}
	if _, err := pkcs7Unpad([]byte{1, 2, 3}, 16); err == nil {
		t.Fatalf("expected invalid block length error")
	}
	if _, err := pkcs7Unpad(make([]byte, 16), 16); err == nil {
		t.Fatalf("expected invalid 0 padding error")
	}
	if _, err := pkcs7Unpad([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 1, 2}, 16); err == nil {
		t.Fatalf("expected bad padding bytes error")
	}
	// Detached CMS carrying non-empty eContent must be rejected (NIT-CVP).
	opaqueSig, err := signCMS([]byte("embedded"), ecCert, ecKey, "sha-256", false)
	if err != nil {
		t.Fatal(err)
	}
	if vr := VerifyDetachedCMS(opaqueSig, []byte("different"), ecCert); vr.Verified || !strings.Contains(vr.Error, "eContent") {
		t.Fatalf("expected detached eContent rejection, got %+v", vr)
	}
	// RSA-PSS saltLength=0 rejected so Go never treats 0 as PSSSaltLengthAuto (NIT-CVP).
	pssZero, _ := asn1.Marshal(struct {
		SaltLength asn1.RawValue `asn1:"optional,explicit,tag:2"`
	}{
		SaltLength: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: []byte{0x02, 0x01, 0x00}},
	})
	if err := verifyRSAPSSSignature(&x509.Certificate{PublicKey: &ecKey.PublicKey}, asn1.RawValue{FullBytes: pssZero}, oidDigestSHA256, nil, nil); err == nil {
		t.Fatalf("expected RSA-PSS key type error")
	}
	rsaPair, err := generateTestRSAKeyForP1()
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRSAPSSSignature(&x509.Certificate{PublicKey: rsaPair}, asn1.RawValue{FullBytes: pssZero}, oidDigestSHA256, nil, nil); err == nil || !strings.Contains(err.Error(), "saltLength 0") {
		t.Fatalf("expected RSA-PSS saltLength 0 error, got %v", err)
	}
	// BuildOutbound normalizes already-quoted AS2-From/AS2-To and trims whitespace Message-ID (NIT-CVQ).
	outH, _, _, err := BuildOutbound(OutboundOptions{
		AS2From: `"ACME CORP"`, AS2To: `"BIG RETAILER"`, MessageID: "   ",
		Payload: []byte("EDI"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if outH.Get("AS2-From") != `"ACME CORP"` || outH.Get("AS2-To") != `"BIG RETAILER"` || strings.TrimSpace(outH.Get("Message-ID")) == "" {
		t.Fatalf("unexpected BuildOutbound headers: from=%q to=%q msgID=%q", outH.Get("AS2-From"), outH.Get("AS2-To"), outH.Get("Message-ID"))
	}
}

func generateTestRSAKeyForP1() (*rsa.PublicKey, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	return &k.PublicKey, nil
}
