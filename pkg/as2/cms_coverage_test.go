package as2

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
)

func TestCMSHelpersAndEdgeCasesCoverage(t *testing.T) {
	// 1. cipherNameFromRawOID & cipherNameFromOID
	rawCases := []struct {
		raw  []byte
		want string
		ok   bool
	}{
		{rawOIDAES256CBC, "aes256-cbc", true},
		{rawOIDAES192CBC, "aes192-cbc", true},
		{rawOIDAES128CBC, "aes128-cbc", true},
		{rawOID3DESCBC, "3des-cbc", true},
		{rawOIDDESCBC, "des-cbc", true},
		{rawOIDAES256GCM, "aes256-gcm", true},
		{rawOIDAES192GCM, "aes192-gcm", true},
		{rawOIDAES128GCM, "aes128-gcm", true},
		{[]byte{0x06, 0x01, 0x00}, "", false},
	}
	for _, tc := range rawCases {
		got, ok := cipherNameFromRawOID(tc.raw)
		if got != tc.want || ok != tc.ok {
			t.Fatalf("cipherNameFromRawOID(%x) = (%q, %v), want (%q, %v)", tc.raw, got, ok, tc.want, tc.ok)
		}
	}

	oidCases := []struct {
		oid  asn1.ObjectIdentifier
		want string
	}{
		{oidEncryptionAES256CBC, "aes256-cbc"},
		{oidAES192CBC, "aes192-cbc"},
		{oidEncryptionAES128CBC, "aes128-cbc"},
		{oidEncryptionDESEDE3CBC, "3des-cbc"},
		{oidEncryptionDESCBC, "des-cbc"},
		{oidEncryptionAES256GCM, "aes256-gcm"},
		{oidEncryptionAES192GCM, "aes192-gcm"},
		{oidEncryptionAES128GCM, "aes128-gcm"},
		{asn1.ObjectIdentifier{1, 2, 3, 4}, "1.2.3.4"},
	}
	for _, tc := range oidCases {
		if got := cipherNameFromOID(tc.oid); got != tc.want {
			t.Fatalf("cipherNameFromOID(%v) = %q, want %q", tc.oid, got, tc.want)
		}
	}

	// 2. TLV/BER container & peekCipherName edge cases
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x30}); ok {
		t.Fatal("expected short TLV header to fail")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x1f, 0x81, 0x01, 0x00}); !ok {
		t.Fatal("expected valid high-tag TLV header to parse")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x1f, 0x81, 0x81, 0x81, 0x81, 0x81}); ok {
		t.Fatal("expected unterminated high-tag TLV to fail")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x04, 0x80, 0x00, 0x00}); ok {
		t.Fatal("expected primitive indefinite length to fail")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x30, 0x80, 0x00, 0x00}); !ok {
		t.Fatal("expected constructed indefinite length to parse")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x04, 0x85, 1, 2, 3, 4, 5}); ok {
		t.Fatal("expected >4 length octets to fail")
	}
	if _, _, _, _, _, ok := peekTLVHeader([]byte{0x04, 0x82, 0x10, 0x00, 0x01}); ok {
		t.Fatal("expected truncated long length to fail")
	}
	if _, ok := skipBERElement([]byte{0x30, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00}, 0); !ok {
		t.Fatal("expected skipBERElement on indefinite constructed to succeed")
	}
	if _, ok := skipBERElement([]byte{0x30, 0x80, 0x04, 0x01, 0x41}, 0); ok {
		t.Fatal("expected missing EOC in skipBERElement to fail")
	}
	if _, ok := skipBERElement([]byte{0x04, 0x01, 0x41}, maxBERDepth+1); ok {
		t.Fatal("expected depth limit in skipBERElement")
	}
	if got := peekCipherName([]byte{0x04, 0x00}); got != "unknown" {
		t.Fatalf("peekCipherName non-sequence = %q", got)
	}

	// 3. cryptoHashFromOID & newMICHash
	for _, tc := range []struct {
		oid asn1.ObjectIdentifier
		h   crypto.Hash
	}{
		{oidDigestSHA1, crypto.SHA1},
		{oidDigestSHA224, crypto.SHA224},
		{oidDigestSHA256, crypto.SHA256},
		{oidDigestSHA384, crypto.SHA384},
		{oidDigestSHA512, crypto.SHA512},
	} {
		h, ok := cryptoHashFromOID(tc.oid)
		if !ok || h != tc.h {
			t.Fatalf("cryptoHashFromOID(%v) = (%v, %v)", tc.oid, h, ok)
		}
	}
	if _, ok := cryptoHashFromOID(asn1.ObjectIdentifier{1, 2, 3}); ok {
		t.Fatal("expected unknown hash OID to return false")
	}
	for _, tc := range []struct {
		alg  string
		size int
	}{
		{"sha-1", 20},
		{"sha-256", 32},
		{"sha-384", 48},
		{"sha-512", 64},
		{"unknown", 32},
	} {
		h := newMICHash(tc.alg)
		if h == nil || h.Size() != tc.size {
			t.Fatalf("newMICHash(%q) = %v (size %d want %d)", tc.alg, h, h.Size(), tc.size)
		}
	}

	// 4. x509SigAlgFromCMS matrix
	sigPairs := []struct {
		sigOID asn1.ObjectIdentifier
		digOID asn1.ObjectIdentifier
		want   x509.SignatureAlgorithm
	}{
		{oidSigSHA1WithRSA, oidDigestSHA1, x509.SHA1WithRSA},
		{oidSigSHA256WithRSA, oidDigestSHA256, x509.SHA256WithRSA},
		{oidSigSHA384WithRSA, oidDigestSHA384, x509.SHA384WithRSA},
		{oidSigSHA512WithRSA, oidDigestSHA512, x509.SHA512WithRSA},
		{oidRSAEncryption, oidDigestSHA1, x509.SHA1WithRSA},
		{oidRSAEncryption, oidDigestSHA256, x509.SHA256WithRSA},
		{oidRSAEncryption, oidDigestSHA384, x509.SHA384WithRSA},
		{oidRSAEncryption, oidDigestSHA512, x509.SHA512WithRSA},
		{oidRSAPSS, oidDigestSHA256, x509.SHA256WithRSAPSS},
		{oidRSAPSS, oidDigestSHA384, x509.SHA384WithRSAPSS},
		{oidRSAPSS, oidDigestSHA512, x509.SHA512WithRSAPSS},
		{oidSigECDSAWithSHA1, oidDigestSHA1, x509.ECDSAWithSHA1},
		{oidSigECDSAWithSHA256, oidDigestSHA256, x509.ECDSAWithSHA256},
		{oidSigECDSAWithSHA384, oidDigestSHA384, x509.ECDSAWithSHA384},
		{oidSigECDSAWithSHA512, oidDigestSHA512, x509.ECDSAWithSHA512},
		{oidPubKeyECDSA, oidDigestSHA1, x509.ECDSAWithSHA1},
		{oidPubKeyECDSA, oidDigestSHA256, x509.ECDSAWithSHA256},
		{oidPubKeyECDSA, oidDigestSHA384, x509.ECDSAWithSHA384},
		{oidPubKeyECDSA, oidDigestSHA512, x509.ECDSAWithSHA512},
	}
	for _, tc := range sigPairs {
		got, err := x509SigAlgFromCMS(tc.sigOID, tc.digOID)
		if err != nil || got != tc.want {
			t.Fatalf("x509SigAlgFromCMS(%v,%v) = (%v,%v) want %v", tc.sigOID, tc.digOID, got, err, tc.want)
		}
	}
	if _, err := x509SigAlgFromCMS(oidSigSHA256WithRSA, oidDigestSHA1); err == nil {
		t.Fatal("expected mismatched RSA sig/digest OID to fail")
	}
	if _, err := x509SigAlgFromCMS(oidRSAPSS, oidDigestSHA1); err == nil {
		t.Fatal("expected SHA-1 RSA-PSS to fail")
	}
	if _, err := x509SigAlgFromCMS(asn1.ObjectIdentifier{1, 2, 3}, oidDigestSHA256); err == nil {
		t.Fatal("expected unknown sig OID to fail")
	}

	// 5. matchCMSIdentifier (explicit SKI, SPKI fallback SKI, constructed OCTET STRING) & decryptOptsForKeyAlg (OAEP)
	pair, err := certs.GenerateRSACertPair("cms-cov", 30)
	if err != nil {
		t.Fatal(err)
	}
	if matchCMSIdentifier(asn1.RawValue{}, nil) {
		t.Fatal("expected nil cert matchCMSIdentifier=false")
	}
	noSKICert := *pair.Cert
	noSKICert.SubjectKeyId = nil
	spkiSKI := effectiveCertSKI(&noSKICert)
	if len(spkiSKI) == 0 {
		t.Fatal("expected fallback SPKI SKI")
	}
	constructedSKI, _ := asn1.Marshal([]asn1.RawValue{
		{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: spkiSKI[:10]},
		{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: spkiSKI[10:]},
	})
	var seqRaw asn1.RawValue
	_, _ = asn1.Unmarshal(constructedSKI, &seqRaw)
	if !matchCMSIdentifier(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: seqRaw.Bytes}, &noSKICert) {
		t.Fatal("expected constructed OCTET STRING SKI to match")
	}
	if matchCMSIdentifier(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: nil}, &noSKICert) {
		t.Fatal("expected empty SKI to return false")
	}

	// RSA-OAEP parameter decoding + decryption roundtrip
	if _, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{Algorithm: oidRSAESOAEP}, 32); err != nil {
		t.Fatalf("default RSA-OAEP opts failed: %v", err)
	}
	mgfParamBytes, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue})
	labelParamBytes, _ := asn1.Marshal([]byte("as2-label"))
	oaepParamBytes, _ := asn1.Marshal(cmsRSAOAEPParams{
		HashFunc:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
		MaskGenFunc: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfParamBytes}},
		PSourceFunc: cmsAlgorithmIdentifier{Algorithm: oidPSpecified, Parameters: asn1.RawValue{FullBytes: labelParamBytes}},
	})
	opts, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{
		Algorithm:  oidRSAESOAEP,
		Parameters: asn1.RawValue{FullBytes: oaepParamBytes},
	}, 32)
	if err != nil {
		t.Fatalf("custom RSA-OAEP opts failed: %v", err)
	}
	oaepOpts, ok := opts.(*rsa.OAEPOptions)
	if !ok || oaepOpts.Hash != crypto.SHA256 || oaepOpts.MGFHash != crypto.SHA256 || !bytes.Equal(oaepOpts.Label, []byte("as2-label")) {
		t.Fatalf("unexpected OAEPOptions: %+v", opts)
	}
	// Encrypt a 32-byte key with those OAEP params and decrypt via pair.Key.Decrypt!
	cek := bytes.Repeat([]byte{0x42}, 32)
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &pair.Key.PublicKey, cek, []byte("as2-label"))
	if err != nil {
		t.Fatal(err)
	}
	unwrapped, err := pair.Key.Decrypt(rand.Reader, wrapped, opts)
	if err != nil || !bytes.Equal(unwrapped, cek) {
		t.Fatalf("OAEP decrypt roundtrip failed: %v", err)
	}
	if _, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 3}}, 32); err == nil {
		t.Fatal("expected unsupported key enc OID error")
	}

	// 6. All supported encryption ciphers round-trip + DecryptCMS wrong key
	otherPair, _ := certs.GenerateRSACertPair("cms-other", 30)
	for _, alg := range []CipherAlg{CipherAES128CBC, CipherAES256CBC, Cipher3DES, CipherAES128GCM, CipherAES256GCM} {
		der, err := EncryptCMS([]byte("EDI-PAYLOAD-ROUNDTRIP"), pair.Cert, alg)
		if err != nil {
			t.Fatalf("EncryptCMS(%s): %v", alg, err)
		}
		pt, gotAlg, err := DecryptCMS(der, pair.Cert, pair.Key)
		if err != nil || string(pt) != "EDI-PAYLOAD-ROUNDTRIP" || gotAlg == "" {
			t.Fatalf("DecryptCMS(%s): alg=%q err=%v", alg, gotAlg, err)
		}
		if _, _, err := DecryptCMS(der, otherPair.Cert, otherPair.Key); err == nil {
			t.Fatalf("expected DecryptCMS(%s) with wrong key to fail", alg)
		}
	}

	// 7. pkcs7HeaderSMIMEType helper (parsed + fallback paths)
	for _, tc := range []struct {
		ct      string
		wantOK  bool
		wantTyp string
	}{
		{`application/pkcs7-mime; smime-type="Signed-Data"`, true, "signed-data"},
		{`application/pkcs7-mime;; smime-type=authenveloped-data`, true, "authenveloped-data"},
		{`application/x-pkcs7-mime;; smime-type=enveloped-data`, true, "enveloped-data"},
		{`application/pkcs7-mime;; smime-type=compressed-data`, true, "compressed-data"},
		{`application/pkcs7-mime;; smime-type=signed-data`, true, "signed-data"},
		{`application/pkcs7-mime;;`, true, ""},
		{`text/plain`, false, ""},
	} {
		ok, got := pkcs7HeaderSMIMEType(tc.ct)
		if ok != tc.wantOK || got != tc.wantTyp {
			t.Fatalf("pkcs7HeaderSMIMEType(%q) = (%v, %q), want (%v, %q)", tc.ct, ok, got, tc.wantOK, tc.wantTyp)
		}
	}

	// 8. peekCipherName on real EnvelopedData & AuthEnvelopedData DER
	for _, tc := range []struct {
		alg  CipherAlg
		want string
	}{
		{Cipher3DES, "3des-cbc"},
		{CipherAES128CBC, "aes128-cbc"},
		{CipherAES256CBC, "aes256-cbc"},
		{CipherAES128GCM, "aes128-gcm"},
		{CipherAES256GCM, "aes256-gcm"},
	} {
		der, err := EncryptCMS([]byte("peek-cipher-payload"), pair.Cert, tc.alg)
		if err != nil {
			t.Fatalf("EncryptCMS %s: %v", tc.alg, err)
		}
		if got := peekCipherName(der); got != tc.want {
			t.Fatalf("peekCipherName(%s) = %q want %q", tc.alg, got, tc.want)
		}
	}

	// 9. isPKCS7EnvelopedHeader, isPKCS7OpaqueSignedHeader, isMDNContentType
	if !isPKCS7EnvelopedHeader(`application/pkcs7-mime; smime-type=enveloped-data`) || isPKCS7EnvelopedHeader(`application/pkcs7-mime; smime-type=signed-data`) {
		t.Fatal("isPKCS7EnvelopedHeader mismatch")
	}
	if !isPKCS7OpaqueSignedHeader(`application/pkcs7-mime; smime-type=signed-data`) || isPKCS7OpaqueSignedHeader(`application/pkcs7-mime; smime-type=enveloped-data`) {
		t.Fatal("isPKCS7OpaqueSignedHeader mismatch")
	}
	opaqueSig, err := SignOpaqueCMS([]byte("hello mdn"), pair.Cert, pair.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	if !isMDNContentType(`multipart/report; report-type=disposition-notification`, nil) ||
		!isMDNContentType(`multipart/signed; protocol="application/pkcs7-signature"`, nil) ||
		!isMDNContentType(`application/pkcs7-mime; smime-type=signed-data`, nil) ||
		!isMDNContentType(`application/pkcs7-mime`, opaqueSig) ||
		isMDNContentType(`not/valid/ct`, nil) {
		t.Fatal("isMDNContentType mismatch")
	}

	// 10. VerifyOpaqueCMS & VerifyDetachedCMS / SignOpaqueCMS / SignDetachedCMS across hash algorithms & secondary cert
	for _, alg := range []string{"sha-1", "sha-256", "sha-384", "sha-512"} {
		op, err := SignOpaqueCMS([]byte("opaque-body"), pair.Cert, pair.Key, alg)
		if err != nil {
			t.Fatalf("SignOpaqueCMS(%s): %v", alg, err)
		}
		if content, vr := VerifyOpaqueCMS(op, pair.Cert); !vr.Verified || !vr.TrustedByPartner || string(content) != "opaque-body" {
			t.Fatalf("VerifyOpaqueCMS(%s) failed: vr=%+v", alg, vr)
		}
		det, err := SignDetachedCMS([]byte("detached-body"), pair.Cert, pair.Key, alg)
		if err != nil {
			t.Fatalf("SignDetachedCMS(%s): %v", alg, err)
		}
		if vr := VerifyDetachedCMS(det, []byte("detached-body"), pair.Cert); !vr.Verified || !vr.TrustedByPartner {
			t.Fatalf("VerifyDetachedCMS(%s) failed: vr=%+v", alg, vr)
		}
	}

	// 11. BuildOutbound -> ProcessInbound with CompressAfterSign and AES-128-GCM + PartnerCerts rollover
	outHdr, outBody, _, err := BuildOutbound(OutboundOptions{
		AS2From:            "SND",
		AS2To:              "RCV",
		Payload:            []byte(sampleX12850),
		PayloadContentType: "application/edi-x12",
		Sign:               true,
		HashAlg:            "sha-384",
		Encrypt:            true,
		CipherAlg:          CipherAES128GCM,
		Compress:           true,
		CompressAfterSign:  true,
		SenderCert:         pair.Cert,
		SenderKey:          pair.Key,
		PartnerCert:        otherPair.Cert,
	})
	if err != nil {
		t.Fatalf("BuildOutbound AES128GCM CompressAfterSign: %v", err)
	}
	inRes, err := ProcessInbound(InboundRequest{
		Headers:      outHdr,
		RawBody:      outBody,
		StationCert:  otherPair.Cert,
		StationKey:   otherPair.Key,
		PartnerCert:  otherPair.Cert,
		PartnerCerts: []*x509.Certificate{pair.Cert},
	})
	if err != nil || inRes.Disposition != "processed" || !inRes.Encrypted || !inRes.Compressed || !inRes.Signed || !inRes.SignatureVerify.TrustedByPartner {
		t.Fatalf("ProcessInbound AES128GCM + CompressAfterSign + PartnerCerts failed: res=%+v err=%v", inRes, err)
	}
}

func TestProcessInboundAndCMSNegativeCoverage(t *testing.T) {
	station, err := certs.GenerateRSACertPair("neg-st", 30)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := certs.GenerateRSACertPair("neg-prt", 30)
	if err != nil {
		t.Fatal(err)
	}

	// 1. DecryptCMS guard & error paths
	if _, _, err := DecryptCMS([]byte{0x04, 0x00}, nil, nil); err == nil {
		t.Fatal("expected error for nil cert/key")
	}
	if _, _, err := DecryptCMS([]byte{0x30, 0x03, 0x02, 0x01, 0x00}, station.Cert, station.Key); err == nil {
		t.Fatal("expected error for invalid ContentInfo")
	}
	signedDER, _ := SignOpaqueCMS([]byte("hi"), partner.Cert, partner.Key, "sha-256")
	if _, _, err := DecryptCMS(signedDER, station.Cert, station.Key); err == nil {
		t.Fatal("expected error when passing SignedData to DecryptCMS")
	}

	// Decrypt symmetric error cases (invalid key length, invalid block, invalid PKCS#7 padding)
	if _, err := decryptCMSSymmetric(asn1.ObjectIdentifier{1, 2, 3}, 16, asn1.RawValue{}, make([]byte, 16), []byte("cipher"), nil, nil); err == nil {
		t.Fatal("expected error for unsupported symmetric cipher OID")
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES256CBC, 32, asn1.RawValue{}, make([]byte, 16), []byte("cipher"), nil, nil); err == nil {
		t.Fatal("expected error for short AES-256 key")
	}
	if _, err := pkcs7Unpad(nil, 16); err == nil {
		t.Fatal("expected error on empty pkcs7Unpad")
	}
	if _, err := pkcs7Unpad([]byte{1, 2, 3}, 16); err == nil {
		t.Fatal("expected error on unaligned pkcs7Unpad")
	}
	badPad := make([]byte, 16)
	badPad[15] = 0x02
	badPad[14] = 0x09
	if _, err := pkcs7Unpad(badPad, 16); err == nil {
		t.Fatal("expected error on invalid pkcs7Unpad byte")
	}

	// AuthEnvelopedData empty MAC guard & GCM tag failure
	iasBytes, _ := asn1.Marshal(cmsIssuerAndSerial{
		Issuer:       asn1.RawValue{FullBytes: station.Cert.RawIssuer},
		SerialNumber: station.Cert.SerialNumber,
	})
	authEnv := cmsAuthEnvelopedData{
		Version: 0,
		RecipientInfos: []asn1.RawValue{{
			Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true,
			FullBytes: func() []byte {
				b, _ := asn1.Marshal(cmsKeyTransRecipientInfoFull{
					Version:                0,
					RID:                    asn1.RawValue{FullBytes: iasBytes},
					KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
					EncryptedKey:           make([]byte, 256),
				})
				return b
			}(),
		}},
		AuthEncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1},
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256GCM},
		},
		MAC: nil,
	}
	authEnvBytes, _ := asn1.Marshal(authEnv)
	ciAuth, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authEnvBytes},
	})
	if _, _, err := DecryptCMS(ciAuth, station.Cert, station.Key); err == nil {
		t.Fatal("expected error on AuthEnvelopedData empty MAC / bad CEK")
	}

	// 2. digestAlgFromOID & firstNonWSByte & DecompressCMS mismatch
	for _, oid := range []asn1.ObjectIdentifier{oidDigestSHA1, oidDigestSHA256, oidDigestSHA384, oidDigestSHA512} {
		if got := digestAlgFromOID(oid); got == "" {
			t.Fatalf("digestAlgFromOID(%v) = empty", oid)
		}
	}
	if got := digestAlgFromOID(oidDigestSHA224); got != "" {
		t.Fatalf("expected sha-224 digestAlgFromOID empty, got %q", got)
	}
	if got, ok := firstNonWSByte([]byte("   \r\n\t")); ok || got != 0 {
		t.Fatalf("expected (0, false) for all whitespace, got (%q, %v)", got, ok)
	}
	if got, ok := firstNonWSByte([]byte("  \t{")); !ok || got != '{' {
		t.Fatalf("expected ('{', true), got (%q, %v)", got, ok)
	}
	if _, _, err := DecompressCMS(signedDER, 25, 1024); err == nil {
		t.Fatal("expected error when passing SignedData to DecompressCMS")
	}

	// 3. ProcessInbound negative & policy matrices
	hdrs := make(http.Header)
	hdrs.Set("AS2-From", "PRT")
	hdrs.Set("AS2-To", "WRONG-STATION")
	hdrs.Set("Message-ID", "<m-to@example>")
	hdrs.Set("Content-Type", "application/edi-x12")
	hdrs.Set("Disposition-Notification-To", "PRT")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: []byte(sampleX12850),
		StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
		ExpectedAS2To: "REAL-STATION",
	}); err != nil || !IsErrorDisposition(res.Disposition) {
		t.Fatalf("expected ExpectedAS2To mismatch failure MDN, got res=%+v err=%v", res, err)
	}

	hdrs.Set("AS2-To", "REAL-STATION")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: []byte(sampleX12850),
		StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
		ExpectedAS2To: "REAL-STATION", RequireEncrypted: true,
	}); err != nil || !IsErrorDisposition(res.Disposition) {
		t.Fatalf("expected RequireEncrypted failure MDN, got res=%+v err=%v", res, err)
	}
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: []byte(sampleX12850),
		StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
		ExpectedAS2To: "REAL-STATION", RequireSigned: true,
	}); err != nil || !IsErrorDisposition(res.Disposition) {
		t.Fatalf("expected RequireSigned failure MDN, got res=%+v err=%v", res, err)
	}
	hdrs.Set("Disposition-Notification-Options", "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: []byte(sampleX12850),
		StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
		ExpectedAS2To: "REAL-STATION",
	}); err != nil || !strings.Contains(res.Disposition, "unsupported-MIC-algorithms") {
		t.Fatalf("expected unsupported-MIC-algorithms MDN, got res=%+v err=%v", res, err)
	}

	// Base64 CTE compressed payload + unknown Content-Type pkcs7
	compDER, err := CompressCMS([]byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\naGVsbG8="))
	if err != nil {
		t.Fatal(err)
	}
	hdrBase := make(http.Header)
	hdrBase.Set("AS2-From", "PRT")
	hdrBase.Set("AS2-To", "REAL-STATION")
	hdrBase.Set("Message-ID", "<m-comp-b64@example>")
	hdrBase.Set("Content-Type", `application/pkcs7-mime; smime-type=compressed-data`)
	hdrBase.Set("Disposition-Notification-To", "PRT")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrBase, RawBody: compDER,
		StationCert: station.Cert, StationKey: station.Key, ExpectedAS2To: "REAL-STATION",
	}); err != nil || res.Disposition != "processed" || string(res.DecryptedPayload) != "hello" {
		t.Fatalf("compressed base64 ProcessInbound failed: res=%+v err=%v", res, err)
	}

	hdrUnknownP7M := make(http.Header)
	hdrUnknownP7M.Set("AS2-From", "PRT")
	hdrUnknownP7M.Set("AS2-To", "REAL-STATION")
	hdrUnknownP7M.Set("Message-ID", "<m-unknown-p7m@example>")
	hdrUnknownP7M.Set("Content-Type", `application/pkcs7-mime; smime-type=future-type`)
	hdrUnknownP7M.Set("Disposition-Notification-To", "PRT")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrUnknownP7M, RawBody: []byte{0x30, 0x00},
		StationCert: station.Cert, StationKey: station.Key, ExpectedAS2To: "REAL-STATION",
	}); err != nil || !strings.Contains(res.Disposition, "unsupported-format") {
		t.Fatalf("expected unsupported-format on unknown smime-type, got res=%+v err=%v", res, err)
	}

	// Base64 CTE payload decoding + ComputeDualMIC error on invalid alg
	if _, err := ComputeDualMIC([]byte("abc"), "md5"); err == nil {
		t.Fatal("expected ComputeDualMIC error on md5")
	}

	// Encrypted + pre-signature error uniformity (corrupted multipart boundary inside EnvelopedData)
	badInner := []byte("Content-Type: multipart/signed; protocol=\"application/pkcs7-signature\"; micalg=sha-256; boundary=\"b\"\r\n\r\nnot-actually-multipart")
	encBadInner, _ := EncryptCMS(badInner, station.Cert, CipherAES256CBC)
	hdrEncBad := make(http.Header)
	hdrEncBad.Set("AS2-From", "PRT")
	hdrEncBad.Set("AS2-To", "REAL-STATION")
	hdrEncBad.Set("Message-ID", "<m-enc-bad@example>")
	hdrEncBad.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data`)
	hdrEncBad.Set("Disposition-Notification-To", "PRT")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrEncBad, RawBody: encBadInner,
		StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
		ExpectedAS2To: "REAL-STATION", RequireSigned: true,
	}); err != nil || !strings.Contains(res.Disposition, "decryption-failed") {
		t.Fatalf("expected uniform decryption-failed for corrupted inner multipart, got res=%+v err=%v", res, err)
	}
}

func TestSendOutboundAndBERCoverage(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("out-st", 30)
	partner, _ := certs.GenerateRSACertPair("out-prt", 30)

	// BER / DER helpers edge cases
	if _, ok := isStrictDER([]byte{0x04, 0x80, 0x00, 0x00}); ok {
		t.Fatal("expected indefinite length not to be strict DER")
	}
	if _, _, _, _, _, err := parseBERTag([]byte{}); err == nil {
		t.Fatal("expected empty BER tag error")
	}
	if _, _, _, _, _, err := parseBERTag([]byte{0x1f, 0x81, 0x81, 0x81, 0x81, 0x81}); err == nil {
		t.Fatal("expected unterminated high tag error")
	}
	if _, ok := enterBERContainer([]byte{0x04, 0x01, 0x00}); ok {
		t.Fatal("expected primitive enterBERContainer to return false")
	}
	if _, ok := PeekCMSContentTypeOID([]byte("bad-der")); ok {
		t.Fatal("expected PeekCMSContentTypeOID false on non-ASN1")
	}

	// RSA-PSS verification direct exercise (SHA-256, SHA-384, SHA-512)
	for _, tc := range []struct {
		alg  crypto.Hash
		oid  asn1.ObjectIdentifier
		salt int
	}{
		{crypto.SHA256, oidDigestSHA256, 32},
		{crypto.SHA384, oidDigestSHA384, 48},
		{crypto.SHA512, oidDigestSHA512, 64},
	} {
		h := tc.alg.New()
		h.Write([]byte("pss-msg"))
		dig := h.Sum(nil)
		sig, err := rsa.SignPSS(rand.Reader, partner.Key, tc.alg, dig, &rsa.PSSOptions{SaltLength: tc.salt})
		if err != nil {
			t.Fatal(err)
		}
		mgfAlgBytes := mustMarshal(t, cmsAlgorithmIdentifier{Algorithm: tc.oid, Parameters: asn1.NullRawValue})
		pssParams := mustMarshal(t, cmsRSAPSSParams{
			HashAlgorithm:    cmsAlgorithmIdentifier{Algorithm: tc.oid, Parameters: asn1.NullRawValue},
			MaskGenAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfAlgBytes}},
			SaltLength:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: mustMarshal(t, tc.salt)},
			TrailerField:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: mustMarshal(t, 1)},
		})
		paramsRaw := asn1.RawValue{FullBytes: pssParams}
		if err := verifyRSAPSSSignature(partner.Cert, paramsRaw, tc.oid, []byte("pss-msg"), sig); err != nil {
			t.Fatalf("verifyRSAPSSSignature(%v) failed: %v", tc.alg, err)
		}
		badSig := append([]byte(nil), sig...)
		badSig[0] ^= 0xff
		if err := verifyRSAPSSSignature(partner.Cert, paramsRaw, tc.oid, []byte("pss-msg"), badSig); err == nil {
			t.Fatal("expected verifyRSAPSSSignature failure on corrupted signature")
		}
	}

	// SendOutbound HTTP 500, empty body with RequestSignedMDN=true, unsigned empty 200
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode {
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
		case "empty":
			w.WriteHeader(http.StatusOK)
		case "ok_unsigned":
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	baseOpts := OutboundOptions{
		TargetURL: srv.URL, AS2From: "A", AS2To: "B",
		Payload: []byte("hi"), Encrypt: false, Sign: false, PartnerCert: station.Cert,
	}
	mode = "500"
	if res, err := SendOutbound(t.Context(), nil, baseOpts); err != nil || res.Delivered || res.HTTPStatus != 500 {
		t.Fatalf("expected 500 non-delivered result, got res=%+v err=%v", res, err)
	}
	mode = "empty"
	reqSigned := baseOpts
	reqSigned.RequestSignedMDN = true
	if res, err := SendOutbound(t.Context(), nil, reqSigned); err != nil || res.Delivered || res.FailureReason == "" {
		t.Fatalf("expected empty signed MDN failure, got res=%+v err=%v", res, err)
	}
	mode = "ok_unsigned"
	if res, err := SendOutbound(t.Context(), nil, baseOpts); err != nil || !res.Delivered {
		t.Fatalf("expected unsigned empty 200 Delivered=true, got res=%+v err=%v", res, err)
	}
}

func TestSignedAttributesAndMultiRecipientCoverage(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("sa-st", 30)
	other, _ := certs.GenerateRSACertPair("sa-other", 30)
	dataOID := asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	payload := []byte("hello-attrs")
	h := sha256.Sum256(payload)

	mkAttr := func(oid asn1.ObjectIdentifier, val any) asn1.RawValue {
		valDER := mustMarshal(t, val)
		b := mustMarshal(t, cmsAttribute{
			Type:   oid,
			Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: valDER},
		})
		var rv asn1.RawValue
		_, _ = asn1.Unmarshal(b, &rv)
		return rv
	}
	mkSI := func(attrs []asn1.RawValue) cmsSignerInfo {
		var buf bytes.Buffer
		for _, a := range attrs {
			buf.Write(a.FullBytes)
		}
		return cmsSignerInfo{
			Version:         1,
			DigestAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
			SignedAttrs:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: buf.Bytes()},
		}
	}

	ctAttr := mkAttr(oidAttrContentType, dataOID)
	wrongCTAttr := mkAttr(oidAttrContentType, oidCMSSignedData)
	mdAttr := mkAttr(oidAttrMessageDigest, h[:])
	badMDAttr := mkAttr(oidAttrMessageDigest, make([]byte, 32))
	stValid := mkAttr(oidAttrSigningTime, time.Now().UTC())
	stOld := mkAttr(oidAttrSigningTime, time.Now().UTC().Add(-365*24*time.Hour))

	// Valid
	if err := verifySignedAttributes(mkSI([]asn1.RawValue{ctAttr, mdAttr, stValid}), dataOID, payload, nil, station.Cert); err != nil {
		t.Fatalf("expected valid signedAttrs, got %v", err)
	}
	// Error cases
	for _, tc := range []struct {
		name  string
		attrs []asn1.RawValue
	}{
		{"missing_ct", []asn1.RawValue{mdAttr}},
		{"wrong_ct", []asn1.RawValue{wrongCTAttr, mdAttr}},
		{"missing_md", []asn1.RawValue{ctAttr}},
		{"wrong_md", []asn1.RawValue{ctAttr, badMDAttr}},
		{"dup_signing_time", []asn1.RawValue{ctAttr, mdAttr, stValid, stValid}},
		{"expired_signing_time", []asn1.RawValue{ctAttr, mdAttr, stOld}},
	} {
		if err := verifySignedAttributes(mkSI(tc.attrs), dataOID, payload, nil, station.Cert); err == nil {
			t.Fatalf("expected error for %s", tc.name)
		}
	}

	// Non-SET attribute Values & malformed signedAttrs bytes
	nonSETAttr := mustMarshal(t, cmsAttribute{
		Type:   oidAttrContentType,
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: mustMarshal(t, dataOID)},
	})
	if err := verifySignedAttributes(cmsSignerInfo{
		DigestAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256},
		SignedAttrs:     asn1.RawValue{Bytes: nonSETAttr},
	}, dataOID, payload, nil, station.Cert); err == nil {
		t.Fatal("expected non-SET attribute Values error")
	}
	if err := verifySignedAttributes(cmsSignerInfo{
		DigestAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256},
		SignedAttrs:     asn1.RawValue{Bytes: []byte{0xff, 0x01}},
	}, dataOID, payload, nil, station.Cert); err == nil {
		t.Fatal("expected malformed signedAttrs error")
	}

	// Multi-recipient RSA-OAEP EnvelopedData where first recipient is `other` and second is `station`
	cek := bytes.Repeat([]byte{0x2a}, 32)
	iv := bytes.Repeat([]byte{0x11}, 16)
	padded := append([]byte("OAEP-MULTI-RECIPIENT"), bytes.Repeat([]byte{12}, 12)...)
	blk, _ := aes.NewCipher(cek)
	ctBytes := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ctBytes, padded)

	encKeyOther, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &other.Key.PublicKey, cek, nil)
	encKeyStation, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &station.Key.PublicKey, cek, nil)
	oaepParamsDER := mustMarshal(t, cmsRSAOAEPParams{
		HashFunc:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
		MaskGenFunc: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mustMarshal(t, cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue})}},
	})
	mkRecip := func(c *x509.Certificate, encKey []byte) asn1.RawValue {
		ias := mustMarshal(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: c.RawIssuer}, SerialNumber: c.SerialNumber})
		kt := mustMarshal(t, cmsKeyTransRecipientInfoFull{
			Version:                0,
			RID:                    asn1.RawValue{FullBytes: ias},
			KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAESOAEP, Parameters: asn1.RawValue{FullBytes: oaepParamsDER}},
			EncryptedKey:           encKey,
		})
		var rv asn1.RawValue
		_, _ = asn1.Unmarshal(kt, &rv)
		return rv
	}
	ivDER := mustMarshal(t, iv)
	envDER := mustMarshal(t, cmsEnvelopedDataFull{
		Version:        0,
		RecipientInfos: []asn1.RawValue{mkRecip(other.Cert, encKeyOther), mkRecip(station.Cert, encKeyStation)},
		EncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                dataOID,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ctBytes},
		},
	})
	ciDER := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: envDER},
	})
	pt, alg, err := DecryptCMS(ciDER, station.Cert, station.Key)
	if err != nil || string(pt) != "OAEP-MULTI-RECIPIENT" || alg != "aes256-cbc" {
		t.Fatalf("multi-recipient OAEP DecryptCMS failed: pt=%q alg=%q err=%v", pt, alg, err)
	}

	// isBinaryPayload & decodePayloadTransferEncoding edges
	if !isBinaryPayload("application/octet-stream", "", []byte{0x01, 0x02}) || isBinaryPayload("application/edi-x12", "", []byte("ISA*00~")) {
		t.Fatal("isBinaryPayload check failed")
	}
	if _, err := decodePayloadTransferEncoding([]byte("hi"), "unsupported-cte"); err == nil {
		t.Fatal("expected error for unsupported CTE")
	}

	// ECDSA SignDetachedCMS + VerifyDetachedCMS + SignOpaqueCMS + VerifyOpaqueCMS (SHA-256 & SHA-384)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "ecdsa-signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	ecDER, _ := x509.CreateCertificate(rand.Reader, ecTmpl, ecTmpl, &ecKey.PublicKey, ecKey)
	ecCert, _ := x509.ParseCertificate(ecDER)
	for _, alg := range []string{"sha-256", "sha-384"} {
		detEC, err := SignDetachedCMS([]byte("ec-detached"), ecCert, ecKey, alg)
		if err != nil {
			t.Fatalf("ECDSA SignDetachedCMS(%s): %v", alg, err)
		}
		if vr := VerifyDetachedCMS(detEC, []byte("ec-detached"), ecCert); !vr.Verified || !vr.TrustedByPartner || vr.SignerCN != "ecdsa-signer" {
			t.Fatalf("ECDSA VerifyDetachedCMS(%s) failed: %+v", alg, vr)
		}
		opEC, err := SignOpaqueCMS([]byte("ec-opaque"), ecCert, ecKey, alg)
		if err != nil {
			t.Fatalf("ECDSA SignOpaqueCMS(%s): %v", alg, err)
		}
		if outB, vr := VerifyOpaqueCMS(opEC, ecCert); !vr.Verified || !vr.TrustedByPartner || string(outB) != "ec-opaque" {
			t.Fatalf("ECDSA VerifyOpaqueCMS(%s) failed: %+v", alg, vr)
		}
	}

	// AuthEnvelopedData with authenticated attributes (AuthAttrs AAD) + tampered MAC failure
	authAttrDER := mustMarshal(t, cmsAttribute{
		Type:   oidAttrContentType,
		Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mustMarshal(t, dataOID)},
	})
	aadInput := wrapTagSet(authAttrDER)
	gcmKey := bytes.Repeat([]byte{0x5a}, 32)
	gcmNonce := bytes.Repeat([]byte{0x33}, 12)
	gcmBlk, _ := aes.NewCipher(gcmKey)
	aead, _ := cipher.NewGCM(gcmBlk)
	sealed := aead.Seal(nil, gcmNonce, []byte("AUTH-ATTRS-AAD-BODY"), aadInput)
	ctOnly := sealed[:len(sealed)-aead.Overhead()]
	macOnly := sealed[len(sealed)-aead.Overhead():]
	wrappedGCMKey, _ := rsa.EncryptPKCS1v15(rand.Reader, &station.Key.PublicKey, gcmKey)
	gcmParamDER := mustMarshal(t, cmsGCMParameters{Nonce: gcmNonce, ICVLen: 16})
	iasStation := mustMarshal(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: station.Cert.RawIssuer}, SerialNumber: station.Cert.SerialNumber})
	ktStation := mustMarshal(t, cmsKeyTransRecipientInfoFull{
		Version:                0,
		RID:                    asn1.RawValue{FullBytes: iasStation},
		KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
		EncryptedKey:           wrappedGCMKey,
	})
	var ktRV asn1.RawValue
	_, _ = asn1.Unmarshal(ktStation, &ktRV)
	authEnvWithAAD := mustMarshal(t, cmsAuthEnvelopedData{
		Version:        0,
		RecipientInfos: []asn1.RawValue{ktRV},
		AuthEncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                dataOID,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256GCM, Parameters: asn1.RawValue{FullBytes: gcmParamDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ctOnly},
		},
		AuthAttrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: authAttrDER},
		MAC:       macOnly,
	})
	ciAuthAAD := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authEnvWithAAD},
	})
	gotAAD, algAAD, err := DecryptCMS(ciAuthAAD, station.Cert, station.Key)
	if err != nil || string(gotAAD) != "AUTH-ATTRS-AAD-BODY" || algAAD != "aes256-gcm" {
		t.Fatalf("AuthEnvelopedData with AuthAttrs failed: pt=%q alg=%q err=%v", gotAAD, algAAD, err)
	}

	// Headerless CompressedData -> ProcessInbound (covers inbound.go:168-173)
	rawComp, err := CompressCMS([]byte("ISA*00*RAW~"))
	if err != nil {
		t.Fatal(err)
	}
	hdrCompRaw := make(http.Header)
	hdrCompRaw.Set("AS2-From", "PRT")
	hdrCompRaw.Set("AS2-To", "ST")
	hdrCompRaw.Set("Message-ID", "<comp-raw@example>")
	hdrCompRaw.Set("Content-Type", `application/pkcs7-mime; smime-type=compressed-data`)
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrCompRaw, RawBody: rawComp, StationCert: station.Cert, StationKey: station.Key,
	}); err != nil || res.Disposition != "processed" || string(res.DecryptedPayload) != "ISA*00*RAW~" {
		t.Fatalf("headerless CompressedData failed: res=%+v err=%v", res, err)
	}

	// Opaque SignedData wrapping headerless CompressedData -> ProcessInbound (covers inbound.go:342-357, 412-414)
	opComp, err := SignOpaqueCMS(rawComp, station.Cert, station.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	hdrOpComp := make(http.Header)
	hdrOpComp.Set("AS2-From", "PRT")
	hdrOpComp.Set("AS2-To", "ST")
	hdrOpComp.Set("Message-ID", "<op-comp@example>")
	hdrOpComp.Set("Content-Type", `application/pkcs7-mime; smime-type=signed-data`)
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrOpComp, RawBody: opComp, StationCert: station.Cert, StationKey: station.Key, PartnerCert: station.Cert,
	}); err != nil || res.Disposition != "processed" || !res.Compressed || string(res.DecryptedPayload) != "ISA*00*RAW~" {
		t.Fatalf("opaque compressed ProcessInbound failed: res=%+v err=%v", res, err)
	}

	// Opaque SignedData wrapping raw uncompressed EDI (no MIME headers, covers inbound.go:412-414)
	opRaw, _ := SignOpaqueCMS([]byte("ISA*00*PLAIN~"), station.Cert, station.Key, "sha-256")
	hdrOpRaw := make(http.Header)
	hdrOpRaw.Set("AS2-From", "PRT")
	hdrOpRaw.Set("AS2-To", "ST")
	hdrOpRaw.Set("Message-ID", "<op-raw@example>")
	hdrOpRaw.Set("Content-Type", `application/pkcs7-mime; smime-type=signed-data`)
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrOpRaw, RawBody: opRaw, StationCert: station.Cert, StationKey: station.Key, PartnerCert: station.Cert,
	}); err != nil || res.Disposition != "processed" || string(res.DecryptedPayload) != "ISA*00*PLAIN~" {
		t.Fatalf("opaque raw ProcessInbound failed: res=%+v err=%v", res, err)
	}

	// decryptCMSSymmetric DES-CBC, AES-192-CBC, AES-192-GCM + error paths
	desKey := bytes.Repeat([]byte{0x13}, 8)
	desIV := bytes.Repeat([]byte{0x24}, 8)
	desBlk, _ := des.NewCipher(desKey)
	desPT := append([]byte("DES-CBC!"), bytes.Repeat([]byte{8}, 8)...)
	desCT := make([]byte, len(desPT))
	cipher.NewCBCEncrypter(desBlk, desIV).CryptBlocks(desCT, desPT)
	gotDES, err := decryptCMSSymmetric(oidEncryptionDESCBC, 8, asn1.RawValue{FullBytes: mustMarshal(t, desIV)}, desKey, desCT, nil, nil)
	if err != nil || string(gotDES) != "DES-CBC!" {
		t.Fatalf("DES-CBC decryptCMSSymmetric failed: %q err=%v", gotDES, err)
	}
	aes192Key := bytes.Repeat([]byte{0x77}, 24)
	aes192IV := bytes.Repeat([]byte{0x88}, 16)
	a192Blk, _ := aes.NewCipher(aes192Key)
	a192PT := append([]byte("AES-192-CBC-MSG!"), bytes.Repeat([]byte{16}, 16)...)
	a192CT := make([]byte, len(a192PT))
	cipher.NewCBCEncrypter(a192Blk, aes192IV).CryptBlocks(a192CT, a192PT)
	got192, err := decryptCMSSymmetric(oidAES192CBC, 24, asn1.RawValue{FullBytes: mustMarshal(t, aes192IV)}, aes192Key, a192CT, nil, nil)
	if err != nil || string(got192) != "AES-192-CBC-MSG!" {
		t.Fatalf("AES-192-CBC decryptCMSSymmetric failed: %q err=%v", got192, err)
	}
	gcm192, _ := cipher.NewGCM(a192Blk)
	gcmNonce = bytes.Repeat([]byte{0x33}, 12)
	sealed192 := gcm192.Seal(nil, gcmNonce, []byte("AES192GCM"), nil)
	gcm192Params := asn1.RawValue{FullBytes: mustMarshal(t, cmsGCMParameters{Nonce: gcmNonce, ICVLen: 16})}
	got192GCM, err := decryptCMSSymmetric(oidEncryptionAES192GCM, 24, gcm192Params, aes192Key, sealed192[:len(sealed192)-16], sealed192[len(sealed192)-16:], nil)
	if err != nil || string(got192GCM) != "AES192GCM" {
		t.Fatalf("AES-192-GCM decryptCMSSymmetric failed: %q err=%v", got192GCM, err)
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES192GCM, 24, asn1.RawValue{FullBytes: []byte{0x04, 0x01}}, aes192Key, []byte("ct"), nil, nil); err == nil {
		t.Fatal("expected invalid GCM params error")
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES192GCM, 24, asn1.RawValue{FullBytes: mustMarshal(t, cmsGCMParameters{Nonce: []byte{1, 2}, ICVLen: 16})}, aes192Key, []byte("ct"), nil, nil); err == nil {
		t.Fatal("expected invalid GCM nonce length error")
	}
	if _, err := decryptCMSSymmetric(oidEncryptionAES192GCM, 24, gcm192Params, aes192Key, []byte("ct"), []byte{1, 2}, nil); err == nil {
		t.Fatal("expected invalid GCM MAC length error")
	}
	if _, err := decryptCMSSymmetric(oidAES192CBC, 24, asn1.RawValue{FullBytes: mustMarshal(t, []byte{1, 2})}, aes192Key, a192CT, nil, nil); err == nil {
		t.Fatal("expected invalid CBC IV length error")
	}
	if _, err := decryptCMSSymmetric(oidAES192CBC, 24, asn1.RawValue{FullBytes: mustMarshal(t, aes192IV)}, aes192Key, []byte{1, 2, 3}, nil, nil); err == nil {
		t.Fatal("expected invalid CBC ciphertext length error")
	}

	// VerifyDetachedCMS without SignedAttrs (direct id-data vs non-id-data rejection)
	rawMsg := []byte("DIRECT-ID-DATA-NO-SIGNEDATTRS")
	rawSum := sha256.Sum256(rawMsg)
	rawSig, _ := rsa.SignPKCS1v15(rand.Reader, other.Key, crypto.SHA256, rawSum[:])
	sdStruct := struct {
		Version          int
		DigestAlgorithms []cmsAlgorithmIdentifier `asn1:"set"`
		EncapContentInfo struct {
			EContentType asn1.ObjectIdentifier
		}
		Certificates asn1.RawValue   `asn1:"optional,tag:0"`
		SignerInfos  []cmsSignerInfo `asn1:"set"`
	}{
		Version:          1,
		DigestAlgorithms: []cmsAlgorithmIdentifier{{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue}},
		EncapContentInfo: struct{ EContentType asn1.ObjectIdentifier }{EContentType: OIDCMSData},
		SignerInfos: []cmsSignerInfo{{
			Version:            1,
			SID:                asn1.RawValue{FullBytes: mustMarshal(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: other.Cert.RawIssuer}, SerialNumber: other.Cert.SerialNumber})},
			DigestAlgorithm:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
			SignatureAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
			Signature:          rawSig,
		}},
	}
	sdBytes := mustMarshal(t, sdStruct)
	ciDirect := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdBytes},
	})
	if vr := VerifyDetachedCMS(ciDirect, rawMsg, other.Cert); !vr.Verified || !vr.TrustedByPartner {
		t.Fatalf("VerifyDetachedCMS without SignedAttrs id-data failed: %+v", vr)
	}
	sdStruct.EncapContentInfo.EContentType = oidCMSSignedData
	ciNonData := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, sdStruct)},
	})
	if vr := VerifyDetachedCMS(ciNonData, rawMsg, other.Cert); vr.Verified {
		t.Fatalf("expected non-id-data without SignedAttrs to fail verification: %+v", vr)
	}

	// Missing digestAlgorithms entry & expired/future signer cert checks
	sdStruct.EncapContentInfo.EContentType = OIDCMSData
	sdStruct.DigestAlgorithms = []cmsAlgorithmIdentifier{{Algorithm: oidDigestSHA512, Parameters: asn1.NullRawValue}}
	ciBadAlgSet := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, sdStruct)},
	})
	if vr := VerifyDetachedCMS(ciBadAlgSet, rawMsg, other.Cert); vr.Verified {
		t.Fatalf("expected missing digestAlgorithms OID failure: %+v", vr)
	}

	expKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(901),
		Subject:      pkix.Name{CommonName: "expired-signer"},
		NotBefore:    time.Now().Add(-72 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	expDER, _ := x509.CreateCertificate(rand.Reader, expTmpl, expTmpl, &expKey.PublicKey, expKey)
	expCert, _ := x509.ParseCertificate(expDER)
	ecSig, _ := ecdsa.SignASN1(rand.Reader, expKey, rawSum[:])
	sdStruct.DigestAlgorithms = []cmsAlgorithmIdentifier{{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue}}
	sdStruct.SignerInfos = []cmsSignerInfo{{
		Version:            1,
		SID:                asn1.RawValue{FullBytes: mustMarshal(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: expCert.RawIssuer}, SerialNumber: expCert.SerialNumber})},
		DigestAlgorithm:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
		SignatureAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidSigECDSAWithSHA256},
		Signature:          ecSig,
	}}
	ciExp := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, sdStruct)},
	})
	if vr := VerifyDetachedCMS(ciExp, rawMsg, expCert); vr.Verified || !strings.Contains(vr.Error, "expired") {
		t.Fatalf("expected expired signer error, got %+v", vr)
	}
	futTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(902),
		Subject:      pkix.Name{CommonName: "future-signer"},
		NotBefore:    time.Now().Add(24 * time.Hour),
		NotAfter:     time.Now().Add(72 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	futDER, _ := x509.CreateCertificate(rand.Reader, futTmpl, futTmpl, &expKey.PublicKey, expKey)
	futCert, _ := x509.ParseCertificate(futDER)
	sdStruct.SignerInfos[0].SID = asn1.RawValue{FullBytes: mustMarshal(t, cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: futCert.RawIssuer}, SerialNumber: futCert.SerialNumber})}
	ciFut := mustMarshal(t, cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: mustMarshal(t, sdStruct)},
	})
	if vr := VerifyDetachedCMS(ciFut, rawMsg, futCert); vr.Verified || !strings.Contains(vr.Error, "not valid until") {
		t.Fatalf("expected future signer error, got %+v", vr)
	}
	// Missing signer cert & bad signed DER error branches
	if vr := VerifyDetachedCMS(ciExp, rawMsg, nil); vr.Verified || !strings.Contains(vr.Error, "missing signer") {
		t.Fatalf("expected missing signer error, got %+v", vr)
	}
	if _, vr := VerifyOpaqueCMS([]byte{0x04, 0x00}, nil); vr.Verified {
		t.Fatal("expected VerifyOpaqueCMS non-SignedData error")
	}
	if _, vr := VerifyOpaqueCMS([]byte{0x30, 0x82, 0x10, 0x00}, nil); vr.Verified {
		t.Fatal("expected VerifyOpaqueCMS malformed DER error")
	}

	// BuildOutbound & ParseCipherAlg error/alias checks
	for _, s := range []string{"aes128-cbc", "aes256-cbc", "3des", "aes128-gcm", "aes256-gcm"} {
		if _, err := ParseCipherAlg(s); err != nil {
			t.Fatalf("ParseCipherAlg(%q): %v", s, err)
		}
	}
	for _, bad := range []OutboundOptions{
		{AS2To: "B"},
		{AS2From: "A", AS2To: "B", MessageID: "<bad\r\nid>"},
		{AS2From: "A", AS2To: "B", PayloadContentType: "bad\nct"},
		{AS2From: "A", AS2To: "B", PayloadContentType: "bad/"},
		{AS2From: "A", AS2To: "B", PayloadFilename: "bad\rname"},
		{AS2From: "A", AS2To: "B", Encrypt: true},
		{AS2From: "A", AS2To: "B", CipherAlg: CipherAlg("bad")},
		{AS2From: "A", AS2To: "B", Sign: true, HashAlg: "md5"},
		{AS2From: "A", AS2To: "B", Sign: true},
	} {
		if _, _, _, err := BuildOutbound(bad); err == nil {
			t.Fatalf("expected BuildOutbound error for %+v", bad)
		}
	}
	// Opaque SignedData wrapping compressed MIME entity -> ProcessInbound (covers inbound.go:371-398)
	compInnerMIME, _ := CompressCMS([]byte("Content-Type: application/edi-x12\r\nContent-Disposition: attachment; filename=\"nested.edi\"\r\n\r\nISA*00*NESTED~"))
	opCompMIME, _ := SignOpaqueCMS(append([]byte("Content-Type: application/pkcs7-mime; smime-type=compressed-data\r\n\r\n"), compInnerMIME...), station.Cert, station.Key, "sha-256")
	hdrOpCompMIME := make(http.Header)
	hdrOpCompMIME.Set("AS2-From", "PRT")
	hdrOpCompMIME.Set("AS2-To", "ST")
	hdrOpCompMIME.Set("Message-ID", "<op-comp-mime@example>")
	hdrOpCompMIME.Set("Content-Type", `application/pkcs7-mime; smime-type=signed-data`)
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrOpCompMIME, RawBody: opCompMIME, StationCert: station.Cert, StationKey: station.Key, PartnerCert: station.Cert,
	}); err != nil || res.Disposition != "processed" || res.PayloadFilename != "nested.edi" || string(res.DecryptedPayload) != "ISA*00*NESTED~" {
		t.Fatalf("opaque compressed MIME ProcessInbound failed: res=%+v err=%v", res, err)
	}
	// Opaque SignedData wrapping headerless CompressedData inside MIME wrapper -> ProcessInbound (covers inbound.go:393-397)
	opCompRawMIME, _ := SignOpaqueCMS(append([]byte("Content-Type: application/pkcs7-mime; smime-type=compressed-data\r\n\r\n"), rawComp...), station.Cert, station.Key, "sha-256")
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrOpCompMIME, RawBody: opCompRawMIME, StationCert: station.Cert, StationKey: station.Key, PartnerCert: station.Cert,
	}); err != nil || res.Disposition != "processed" || string(res.DecryptedPayload) != "ISA*00*RAW~" {
		t.Fatalf("opaque compressed headerless MIME ProcessInbound failed: res=%+v err=%v", res, err)
	}
	// Opaque SignedData wrapping uncompressed MIME with unsupported CTE -> ProcessInbound failure MDN
	opBadCTE, _ := SignOpaqueCMS([]byte("Content-Type: text/plain\r\nContent-Transfer-Encoding: bogus-cte\r\n\r\nhi"), station.Cert, station.Key, "sha-256")
	hdrOpCTE := make(http.Header)
	hdrOpCTE.Set("AS2-From", "PRT")
	hdrOpCTE.Set("AS2-To", "ST")
	hdrOpCTE.Set("Message-ID", "<op-bad-cte@example>")
	hdrOpCTE.Set("Content-Type", `application/pkcs7-mime; smime-type=signed-data`)
	if res, err := ProcessInbound(InboundRequest{
		Headers: hdrOpCTE, RawBody: opBadCTE, StationCert: station.Cert, StationKey: station.Key, PartnerCert: station.Cert,
	}); err != nil || !IsErrorDisposition(res.Disposition) {
		t.Fatalf("expected error MDN on bad CTE in opaque signed, got res=%+v err=%v", res, err)
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
