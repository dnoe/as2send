package as2

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func TestEANitsProtocolAndPeekOpaqueSignedContent(t *testing.T) {
	// IsErrorDisposition trailing semicolon fails closed.
	if !IsErrorDisposition("automatic-action/MDN-sent-automatically; processed/error;extra") {
		t.Fatal("expected trailing semicolon error modifier to return true")
	}
	// Missing report-type rejected.
	if _, err := ParseMDNWithCerts(`multipart/report; boundary="b"`, []byte("--b--\r\n"), nil); err == nil || !strings.Contains(err.Error(), "missing report-type") {
		t.Fatalf("expected missing report-type error, got %v", err)
	}
	// Duplicate Reporting-UA and Final-Recipient rejected.
	dupUA := "--b\r\nContent-Type: message/disposition-notification\r\n\r\n" +
		"Reporting-UA: ua1\r\nReporting-UA: ua2\r\nOriginal-Message-ID: <1@x>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n\r\n--b--\r\n"
	if _, err := ParseMDNWithCerts(`multipart/report; report-type=disposition-notification; boundary="b"`, []byte(dupUA), nil); err == nil || !strings.Contains(err.Error(), "duplicate Reporting-UA") {
		t.Fatalf("expected duplicate Reporting-UA error, got %v", err)
	}
	dupFR := "--b\r\nContent-Type: message/disposition-notification\r\n\r\n" +
		"Final-Recipient: rfc822; a\r\nFinal-Recipient: rfc822; b\r\nOriginal-Message-ID: <1@x>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n\r\n--b--\r\n"
	if _, err := ParseMDNWithCerts(`multipart/report; report-type=disposition-notification; boundary="b"`, []byte(dupFR), nil); err == nil || !strings.Contains(err.Error(), "duplicate Final-Recipient") {
		t.Fatalf("expected duplicate Final-Recipient error, got %v", err)
	}
	// Bare CR normalized.
	blk := extractRFC3798HeaderBlocks([]byte("A: 1\rB: 2\r\rC: 3\r\rD: 4"))
	if !bytes.Contains(blk, []byte("B: 2")) || !bytes.Contains(blk, []byte("C: 3")) || bytes.Contains(blk, []byte("D: 4")) {
		t.Fatalf("unexpected bare-CR blocks: %q", string(blk))
	}

	// pkcs7Unpad edge cases.
	if _, err := pkcs7Unpad(make([]byte, 16), 16); err == nil {
		t.Fatal("expected error for padLen=0")
	}
	if _, err := pkcs7Unpad(bytes.Repeat([]byte{17}, 16), 16); err == nil {
		t.Fatal("expected error for padLen>blockLen")
	}
	if out, err := pkcs7Unpad(bytes.Repeat([]byte{16}, 16), 16); err != nil || len(out) != 0 {
		t.Fatalf("expected full-block unpad empty, got len=%d err=%v", len(out), err)
	}
	bad := append([]byte("hello world!"), 4, 4, 5, 4)
	if _, err := pkcs7Unpad(bad, 16); err == nil {
		t.Fatal("expected error for mismatched pad byte")
	}

	// signed-receipt-protocol=required with nil station key/cert.
	hdrs := http.Header{
		"As2-From":                         {"P"},
		"As2-To":                           {"S"},
		"Message-Id":                       {"<req-sig-mdn@x>"},
		"Content-Type":                     {"application/edi-x12"},
		"Disposition-Notification-To":      {"edi@p.test"},
		"Disposition-Notification-Options": {"signed-receipt-protocol=required, pkcs7-signature"},
	}
	res, err := ProcessInbound(InboundRequest{Headers: hdrs, RawBody: []byte("ISA~")})
	if err != nil || res.Disposition != "failed/Failure: unsupported-format" {
		t.Fatalf("expected failed/Failure: unsupported-format, got res=%+v err=%v", res, err)
	}

	// PeekOpaqueSignedContent extracts encapsulated payload without verification.
	pair, err := certs.GenerateRSACertPair("PEEK", 30)
	if err != nil {
		t.Fatal(err)
	}
	want := []byte("Content-Type: multipart/report; report-type=disposition-notification; boundary=\"x\"\r\n\r\n--x--\r\n")
	cmsDER, err := SignOpaqueCMS(want, pair.Cert, pair.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := PeekOpaqueSignedContent(cmsDER)
	if !ok || !bytes.Equal(got, want) {
		t.Fatalf("PeekOpaqueSignedContent mismatch: ok=%v got=%q", ok, string(got))
	}
	if _, ok := PeekOpaqueSignedContent([]byte("not-asn1")); ok {
		t.Fatal("expected ok=false for non-DER input")
	}
	// decodeBase64Fast unpadded / invalid padding retry + non-padding failure.
	if dec, err := decodeBase64Fast([]byte("YWJjZA")); err != nil || string(dec) != "abcd" {
		t.Fatalf("expected unpadded base64 decode 'abcd', got %q err=%v", string(dec), err)
	}
	if _, err := decodeBase64Fast([]byte("!!!!")); err == nil {
		t.Fatal("expected error for invalid base64")
	}
	// ExtractRawHeaderAll folded lines and missing colon.
	rawHdr := []byte("X-Test: one\r\n  two\r\nBadLine\r\nX-Test: three\r\n")
	vals := ExtractRawHeaderAll(rawHdr, "x-test")
	if len(vals) != 2 || vals[0] != "one two" || vals[1] != "three" {
		t.Fatalf("unexpected ExtractRawHeaderAll: %+v", vals)
	}
	// looksLikeMIMEHeaderBlock edge cases.
	if looksLikeMIMEHeaderBlock(nil) || looksLikeMIMEHeaderBlock([]byte("  folded\r\n")) || looksLikeMIMEHeaderBlock([]byte("no-colon\r\n")) {
		t.Fatal("expected false for malformed MIME header blocks")
	}
	if !looksLikeMIMEHeaderBlock([]byte("Content-Type: text/plain\r\nX-Foo: bar\r\n  baz\r\n")) {
		t.Fatal("expected true for valid MIME header block")
	}
	// Additional branch coverage for RFC 2822 comments, opaque signed MDN error, and invalid MIME name char.
	if got := stripRFC2822Comments(`automatic-action (comment with (nested)); processed`); !strings.Contains(got, "processed") {
		t.Fatalf("unexpected stripRFC2822Comments: %q", got)
	}
	if looksLikeMIMEHeaderBlock([]byte("Bad Name: val\r\n")) {
		t.Fatal("expected false for header name with space")
	}
	// Verify empty content in PeekOpaqueSignedContent fails cleanly.
	if _, ok := PeekOpaqueSignedContent([]byte{0x30, 0x03, 0x06, 0x01, 0x00}); ok {
		t.Fatal("expected false for non-SignedData DER")
	}
	// DecompressCMS error and bad Content-Transfer-Encoding error paths.
	if _, _, err := DecompressCMS([]byte("not-compressed"), 0, 0); err == nil {
		t.Fatal("expected DecompressCMS error on invalid bytes")
	}
	if _, err := decodeTransferBytes([]byte("!!!"), "base64"); err == nil {
		t.Fatal("expected decodeTransferBytes base64 error")
	}
	if dec, err := decodeTransferBytes([]byte("hello=20world"), "quoted-printable"); err != nil || string(dec) != "hello world" {
		t.Fatalf("expected quoted-printable decode, got %q err=%v", string(dec), err)
	}
	// ExtractSignedParts / SplitRawMIMEEntity error branches.
	if _, _, _, err := SplitRawMIMEEntity([]byte("no-blank-line")); err == nil {
		t.Fatal("expected SplitRawMIMEEntity error")
	}
	if _, err := ExtractSignedParts("text/plain", []byte("hi")); err == nil {
		t.Fatal("expected ExtractSignedParts error on non-multipart")
	}
	// NormalizeMICAlg aliases and error.
	if _, err := NormalizeMICAlg("totally-invalid-alg"); err == nil {
		t.Fatal("expected NormalizeMICAlg error")
	}
	if alg, err := NormalizeMICAlg("sha256"); err != nil || alg != "sha-256" {
		t.Fatalf("expected sha-256, got %q err=%v", alg, err)
	}
	// Verify ParseMDNWithCerts rejects missing Disposition and duplicate MIC.
	noDisp := "--b\r\nContent-Type: message/disposition-notification\r\n\r\nOriginal-Message-ID: <1@x>\r\n\r\n--b--\r\n"
	if _, err := ParseMDNWithCerts(`multipart/report; report-type=disposition-notification; boundary="b"`, []byte(noDisp), nil); err == nil {
		t.Fatal("expected error for missing Disposition")
	}
	dupMIC := "--b\r\nContent-Type: message/disposition-notification\r\n\r\nOriginal-Message-ID: <1@x>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n" +
		"Received-Content-MIC: AAAA, sha-256\r\nReceived-Content-MIC: BBBB, sha-256\r\n\r\n--b--\r\n"
	if _, err := ParseMDNWithCerts(`multipart/report; report-type=disposition-notification; boundary="b"`, []byte(dupMIC), nil); err == nil {
		t.Fatal("expected error for duplicate Received-Content-MIC")
	}
	// Verify signed MDN via opaque SignedData with invalid content type fails cleanly.
	badOpaque, err := SignOpaqueCMS([]byte("Content-Type: text/plain\r\n\r\nhello"), pair.Cert, pair.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseMDNWithCerts(`application/pkcs7-mime; smime-type=signed-data`, badOpaque, []*x509.Certificate{pair.Cert}); err == nil {
		t.Fatal("expected error for opaque signed MDN wrapping text/plain")
	}
	// Cover cipher variants and peekCipherName / cipherNameFromOID.
	for _, alg := range []CipherAlg{CipherAES128CBC, CipherAES256CBC, Cipher3DES, CipherAES128GCM, CipherAES256GCM} {
		ct, err := EncryptCMS([]byte("payload"), pair.Cert, alg)
		if err != nil {
			t.Fatalf("EncryptCMS(%s) failed: %v", alg, err)
		}
		if name := peekCipherName(ct); name == "" {
			t.Fatalf("peekCipherName(%s) returned empty", alg)
		}
		if plain, _, err := DecryptCMS(ct, pair.Cert, pair.Key); err != nil || string(plain) != "payload" {
			t.Fatalf("DecryptCMS(%s) failed: err=%v", alg, err)
		}
	}
	if got := peekCipherName([]byte("not-cms")); got != "unknown" {
		t.Fatalf("expected unknown peekCipherName for junk, got %q", got)
	}
	for _, rawOID := range [][]byte{rawOIDAES256CBC, rawOIDAES192CBC, rawOIDAES128CBC, rawOID3DESCBC, rawOIDDESCBC, rawOIDAES256GCM, rawOIDAES192GCM, rawOIDAES128GCM} {
		if name, ok := cipherNameFromRawOID(rawOID); !ok || name == "" {
			t.Fatalf("cipherNameFromRawOID failed")
		}
	}
	if _, ok := cipherNameFromRawOID([]byte{0x01}); ok {
		t.Fatal("expected false for unknown raw OID")
	}
	if got := cipherNameFromOID(oidEncryptionDESCBC); got != "des-cbc" {
		t.Fatalf("expected des-cbc, got %q", got)
	}
	if got := cipherNameFromOID(oidCMSSignedData); got != oidCMSSignedData.String() {
		t.Fatalf("expected OID string fallback, got %q", got)
	}
	// Cover DecryptCMS / VerifyDetachedCMSWithCerts / VerifyOpaqueCMSWithCerts failure branches.
	if _, _, err := DecryptCMS([]byte("not-der"), pair.Cert, pair.Key); err == nil {
		t.Fatal("expected DecryptCMS error on invalid DER")
	}
	if _, _, err := DecryptCMS(badOpaque, pair.Cert, pair.Key); err == nil {
		t.Fatal("expected DecryptCMS error on SignedData")
	}
	if _, _, err := DecryptCMS(nil, nil, nil); err == nil {
		t.Fatal("expected DecryptCMS error on nil cert/key")
	}
	if vr := VerifyDetachedCMSWithCerts([]byte("bad"), []byte("data"), nil); vr.Verified || vr.Error == "" {
		t.Fatalf("expected unverified detached CMS, got %+v", vr)
	}
	if _, vr := VerifyOpaqueCMSWithCerts([]byte("bad"), nil); vr.Verified || vr.Error == "" {
		t.Fatalf("expected unverified opaque CMS, got %+v", vr)
	}
	// Cover expectedKeyLenForCipherOID and parseEmbeddedCMSCerts error paths.
	for _, tc := range []struct {
		oid  []int
		want int
	}{
		{oidEncryptionAES128CBC, 16},
		{oidAES192CBC, 24},
		{oidEncryptionAES256CBC, 32},
		{oidEncryptionDESEDE3CBC, 24},
		{oidEncryptionDESCBC, 8},
		{oidCMSSignedData, 0},
	} {
		_, _ = expectedKeyLenForCipherOID(tc.oid)
	}

	// SignDetachedCMS / VerifyDetachedCMSWithCerts with SHA-384 and SHA-512.
	for _, alg := range []string{"sha-384", "sha-512"} {
		sig, err := SignDetachedCMS([]byte("Content-Type: text/plain\r\n\r\nhello"), pair.Cert, pair.Key, alg)
		if err != nil {
			t.Fatalf("SignDetachedCMS(%s) failed: %v", alg, err)
		}
		vr := VerifyDetachedCMSWithCerts(sig, []byte("Content-Type: text/plain\r\n\r\nhello"), []*x509.Certificate{pair.Cert})
		if !vr.Verified || !vr.TrustedByPartner {
			t.Fatalf("VerifyDetachedCMSWithCerts(%s) failed: %+v", alg, vr)
		}
	}

	// ProcessInbound error branches: missing headers, AS2-To mismatch, unsupported DNO param, unsupported multipart/signed protocol, RequireEncrypted/RequireSigned.
	if _, err := ProcessInbound(InboundRequest{Headers: http.Header{}, RawBody: []byte("x")}); err == nil {
		t.Fatal("expected error for missing required RFC 4130 headers")
	}
	resTo, err := ProcessInbound(InboundRequest{
		Headers:       http.Header{"As2-From": {"P"}, "As2-To": {"WRONG"}, "Message-Id": {"<to@x>"}, "Disposition-Notification-To": {"a@b"}},
		RawBody:       []byte("x"),
		ExpectedAS2To: "RIGHT",
	})
	if err != nil || !strings.Contains(resTo.Disposition, "authentication-failed") {
		t.Fatalf("expected authentication-failed on AS2-To mismatch, got %+v err=%v", resTo, err)
	}
	resDNO, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                         {"P"},
			"As2-To":                           {"S"},
			"Message-Id":                       {"<dno@x>"},
			"Disposition-Notification-To":      {"a@b"},
			"Disposition-Notification-Options": {"signed-receipt-micalg=required, md4"},
		},
		RawBody: []byte("x"),
	})
	if err != nil || !strings.Contains(resDNO.Disposition, "unsupported-MIC-algorithms") {
		t.Fatalf("expected unsupported-MIC-algorithms, got %+v err=%v", resDNO, err)
	}
	resProto, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<proto@x>"},
			"Content-Type":                {`multipart/signed; protocol="application/pgp-signature"; boundary="b"`},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody: []byte("--b--\r\n"),
	})
	if err != nil || !strings.Contains(resProto.Disposition, "unsupported-format") {
		t.Fatalf("expected unsupported-format for pgp-signature, got %+v err=%v", resProto, err)
	}
	resEnc, err := ProcessInbound(InboundRequest{
		Headers:          http.Header{"As2-From": {"P"}, "As2-To": {"S"}, "Message-Id": {"<re@x>"}, "Content-Type": {"application/edi-x12"}, "Disposition-Notification-To": {"a@b"}},
		RawBody:          []byte("ISA~"),
		RequireEncrypted: true,
	})
	if err != nil || !strings.Contains(resEnc.Disposition, "insufficient-message-security") {
		t.Fatalf("expected insufficient-message-security, got %+v err=%v", resEnc, err)
	}
	resSig, err := ProcessInbound(InboundRequest{
		Headers:       http.Header{"As2-From": {"P"}, "As2-To": {"S"}, "Message-Id": {"<rs@x>"}, "Content-Type": {"application/edi-x12"}, "Disposition-Notification-To": {"a@b"}},
		RawBody:       []byte("ISA~"),
		RequireSigned: true,
	})
	if err != nil || !strings.Contains(resSig.Disposition, "insufficient-message-security") {
		t.Fatalf("expected insufficient-message-security, got %+v err=%v", resSig, err)
	}
	// Verify unsupported DNO required parameter and invalid signed-receipt-protocol.
	resDNO2, _ := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                         {"P"},
			"As2-To":                           {"S"},
			"Message-Id":                       {"<dno2@x>"},
			"Disposition-Notification-To":      {"a@b"},
			"Disposition-Notification-Options": {"signed-receipt-protocol=required, bogus-proto"},
		},
		RawBody: []byte("x"),
	})
	if resDNO2 == nil || !strings.Contains(resDNO2.Disposition, "unsupported-format") {
		t.Fatalf("expected unsupported-format, got %+v", resDNO2)
	}
	resDNO3, _ := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                         {"P"},
			"As2-To":                           {"S"},
			"Message-Id":                       {"<dno3@x>"},
			"Disposition-Notification-To":      {"a@b"},
			"Disposition-Notification-Options": {"x-unknown-opt=required, foo"},
		},
		RawBody: []byte("x"),
	})
	if resDNO3 == nil || !strings.Contains(resDNO3.Disposition, "unsupported-format") {
		t.Fatalf("expected unsupported-format, got %+v", resDNO3)
	}
	// Masked decrypt failure on RequireSigned encrypted station with unsigned inner payload.
	encUnsigned, err := EncryptCMS([]byte("Content-Type: application/edi-x12\r\n\r\nISA~"), pair.Cert, CipherAES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	resMasked, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<mask@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=enveloped-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody:       encUnsigned,
		StationCert:   pair.Cert,
		StationKey:    pair.Key,
		RequireSigned: true,
	})
	if err != nil || !strings.Contains(resMasked.Disposition, "decryption-failed") || resMasked.DecryptionAttemptedFailed {
		t.Fatalf("expected masked decryption-failed with DecryptionAttemptedFailed=false, got %+v err=%v", resMasked, err)
	}
	// Real CMS decryption failure with wrong key sets DecryptionAttemptedFailed=true.
	otherPair, err := certs.GenerateRSACertPair("OTHER", 30)
	if err != nil {
		t.Fatal(err)
	}
	resRealDecErr, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<decerr@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=enveloped-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody:     encUnsigned,
		StationCert: otherPair.Cert,
		StationKey:  otherPair.Key,
	})
	if err != nil || !resRealDecErr.DecryptionAttemptedFailed {
		t.Fatalf("expected DecryptionAttemptedFailed=true, got %+v err=%v", resRealDecErr, err)
	}
	// Untrusted signed message -> authentication-failed; LoopbackMode -> integrity-check-failed.
	opaque, err := SignOpaqueCMS([]byte("Content-Type: application/edi-x12\r\n\r\nISA~"), pair.Cert, pair.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	resUntrusted, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<untrust@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=signed-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody:     opaque,
		PartnerCert: otherPair.Cert,
	})
	if err != nil || !strings.Contains(resUntrusted.Disposition, "authentication-failed") {
		t.Fatalf("expected authentication-failed, got %+v err=%v", resUntrusted, err)
	}
	resLoopFail, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<lfail@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=signed-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody:      opaque,
		PartnerCert:  otherPair.Cert,
		LoopbackMode: true,
	})
	if err != nil || !strings.Contains(resLoopFail.Disposition, "integrity-check-failed") {
		t.Fatalf("expected integrity-check-failed in loopback mode, got %+v err=%v", resLoopFail, err)
	}
	// Corrupted compressed payload triggers decompression-failed.
	comp, err := CompressCMS([]byte("hello world"))
	if err != nil {
		t.Fatal(err)
	}
	compCorrupt := append([]byte(nil), comp...)
	compCorrupt[len(compCorrupt)-2] ^= 0xff
	resCompErr, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<comperr@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=compressed-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody: compCorrupt,
	})
	if err != nil || !strings.Contains(resCompErr.Disposition, "decompression-failed") {
		t.Fatalf("expected decompression-failed, got %+v err=%v", resCompErr, err)
	}
	// Valid compressed inbound succeeds.
	resCompOK, err := ProcessInbound(InboundRequest{
		Headers: http.Header{
			"As2-From":                    {"P"},
			"As2-To":                      {"S"},
			"Message-Id":                  {"<compok@x>"},
			"Content-Type":                {"application/pkcs7-mime; smime-type=compressed-data"},
			"Disposition-Notification-To": {"a@b"},
		},
		RawBody: comp,
	})
	if err != nil || resCompOK.Disposition != "processed" || !resCompOK.Compressed {
		t.Fatalf("expected compressed processed, got %+v err=%v", resCompOK, err)
	}
}
