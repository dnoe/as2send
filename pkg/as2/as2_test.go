package as2

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

const sampleX12850 = "ISA*00*          *00*          *ZZ*ACMEPARTNER    *ZZ*AS2SENDDEMO    *261208*1200*U*00401*000000042*0*P*>~\r\n" +
	"GS*PO*ACMEPARTNER*AS2SENDDEMO*20261208*1200*42*X*004010~\r\n" +
	"ST*850*0001~\r\n" +
	"BEG*00*NE*PO-2026-8841**20261208~\r\n" +
	"PO1*1*10*EA*49.50**VP*SKU-1001~\r\n" +
	"CTT*1~\r\n" +
	"SE*5*0001~\r\n" +
	"GE*1*42~\r\n" +
	"IEA*1*000000042~\r\n"

func TestCanonicalRawMICAndCRLFViolation(t *testing.T) {
	station, err := certs.GenerateRSACertPair("station.example", 365)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := certs.GenerateRSACertPair("partner.example", 365)
	if err != nil {
		t.Fatal(err)
	}

	hdrs, body, expectedMIC, err := BuildOutbound(OutboundOptions{
		AS2From:            "PARTNER-1",
		AS2To:              "STATION-1",
		Payload:            []byte(sampleX12850),
		PayloadContentType: "application/edi-x12",
		PayloadFilename:    "po_850.edi",
		Sign:               true,
		HashAlg:            "sha-256",
		Encrypt:            true,
		CipherAlg:          CipherAES256CBC,
		RequestSignedMDN:   true,
		SenderCert:         partner.Cert,
		SenderKey:          partner.Key,
		PartnerCert:        station.Cert,
		InjectBareLF:       true,
	})
	if err != nil {
		t.Fatalf("BuildOutbound: %v", err)
	}

	res, err := ProcessInbound(InboundRequest{
		Headers:      hdrs,
		RawBody:      body,
		StationCert:  station.Cert,
		StationKey:   station.Key,
		PartnerCert:  partner.Cert,
		LoopbackMode: true,
	})
	if err != nil {
		t.Fatalf("ProcessInbound: %v", err)
	}
	if !res.DualMIC.CRLFViolation || res.DualMIC.BareLFCount == 0 {
		t.Fatalf("expected CRLFViolation=true and BareLFCount>0, got %+v", res.DualMIC)
	}
	if res.DualMIC.CanonicalMIC != expectedMIC {
		t.Fatalf("canonical MIC mismatch: got %q want %q", res.DualMIC.CanonicalMIC, expectedMIC)
	}
	if res.SignatureVerify.Verified {
		t.Fatalf("expected raw signature check to fail when bare LFs corrupted wire bytes")
	}
	if !res.CanonicalSigPassed {
		t.Fatalf("expected CanonicalSigPassed=true to pinpoint CRLF violation")
	}
}

func TestCompressionBombRejected(t *testing.T) {
	zeros := bytes.Repeat([]byte("A"), 1024*1024)
	der, err := CompressCMS(zeros)
	if err != nil {
		t.Fatalf("CompressCMS: %v", err)
	}
	if !IsCompressedCMS(der) {
		t.Fatalf("IsCompressedCMS returned false")
	}
	_, _, err = DecompressCMS(der, DefaultMaxCompressRatio, DefaultMaxDecompBytes)
	if !errors.Is(err, ErrCompressionBomb) {
		t.Fatalf("expected ErrCompressionBomb, got %v", err)
	}
}

func TestCompressDecompressRoundtrip(t *testing.T) {
	payload := []byte(sampleX12850)
	der, err := CompressCMS(payload)
	if err != nil {
		t.Fatalf("CompressCMS: %v", err)
	}
	out, stats, err := DecompressCMS(der, DefaultMaxCompressRatio, DefaultMaxDecompBytes)
	if err != nil {
		t.Fatalf("DecompressCMS: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("roundtrip mismatch")
	}
	if stats.DecompressedBytes != int64(len(payload)) {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestFullAS2RoundtripCiphersAndCompression(t *testing.T) {
	station, err := certs.GenerateRSACertPair("station.example", 365)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := certs.GenerateRSACertPair("partner.example", 365)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name      string
		cipher    CipherAlg
		hash      string
		sign      bool
		encrypt   bool
		compress  bool
		compAfter bool
		signedMDN bool
	}{
		{"aes256_sha256_plain", CipherAES256CBC, "sha-256", true, true, false, false, true},
		{"aes128_sha1_comp_before_sign", CipherAES128CBC, "sha-1", true, true, true, false, true},
		{"des_sha256_comp_after_sign", CipherDES, "sha-256", true, true, true, true, true},
		{"signed_only_unsigned_mdn", CipherAES256CBC, "sha-256", true, false, false, false, false},
		{"plain_unencrypted_unsigned", CipherAES256CBC, "sha-256", false, false, false, false, false},
		{"compressed_encrypted_unsigned", CipherAES256CBC, "sha-256", false, true, true, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdrs, body, computedMIC, err := BuildOutbound(OutboundOptions{
				AS2From:            "PARTNER-ACME",
				AS2To:              "STATION-HOOK",
				Payload:            []byte(sampleX12850),
				PayloadContentType: "application/edi-x12",
				PayloadFilename:    "order.edi",
				Sign:               tc.sign,
				HashAlg:            tc.hash,
				Encrypt:            tc.encrypt,
				CipherAlg:          tc.cipher,
				Compress:           tc.compress,
				CompressAfterSign:  tc.compAfter,
				RequestSignedMDN:   tc.signedMDN,
				SenderCert:         partner.Cert,
				SenderKey:          partner.Key,
				PartnerCert:        station.Cert,
			})
			if err != nil {
				t.Fatalf("BuildOutbound: %v", err)
			}
			res, err := ProcessInbound(InboundRequest{
				Headers:      hdrs,
				RawBody:      body,
				StationCert:  station.Cert,
				StationKey:   station.Key,
				PartnerCert:  partner.Cert,
				LoopbackMode: true,
			})
			if err != nil {
				t.Fatalf("ProcessInbound: %v", err)
			}
			if res.Encrypted != tc.encrypt || res.Signed != tc.sign {
				t.Fatalf("unexpected flags: %+v", res)
			}
			if tc.sign && !res.SignatureVerify.Verified {
				t.Fatalf("expected signature verified: %+v", res.SignatureVerify)
			}
			if res.Compressed != tc.compress {
				t.Fatalf("compressed=%v want %v", res.Compressed, tc.compress)
			}
			if !bytes.Equal(res.DecryptedPayload, []byte(sampleX12850)) {
				t.Fatalf("payload mismatch: got %q", string(res.DecryptedPayload))
			}
			if res.DualMIC.CRLFViolation {
				t.Fatalf("unexpected false-positive CRLFViolation: %+v", res.DualMIC)
			}
			if res.DualMIC.RawMIC != computedMIC {
				t.Fatalf("MIC mismatch: got %q want %q", res.DualMIC.RawMIC, computedMIC)
			}
			if res.Disposition != "processed" {
				t.Fatalf("unexpected disposition %q", res.Disposition)
			}

			var verifyCert *x509.Certificate
			if tc.signedMDN {
				verifyCert = station.Cert
			}
			mdn, err := ParseMDN(res.MDNContentType, res.MDNBody, verifyCert)
			if err != nil {
				t.Fatalf("ParseMDN: %v", err)
			}
			if tc.signedMDN && (!mdn.Signed || !mdn.SignatureVerified) {
				t.Fatalf("expected signed verified MDN, got %+v", mdn)
			}
			if mdn.ReceivedMIC != computedMIC {
				t.Fatalf("MDN Received-Content-MIC %q != %q", mdn.ReceivedMIC, computedMIC)
			}
		})
	}
}

func TestUntrustedPartnerRejectedInProdMode(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("station", 365)
	partner, _ := certs.GenerateRSACertPair("partner", 365)
	rogue, _ := certs.GenerateRSACertPair("rogue", 365)

	hdrs, body, _, err := BuildOutbound(OutboundOptions{
		AS2From:     "PARTNER",
		AS2To:       "STATION",
		Payload:     []byte(sampleX12850),
		Sign:        true,
		Encrypt:     true,
		SenderCert:  rogue.Cert,
		SenderKey:   rogue.Key,
		PartnerCert: station.Cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ProcessInbound(InboundRequest{
		Headers:     http.Header(hdrs),
		RawBody:     body,
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.SignatureVerify.Verified {
		t.Fatalf("expected signature verification to fail for rogue cert")
	}
	if !strings.Contains(res.Disposition, "Error:") {
		t.Fatalf("expected Error disposition, got %q", res.Disposition)
	}
}

func TestSendOutboundHTTP(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("station.test", 365)
	partner, _ := certs.GenerateRSACertPair("partner.test", 365)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		res, err := ProcessInbound(InboundRequest{
			Headers:     r.Header,
			RawBody:     raw,
			StationCert: station.Cert,
			StationKey:  station.Key,
			PartnerCert: partner.Cert,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if res.AsyncMDNURL != "" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", res.MDNContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.MDNBody)
	}))
	defer srv.Close()

	res, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:        srv.URL,
		AS2From:          "PARTNER",
		AS2To:            "STATION",
		Payload:          []byte(sampleX12850),
		Sign:             true,
		Encrypt:          true,
		Compress:         true,
		RequestSignedMDN: true,
		SenderCert:       partner.Cert,
		SenderKey:        partner.Key,
		PartnerCert:      station.Cert,
	})
	if err != nil {
		t.Fatalf("SendOutbound: %v", err)
	}
	if res.HTTPStatus != http.StatusOK || !res.MICMatched || res.MDN == nil || !res.MDN.SignatureVerified {
		t.Fatalf("unexpected SendOutbound result: %+v", res)
	}

	// Async MDN acceptance test.
	asyncRes, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:   srv.URL,
		AS2From:     "PARTNER",
		AS2To:       "STATION",
		Payload:     []byte(sampleX12850),
		AsyncMDNURL: "https://example.com/mdn",
		Sign:        true,
		Encrypt:     true,
		SenderCert:  partner.Cert,
		SenderKey:   partner.Key,
		PartnerCert: station.Cert,
	})
	if err != nil || !asyncRes.AsyncMDN || asyncRes.HTTPStatus != http.StatusAccepted {
		t.Fatalf("unexpected async result: %+v err=%v", asyncRes, err)
	}
}

func TestEdgeValidationHelpers(t *testing.T) {
	if _, err := NormalizeMICAlg("md5"); err == nil {
		t.Fatalf("expected unsupported micalg error")
	}
	if _, err := ParseCipherAlg("rc4"); err == nil {
		t.Fatalf("expected unsupported cipher error")
	}
	if IsEnvelopedCMS([]byte("not-asn1")) {
		t.Fatalf("expected false for non-ASN1")
	}
	if IsCompressedCMS([]byte("not-asn1")) {
		t.Fatalf("expected false for non-ASN1")
	}
	if _, _, _, _, err := ExtractMultipartParts("text/plain", []byte("hi")); err == nil {
		t.Fatalf("expected error for missing boundary")
	}
	if _, _, _, _, err := ExtractMultipartParts(`multipart/signed; boundary="b"`, []byte("no boundary")); err == nil {
		t.Fatalf("expected opening boundary error")
	}
	if _, _, _, _, err := ExtractMultipartParts(`multipart/signed; boundary="b"`, []byte("--bfoo\n--b--\n")); err == nil {
		t.Fatalf("expected malformed boundary terminator error")
	}
	if _, _, _, _, err := ExtractMultipartParts(`multipart/signed; boundary="b"`, []byte("--b\nbody without closing")); err == nil {
		t.Fatalf("expected closing boundary error")
	}
	if _, err := ExtractSignedParts(`multipart/signed; boundary="b"`, []byte("--b\r\nonlyone\r\n--b--\r\n")); err == nil {
		t.Fatalf("expected 2-part count error")
	}
	if _, err := ProcessInbound(InboundRequest{Headers: http.Header{}}); err == nil {
		t.Fatalf("expected missing required headers error")
	}

	// Test bare-LF multipart boundaries + folded MIME headers + base64 transfer decoding.
	rawBareLF := "\n--b1\nContent-Type: text/plain;\n\tcharset=\"utf-8\"\n\nhello\n--b1\nContent-Type: application/pkcs7-signature\nContent-Transfer-Encoding: base64\n\nMDEyMw==\n--b1--\n"
	sp, err := ExtractSignedParts(`multipart/signed; boundary="b1"; micalg=sha1`, []byte(rawBareLF))
	if err != nil {
		t.Fatalf("ExtractSignedParts bare LF: %v", err)
	}
	if !sp.UsedBareLF || string(sp.SignatureDER) != "0123" {
		t.Fatalf("unexpected bare LF parse: %+v", sp)
	}
	p1h, _, bare, err := SplitRawMIMEEntity(sp.Part1Raw)
	if err != nil || !bare {
		t.Fatalf("SplitRawMIMEEntity bare=%v err=%v", bare, err)
	}
	if got := ExtractRawHeader(p1h, "Content-Type"); !strings.Contains(got, `charset="utf-8"`) {
		t.Fatalf("folded header extraction failed: %q", got)
	}

	// Test IsEnvelopedCMS on real EnvelopedData and base64-encoded inbound body.
	station, _ := certs.GenerateRSACertPair("station", 365)
	partner, _ := certs.GenerateRSACertPair("partner", 365)
	hdrs, body, _, err := BuildOutbound(OutboundOptions{
		AS2From:     "P",
		AS2To:       "S",
		Payload:     []byte(sampleX12850),
		Sign:        true,
		Encrypt:     true,
		SenderCert:  partner.Cert,
		SenderKey:   partner.Key,
		PartnerCert: station.Cert,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !IsEnvelopedCMS(body) {
		t.Fatalf("expected IsEnvelopedCMS=true")
	}
	b64Headers := hdrs.Clone()
	b64Headers.Set("Content-Transfer-Encoding", "base64")
	res, err := ProcessInbound(InboundRequest{
		Headers:     b64Headers,
		RawBody:     []byte(wrapBase6476(body)),
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil || !res.Encrypted || !res.SignatureVerify.Verified {
		t.Fatalf("base64 EnvelopedData failed: %+v err=%v", res, err)
	}
}

func FuzzExtractSignedParts(f *testing.F) {
	ct := `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="b1"`
	body := "--b1\r\nContent-Type: text/plain\r\n\r\nhello\r\n--b1\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\nAAAA\r\n--b1--\r\n"
	f.Add(ct, []byte(body))
	f.Add("text/plain", []byte("junk"))
	f.Fuzz(func(t *testing.T, contentType string, raw []byte) {
		_, _ = ExtractSignedParts(contentType, raw)
	})
}

func FuzzDecompressCMS(f *testing.F) {
	valid, _ := CompressCMS([]byte(sampleX12850))
	f.Add(valid)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _ = DecompressCMS(raw, DefaultMaxCompressRatio, 1<<20)
	})
}

func BenchmarkComputeDualMIC(b *testing.B) {
	raw := []byte(sampleX12850)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ComputeDualMIC(raw, "sha-256"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuildAndProcessInbound(b *testing.B) {
	station, _ := certs.GenerateRSACertPair("station", 365)
	partner, _ := certs.GenerateRSACertPair("partner", 365)
	payload := []byte(sampleX12850)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		hdrs, body, _, err := BuildOutbound(OutboundOptions{
			AS2From:     "PARTNER",
			AS2To:       "STATION",
			Payload:     payload,
			Sign:        true,
			Encrypt:     true,
			Compress:    true,
			SenderCert:  partner.Cert,
			SenderKey:   partner.Key,
			PartnerCert: station.Cert,
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ProcessInbound(InboundRequest{
			Headers:     hdrs,
			RawBody:     body,
			StationCert: station.Cert,
			StationKey:  station.Key,
			PartnerCert: partner.Cert,
		}); err != nil {
			b.Fatal(err)
		}
	}
}
