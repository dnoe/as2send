package as2

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"mime/quotedprintable"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/smallstep/pkcs7"
)

func TestSingleDESRejectedAnd3DESEmitsTripleDESOID(t *testing.T) {
	if _, err := ParseCipherAlg("des"); err == nil {
		t.Fatalf("expected 'des' to be rejected")
	}
	if _, err := ParseCipherAlg("des-cbc"); err == nil {
		t.Fatalf("expected 'des-cbc' to be rejected")
	}
	alg, err := ParseCipherAlg("3des")
	if err != nil || alg != Cipher3DES {
		t.Fatalf("ParseCipherAlg('3des') = %q, err=%v", alg, err)
	}

	station, _ := certs.GenerateRSACertPair("st-3des", 365)
	der, err := EncryptCMS([]byte("TRIPLE-DES-PAYLOAD"), station.Cert, Cipher3DES)
	if err != nil {
		t.Fatalf("EncryptCMS 3DES: %v", err)
	}
	if got := peekCipherName(der); got != "3des-cbc" {
		t.Fatalf("peekCipherName=%q want '3des-cbc'", got)
	}
	pt, cipherName, err := DecryptCMS(der, station.Cert, station.Key)
	if err != nil || cipherName != "3des-cbc" || string(pt) != "TRIPLE-DES-PAYLOAD" {
		t.Fatalf("DecryptCMS 3DES failed: pt=%q cipher=%q err=%v", string(pt), cipherName, err)
	}
}

func TestBERIndefiniteLengthCompressedData(t *testing.T) {
	payload := []byte(sampleX12850)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(payload)
	_ = zw.Close()
	z := zbuf.Bytes()

	// Construct BER indefinite-length OCTET STRING (0x24 0x80 [0x04 len c1] [0x04 len c2] 0x00 0x00)
	half := len(z) / 2
	c1, _ := asn1.Marshal(z[:half])
	c2, _ := asn1.Marshal(z[half:])
	var indefOctet bytes.Buffer
	indefOctet.Write([]byte{0x24, 0x80})
	indefOctet.Write(c1)
	indefOctet.Write(c2)
	indefOctet.Write([]byte{0x00, 0x00})

	// Construct inner CompressedData SEQUENCE with indefinite-length [0] EXPLICIT eContent.
	verBytes, _ := asn1.Marshal(0)
	algBytes, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: OIDZlibCompress})
	eContentTypeBytes, _ := asn1.Marshal(OIDCMSData)

	var eContentExplicit bytes.Buffer
	eContentExplicit.Write([]byte{0xa0, 0x80})
	eContentExplicit.Write(indefOctet.Bytes())
	eContentExplicit.Write([]byte{0x00, 0x00})

	var encapCI bytes.Buffer
	encapCI.Write([]byte{0x30, 0x80})
	encapCI.Write(eContentTypeBytes)
	encapCI.Write(eContentExplicit.Bytes())
	encapCI.Write([]byte{0x00, 0x00})

	var compSeq bytes.Buffer
	compSeq.Write([]byte{0x30, 0x80})
	compSeq.Write(verBytes)
	compSeq.Write(algBytes)
	compSeq.Write(encapCI.Bytes())
	compSeq.Write([]byte{0x00, 0x00})

	var ciExplicit bytes.Buffer
	ciExplicit.Write([]byte{0xa0, 0x80})
	ciExplicit.Write(compSeq.Bytes())
	ciExplicit.Write([]byte{0x00, 0x00})

	oidCIBytes, _ := asn1.Marshal(OIDCMSCompressedData)
	var ciIndef bytes.Buffer
	ciIndef.Write([]byte{0x30, 0x80})
	ciIndef.Write(oidCIBytes)
	ciIndef.Write(ciExplicit.Bytes())
	ciIndef.Write([]byte{0x00, 0x00})

	ber := ciIndef.Bytes()
	if !IsCompressedCMS(ber) {
		t.Fatalf("IsCompressedCMS rejected BER indefinite-length CompressedData")
	}
	out, _, err := DecompressCMS(ber, 0, DefaultMaxDecompBytes)
	if err != nil {
		t.Fatalf("DecompressCMS BER failed: %v", err)
	}
	if !bytes.Equal(out, payload) {
		t.Fatalf("BER decompressed payload mismatch")
	}
}

func stripCertsFromSignedDataDER(t *testing.T, der []byte) []byte {
	t.Helper()
	// Parse outer ContentInfo -> [0] SignedData -> strip [0] IMPLICIT certificates (tag 0xa0)
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		t.Fatal(err)
	}
	var sdFields []asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sdFields); err != nil {
		t.Fatal(err)
	}
	var kept []byte
	for _, f := range sdFields {
		if f.Class == asn1.ClassContextSpecific && f.Tag == 0 {
			continue // omit embedded certificates
		}
		kept = append(kept, f.FullBytes...)
	}
	sdDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      kept,
	})
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(cmsContentInfo{
		ContentType: ci.ContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCertlessSignedDataAndSignerDigestAlgorithm(t *testing.T) {
	partner, _ := certs.GenerateRSACertPair("partner-certless", 365)
	rogue, _ := certs.GenerateRSACertPair("rogue", 365)

	part1 := []byte("Content-Type: application/edi-x12\r\n\r\nISA*00*~")
	sigDER, err := SignDetachedCMS(part1, partner.Cert, partner.Key, "sha-512")
	if err != nil {
		t.Fatal(err)
	}
	certless := stripCertsFromSignedDataDER(t, sigDER)

	vr := VerifyDetachedCMS(certless, part1, partner.Cert)
	if !vr.Verified || !vr.TrustedByPartner || vr.DigestAlgorithm != "sha-512" {
		t.Fatalf("expected certless SignedData with matching partnerCert to verify with sha-512, got %+v", vr)
	}

	vrWrong := VerifyDetachedCMS(certless, part1, rogue.Cert)
	if vrWrong.Verified || vrWrong.TrustedByPartner {
		t.Fatalf("expected certless SignedData with wrong partnerCert to fail, got %+v", vrWrong)
	}

	// Exact-pinned cert lacking digitalSignature KeyUsage triggers VerifyWithChain fallback
	// and records an explicit diagnostic warning rather than failing silently.
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	now := time.Now().UTC()
	kuTpl := &x509.Certificate{
		SerialNumber: big.NewInt(999),
		Subject:      pkix.Name{CommonName: "no-digsig-ku-partner"},
		NotBefore:    now.Add(-24 * time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	kuDER, _ := x509.CreateCertificate(rand.Reader, kuTpl, kuTpl, &priv.PublicKey, priv)
	kuCert, _ := x509.ParseCertificate(kuDER)
	_ = pem.Block{Type: "CERTIFICATE", Bytes: kuDER}
	sigKU, err := SignDetachedCMS(part1, kuCert, priv, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	vrKU := VerifyDetachedCMS(sigKU, part1, kuCert)
	if !vrKU.Verified || !vrKU.TrustedByPartner || len(vrKU.Warnings) == 0 {
		t.Fatalf("expected verified with KeyUsage warning, got %+v", vrKU)
	}
}

func TestInnerContentTransferEncodingBase64AndQP(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("st-cte", 365)
	partner, _ := certs.GenerateRSACertPair("prt-cte", 365)

	rawEDI := []byte("ISA*00*          *00*          *ZZ*ACME=TEST      *ZZ*HOOK           *261209*1200*U*00501*000000001*0*P*>~\r\n" +
		"GS*PO*ACME=TEST*HOOK*20261209*1200*1*X*005010~\r\n" +
		"ST*850*0001~\r\nBEG*00*NE*PO=CTE=1**20261209~\r\nSE*3*0001~\r\nGE*1*1~\r\nIEA*1*000000001~\r\n")

	for _, cte := range []string{"base64", "quoted-printable"} {
		t.Run(cte, func(t *testing.T) {
			var encodedBody []byte
			if cte == "base64" {
				encodedBody = []byte(wrapBase6476(rawEDI))
			} else {
				var qbuf bytes.Buffer
				qw := quotedprintable.NewWriter(&qbuf)
				_, _ = qw.Write(rawEDI)
				_ = qw.Close()
				encodedBody = qbuf.Bytes()
			}
			var part1 bytes.Buffer
			part1.WriteString("Content-Type: application/edi-x12; name=\"po.edi\"\r\n")
			part1.WriteString("Content-Transfer-Encoding: " + cte + "\r\n")
			part1.WriteString("Content-Disposition: attachment; filename=\"po.edi\"\r\n\r\n")
			part1.Write(encodedBody)

			wantMIC, err := ComputeMIC(part1.Bytes(), "sha-256")
			if err != nil {
				t.Fatal(err)
			}
			sigDER, err := SignDetachedCMS(part1.Bytes(), partner.Cert, partner.Key, "sha-256")
			if err != nil {
				t.Fatal(err)
			}
			b := "cte_boundary_1"
			var signed bytes.Buffer
			signed.WriteString("--" + b + "\r\n")
			signed.Write(part1.Bytes())
			signed.WriteString("\r\n--" + b + "\r\n")
			signed.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
			signed.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
			signed.WriteString(wrapBase6476(sigDER))
			signed.WriteString("--" + b + "--\r\n")

			hdrs := make(http.Header)
			hdrs.Set("AS2-From", "PRT-CTE")
			hdrs.Set("AS2-To", "ST-CTE")
			hdrs.Set("Message-ID", "<cte-"+cte+"@example.com>")
			hdrs.Set("Content-Type", `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="`+b+`"`)
			hdrs.Set("Disposition-Notification-To", "PRT-CTE")

			res, err := ProcessInbound(InboundRequest{
				Headers:       hdrs,
				RawBody:       signed.Bytes(),
				StationCert:   station.Cert,
				StationKey:    station.Key,
				PartnerCert:   partner.Cert,
				ExpectedAS2To: "ST-CTE",
			})
			if err != nil {
				t.Fatalf("ProcessInbound(%s): %v", cte, err)
			}
			if res.Disposition != "processed" {
				t.Fatalf("disposition=%q error=%q", res.Disposition, res.Error)
			}
			if res.DualMIC.RawMIC != wantMIC {
				t.Fatalf("MIC mismatch: got %q want %q", res.DualMIC.RawMIC, wantMIC)
			}
			if !bytes.Equal(res.DecryptedPayload, rawEDI) {
				t.Fatalf("DecryptedPayload mismatch:\ngot:  %q\nwant: %q", res.DecryptedPayload, rawEDI)
			}
		})
	}
}

func TestRFC4130MICForEncryptedAndCompressedUnsigned(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("st-mic", 365)

	// 1. Encrypted + Unsigned
	hdrsEnc, bodyEnc, outMICEnc, err := BuildOutbound(OutboundOptions{
		AS2From:          "PRT",
		AS2To:            "ST-MIC",
		Payload:          []byte(sampleX12850),
		Sign:             false,
		Encrypt:          true,
		CipherAlg:        CipherAES256CBC,
		PartnerCert:      station.Cert,
		RequestSignedMDN: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if rawPayloadOnlyMIC, _ := ComputeMIC([]byte(sampleX12850), "sha-256"); rawPayloadOnlyMIC == outMICEnc {
		t.Fatalf("expected encrypted-unsigned outbound MIC to include inner MIME headers, not body-only")
	}
	resEnc, err := ProcessInbound(InboundRequest{
		Headers:     hdrsEnc,
		RawBody:     bodyEnc,
		StationCert: station.Cert,
		StationKey:  station.Key,
	})
	if err != nil || resEnc.DualMIC.RawMIC != outMICEnc {
		t.Fatalf("encrypted-unsigned inbound MIC mismatch: got=%q want=%q err=%v", resEnc.DualMIC.RawMIC, outMICEnc, err)
	}

	// 2. Compressed + Unsigned (RFC 5402)
	hdrsCmp, bodyCmp, outMICCmp, err := BuildOutbound(OutboundOptions{
		AS2From:  "PRT",
		AS2To:    "ST-MIC",
		Payload:  []byte(sampleX12850),
		Sign:     false,
		Encrypt:  false,
		Compress: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	resCmp, err := ProcessInbound(InboundRequest{
		Headers: hdrsCmp,
		RawBody: bodyCmp,
	})
	if err != nil || resCmp.DualMIC.RawMIC != outMICCmp {
		t.Fatalf("compressed-unsigned inbound MIC mismatch: got=%q want=%q err=%v", resCmp.DualMIC.RawMIC, outMICCmp, err)
	}
}

func TestAS2NameQuotingCriticalDNOAndNegativeMDNs(t *testing.T) {
	if got := QuoteAS2Name(`WALMART US`); got != `"WALMART US"` {
		t.Fatalf("QuoteAS2Name=%q", got)
	}
	if got := UnquoteAS2Name(`"WALMART \"US\""`); got != `WALMART "US"` {
		t.Fatalf("UnquoteAS2Name=%q", got)
	}
	if !MICsEqual("n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=, sha-256", "n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=,SHA256") {
		t.Fatalf("expected MICsEqual to match formatting aliases")
	}

	station, _ := certs.GenerateRSACertPair("st-neg", 365)
	wrongStation, _ := certs.GenerateRSACertPair("wrong-st", 365)
	partner, _ := certs.GenerateRSACertPair("prt-neg", 365)

	// 1. Decryption failed -> negative MDN (processed/Error: decryption-failed), no MIC.
	hdrsBadEnc, bodyBadEnc, _, _ := BuildOutbound(OutboundOptions{
		AS2From:     "PRT NEG",
		AS2To:       "ST-NEG",
		Payload:     []byte(sampleX12850),
		Sign:        true,
		Encrypt:     true,
		SenderCert:  partner.Cert,
		SenderKey:   partner.Key,
		PartnerCert: wrongStation.Cert,
	})
	resBadEnc, err := ProcessInbound(InboundRequest{
		Headers:     hdrsBadEnc,
		RawBody:     bodyBadEnc,
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil {
		t.Fatalf("expected negative MDN instead of error, got err=%v", err)
	}
	if resBadEnc.Disposition != "processed/Error: decryption-failed" || !IsErrorDisposition(resBadEnc.Disposition) {
		t.Fatalf("unexpected disposition %q", resBadEnc.Disposition)
	}
	if len(resBadEnc.MDNBody) == 0 || bytes.Contains(resBadEnc.MDNBody, []byte("Received-Content-MIC:")) {
		t.Fatalf("expected signed negative MDN without Received-Content-MIC")
	}

	// 2. Unsupported required signed-receipt-micalg -> failed/Failure: unsupported-MIC-algorithms
	hdrsReqAlg := make(http.Header)
	hdrsReqAlg.Set("AS2-From", `"PRT NEG"`)
	hdrsReqAlg.Set("AS2-To", "ST-NEG")
	hdrsReqAlg.Set("Message-ID", "<req-bad-alg@example.com>")
	hdrsReqAlg.Set("Disposition-Notification-To", `"PRT NEG"`)
	hdrsReqAlg.Set("Disposition-Notification-Options", "signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=required, md2")
	resReqAlg, err := ProcessInbound(InboundRequest{
		Headers:     hdrsReqAlg,
		RawBody:     []byte("ISA*00~"),
		StationCert: station.Cert,
		StationKey:  station.Key,
	})
	if err != nil || resReqAlg.Disposition != "failed/Failure: unsupported-MIC-algorithms" {
		t.Fatalf("expected unsupported-MIC-algorithms, got disp=%q err=%v", resReqAlg.Disposition, err)
	}
}

func TestHighCompressionRatioX12AllowedWhileHugeBombRejected(t *testing.T) {
	// 5 MiB repetitive X12 856 payload compresses > 40x to < 100 KiB.
	row := "HL*1**S~\r\nLIN**UP*012345678905~\r\nSN1**10*CA~\r\nMAN*GM*001007874200000001~\r\n"
	largeRepetitive := bytes.Repeat([]byte(row), 65000) // ~5.1 MiB
	der, err := CompressCMS(largeRepetitive)
	if err != nil {
		t.Fatal(err)
	}
	// Default policy (maxRatio=0) on a 10 MiB Starter cap must allow this 50x+ legitimate EDI payload.
	out, stats, err := DecompressCMS(der, 0, 10<<20)
	if err != nil {
		t.Fatalf("expected legitimate 5 MiB repetitive X12 (compressed=%d) to succeed, got %v", stats.CompressedBytes, err)
	}
	if len(out) != len(largeRepetitive) {
		t.Fatalf("len mismatch %d != %d", len(out), len(largeRepetitive))
	}

	// Still abort cleanly when inflated payload exceeds maxBytes.
	if _, _, err := DecompressCMS(der, 0, 1<<20); !errors.Is(err, ErrCompressionBomb) {
		t.Fatalf("expected ErrCompressionBomb when exceeding maxBytes=1MiB, got %v", err)
	}
}

func TestMIMEBoundaryTransportPaddingPrefixAndOpaqueSignedData(t *testing.T) {
	// Transport padding + preamble boundary prefix + header-less part + EOF close boundary.
	ct := `multipart/signed; protocol="application/pkcs7-signature"; boundary="abc"`
	raw := "This preamble has --abc_not_a_boundary\r\n" +
		"--abc   \t\r\n" +
		"Content-Type: text/plain\r\n\r\n" +
		"hello" +
		"\r\n--abc \t\r\n" +
		"\r\n" +
		base64.StdEncoding.EncodeToString([]byte{0x30, 0x00}) +
		"\r\n--abc--  "
	_, _, parts, _, err := ExtractMultipartParts(ct, []byte(raw))
	if err != nil || len(parts) != 2 {
		t.Fatalf("ExtractMultipartParts failed: parts=%d err=%v", len(parts), err)
	}
	hdr, body, _, err := SplitRawMIMEEntity(parts[1])
	if err != nil || len(hdr) != 0 {
		t.Fatalf("expected header-less part SplitRawMIMEEntity success, hdr=%q body=%q err=%v", hdr, body, err)
	}

	// Opaque application/pkcs7-mime; smime-type=signed-data
	partner, _ := certs.GenerateRSACertPair("opaque-partner", 365)
	station, _ := certs.GenerateRSACertPair("opaque-station", 365)
	sd, err := pkcs7.NewSignedData([]byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850))
	if err != nil {
		t.Fatal(err)
	}
	if err := sd.AddSigner(partner.Cert, partner.Key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	opaqueDER, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	hdrs := make(http.Header)
	hdrs.Set("AS2-From", "OPAQUE-PRT")
	hdrs.Set("AS2-To", "OPAQUE-ST")
	hdrs.Set("Message-ID", "<opaque-1@example.com>")
	hdrs.Set("Content-Type", `application/pkcs7-mime; smime-type=signed-data; name="smime.p7m"`)
	hdrs.Set("Disposition-Notification-To", "OPAQUE-PRT")
	res, err := ProcessInbound(InboundRequest{
		Headers:     hdrs,
		RawBody:     opaqueDER,
		StationCert: station.Cert,
		StationKey:  station.Key,
		PartnerCert: partner.Cert,
	})
	if err != nil || res.Disposition != "processed" || !res.Signed || !res.SignatureVerify.TrustedByPartner {
		t.Fatalf("opaque signed-data failed: res=%+v err=%v", res, err)
	}
	if !strings.Contains(string(res.DecryptedPayload), "PO-2026-8841") {
		t.Fatalf("unexpected opaque payload: %q", string(res.DecryptedPayload))
	}
}

func TestHelpersAndSendOutboundBranches(t *testing.T) {
	// 1. Header sanitization, MIC header parsing, and DNO micAlg helper.
	if got := QuoteAS2Name("BAD\r\n\x00 NAME"); got != `"BAD NAME"` {
		t.Fatalf("QuoteAS2Name=%q want %q", got, `"BAD NAME"`)
	}
	if _, _, ok := ParseMICHeader(""); ok {
		t.Fatal("expected ok=false on empty MIC header")
	}
	if _, _, ok := ParseMICHeader("onlydigest"); ok {
		t.Fatal("expected ok=false for MIC missing comma")
	}
	if _, _, ok := ParseMICHeader("YWJj, md2"); ok {
		t.Fatal("expected ok=false for unsupported MIC alg")
	}
	if MICsEqual("YWJj, sha-256", "eHl6, sha-256") || !MICsEqual("YWJj, sha256", "YWJj, sha-256") {
		t.Fatal("unexpected MICsEqual result")
	}
	if parseMicAlgFromOptions("") != "sha-256" || parseMicAlgFromOptions("signed-receipt-micalg=optional, sha1") != "sha-1" {
		t.Fatal("unexpected parseMicAlgFromOptions result")
	}

	// 2. berToDER edge cases: multi-byte high tag, truncated length, max depth.
	if _, err := berToDER([]byte{0x1f, 0x81}); err == nil {
		t.Fatal("expected error on truncated high-tag BER")
	}
	if _, _, _, _, tagNum, err := parseBERTag([]byte{0x1f, 0x81, 0x05}); err != nil || tagNum != 0x85 {
		t.Fatalf("valid multi-byte tag failed: tagNum=%d err=%v", tagNum, err)
	}
	if _, err := berToDER([]byte{0x30, 0x81}); err == nil {
		t.Fatal("expected error on truncated long-form length")
	}
	var deep []byte
	deep = []byte{0x04, 0x00}
	for i := 0; i < maxBERDepth+2; i++ {
		deep = append([]byte{0x30, 0x80}, append(deep, 0x00, 0x00)...)
	}
	if _, err := berToDER(deep); err == nil {
		t.Fatal("expected max BER depth error")
	}

	// 3. SendOutbound response & error matrix.
	station, _ := certs.GenerateRSACertPair("send-station", 30)
	sender, _ := certs.GenerateRSACertPair("send-sender", 30)

	var handler func(w http.ResponseWriter, r *http.Request)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler(w, r) }))
	defer srv.Close()

	send := func(asyncURL string, signedMDN bool) (*OutboundResult, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return SendOutbound(ctx, srv.Client(), OutboundOptions{
			TargetURL:        srv.URL,
			AS2From:          "SND",
			AS2To:            "STN",
			Payload:          []byte(sampleX12850),
			Sign:             true,
			Encrypt:          true,
			RequestSignedMDN: signedMDN,
			AsyncMDNURL:      asyncURL,
			SenderCert:       sender.Cert,
			SenderKey:        sender.Key,
			PartnerCert:      station.Cert,
		})
	}

	// HTTP 500
	handler = func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "err", http.StatusInternalServerError)
	}
	if res, err := send("", true); err != nil || res.Delivered || res.HTTPStatus != 500 {
		t.Fatalf("500 branch: res=%+v err=%v", res, err)
	}

	// Async 202 and Async 200 empty body
	handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusAccepted) }
	if res, err := send("https://cb.example/mdn", true); err != nil || !res.AsyncMDN {
		t.Fatalf("async 202 branch: res=%+v err=%v", res, err)
	}
	handler = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }
	if res, err := send("https://cb.example/mdn", true); err != nil || !res.AsyncMDN {
		t.Fatalf("async 200 empty branch: res=%+v err=%v", res, err)
	}

	// Sync 200 empty body (when MDN requested vs not requested)
	if res, err := send("", true); err != nil || res.Delivered {
		t.Fatalf("expected failure on empty body when signed MDN requested: %+v", res)
	}
	if res, err := send("", false); err != nil || !res.Delivered {
		t.Fatalf("expected delivery on empty body when unsigned/optional MDN: %+v err=%v", res, err)
	}

	// Sync MDN negative disposition, wrong Message-ID, missing sig, wrong MIC
	buildReplyMDN := func(origID, disp, mic string, sign bool) (string, []byte) {
		ct, b, _ := BuildMDN(MDNOptions{
			AS2From: "STN", AS2To: "SND", OriginalMessageID: origID,
			Disposition: disp, ReceivedContentMIC: mic, Sign: sign, Cert: station.Cert, PrivateKey: station.Key,
		})
		return ct, b
	}
	handler = func(w http.ResponseWriter, r *http.Request) {
		ct, b := buildReplyMDN(r.Header.Get("Message-ID"), "processed/Error: decryption-failed", "", true)
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(b)
	}
	if res, err := send("", true); err != nil || res.Delivered || !strings.Contains(res.FailureReason, "negative MDN") {
		t.Fatalf("negative MDN branch: res=%+v err=%v", res, err)
	}
	handler = func(w http.ResponseWriter, r *http.Request) {
		ct, b := buildReplyMDN("<wrong-id@example>", "processed", "abc=, sha-256", true)
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(b)
	}
	if res, err := send("", true); err != nil || res.Delivered || !strings.Contains(res.FailureReason, "Original-Message-ID") {
		t.Fatalf("wrong Message-ID branch: res=%+v err=%v", res, err)
	}
	handler = func(w http.ResponseWriter, r *http.Request) {
		ct, b := buildReplyMDN(r.Header.Get("Message-ID"), "processed", "abc=, sha-256", false)
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(b)
	}
	if res, err := send("", true); err != nil || res.Delivered || !strings.Contains(res.FailureReason, "signature missing") {
		t.Fatalf("unsigned MDN rejection branch: res=%+v err=%v", res, err)
	}
	handler = func(w http.ResponseWriter, r *http.Request) {
		ct, b := buildReplyMDN(r.Header.Get("Message-ID"), "processed", "wrong=, sha-256", true)
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(b)
	}
	if res, err := send("", true); err != nil || res.Delivered || !strings.Contains(res.FailureReason, "Received-Content-MIC") {
		t.Fatalf("wrong MIC branch: res=%+v err=%v", res, err)
	}

	// 4. ProcessInbound policy, header, and error branches.
	if _, err := ProcessInbound(InboundRequest{Headers: make(http.Header)}); err == nil {
		t.Fatal("expected error for missing AS2 headers")
	}
	plainHdrs := make(http.Header)
	plainHdrs.Set("AS2-From", "SND")
	plainHdrs.Set("AS2-To", "WRONG-TO")
	plainHdrs.Set("Message-ID", "<p1@example>")
	plainHdrs.Set("Disposition-Notification-To", "SND")
	if res, err := ProcessInbound(InboundRequest{Headers: plainHdrs, ExpectedAS2To: "RIGHT-TO", StationCert: station.Cert, StationKey: station.Key}); err != nil || res.Disposition != "processed/Error: authentication-failed" {
		t.Fatalf("ExpectedAS2To mismatch: res=%+v err=%v", res, err)
	}
	plainHdrs.Set("AS2-To", "RIGHT-TO")
	plainHdrs.Set("Content-Type", "application/edi-x12")
	if res, err := ProcessInbound(InboundRequest{Headers: plainHdrs, RawBody: []byte(sampleX12850), ExpectedAS2To: "RIGHT-TO", RequireEncrypted: true}); err != nil || res.Disposition != "processed/Error: insufficient-message-security" {
		t.Fatalf("RequireEncrypted policy check: res=%+v err=%v", res, err)
	}
	if res, err := ProcessInbound(InboundRequest{Headers: plainHdrs, RawBody: []byte(sampleX12850), ExpectedAS2To: "RIGHT-TO", RequireSigned: true}); err != nil || res.Disposition != "processed/Error: insufficient-message-security" {
		t.Fatalf("RequireSigned policy check: res=%+v err=%v", res, err)
	}
	plainHdrs.Set("Content-Transfer-Encoding", "base64")
	if res, err := ProcessInbound(InboundRequest{Headers: plainHdrs, RawBody: []byte("!!!invalid-base64!!!"), LoopbackMode: true}); err != nil || !strings.Contains(res.Disposition, "unexpected-processing-error") {
		t.Fatalf("bad inner CTE branch: res=%+v err=%v", res, err)
	}

	// 5. Miscellaneous helper coverage: IsCompressedCMS, IsEnvelopedCMS, VerifyOpaqueCMS, ComputeMIC, IsErrorDisposition.
	if IsCompressedCMS([]byte{0x01}) || IsEnvelopedCMS([]byte{0x01}) || !IsErrorDisposition("") {
		t.Fatal("unexpected CMS/disposition predicate result")
	}
	if _, vr := VerifyOpaqueCMS([]byte{0x01, 0x02}, station.Cert); vr.Verified {
		t.Fatal("expected VerifyOpaqueCMS failure on bad DER")
	}
	if _, err := ComputeMIC([]byte("abc"), "sha-384"); err != nil {
		t.Fatal(err)
	}
	if _, err := ComputeMIC([]byte("abc"), "md5"); err == nil {
		t.Fatal("expected unsupported MIC algorithm error")
	}
	if _, _, err := DecompressCMS([]byte{0x01}, 0, 0); err == nil {
		t.Fatal("expected DecompressCMS error on invalid BER")
	}
}

func TestExpiredAndNotYetValidPartnerCertsRejectedEvenWithSigningTime(t *testing.T) {
	now := time.Now().UTC()
	part1 := []byte("Content-Type: application/edi-x12\r\n\r\nISA*00*~")

	makeSelfSigned := func(cn string, nb, na time.Time) (*x509.Certificate, *rsa.PrivateKey) {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(42),
			Subject:               pkix.Name{CommonName: cn},
			NotBefore:             nb,
			NotAfter:              na,
			KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			BasicConstraintsValid: true,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, priv
	}

	signWithCustomSigningTime := func(cert *x509.Certificate, priv *rsa.PrivateKey, sigTime time.Time) []byte {
		sd, err := pkcs7.NewSignedData(part1)
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		// Embed an attacker-chosen SigningTime inside the cert's validity window.
		cfg := pkcs7.SignerInfoConfig{
			ExtraSignedAttributes: []pkcs7.Attribute{
				{
					Type:  pkcs7.OIDAttributeSigningTime,
					Value: sigTime.UTC(),
				},
			},
		}
		if err := sd.AddSigner(cert, priv, cfg); err != nil {
			t.Fatal(err)
		}
		sd.Detach()
		der, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return der
	}

	// Expired cert with backdated SigningTime inside [NotBefore, NotAfter] MUST fail.
	expCert, expKey := makeSelfSigned("expired.example", now.Add(-48*time.Hour), now.Add(-24*time.Hour))
	expSig := signWithCustomSigningTime(expCert, expKey, now.Add(-36*time.Hour))
	if vr := VerifyDetachedCMS(expSig, part1, expCert); vr.Verified || vr.TrustedByPartner {
		t.Fatalf("expected expired partner cert with backdated SigningTime to be rejected, got %+v", vr)
	}
	if vr := VerifyDetachedCMS(expSig, part1, nil); vr.Verified {
		t.Fatalf("expected expired cert in loopback mode to be rejected, got %+v", vr)
	}

	// Not-yet-valid cert with future SigningTime inside [NotBefore, NotAfter] MUST fail.
	futCert, futKey := makeSelfSigned("future.example", now.Add(24*time.Hour), now.Add(48*time.Hour))
	futSig := signWithCustomSigningTime(futCert, futKey, now.Add(36*time.Hour))
	if vr := VerifyDetachedCMS(futSig, part1, futCert); vr.Verified || vr.TrustedByPartner {
		t.Fatalf("expected not-yet-valid partner cert to be rejected, got %+v", vr)
	}
}

func TestOutboundHeaderAndMIMEInjectionPrevention(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("st-hdr", 365)
	partner, _ := certs.GenerateRSACertPair("prt-hdr", 365)

	base := OutboundOptions{
		AS2From:     "SND",
		AS2To:       "RCV",
		Payload:     []byte("ISA*00~"),
		Sign:        true,
		Encrypt:     false,
		SenderCert:  partner.Cert,
		SenderKey:   partner.Key,
		PartnerCert: station.Cert,
	}

	// Control characters / invalid Content-Type / bad Message-ID must be rejected.
	for _, mut := range []struct {
		name string
		fn   func(o *OutboundOptions)
	}{
		{"ct_crlf", func(o *OutboundOptions) { o.PayloadContentType = "application/edi-x12\r\nX-Inject: 1" }},
		{"ct_nul", func(o *OutboundOptions) { o.PayloadContentType = "application/edi-x12\x00" }},
		{"ct_invalid", func(o *OutboundOptions) { o.PayloadContentType = "not a media type;;;" }},
		{"fn_crlf", func(o *OutboundOptions) { o.PayloadFilename = "po.edi\r\nX-Inject: 1" }},
		{"fn_lf", func(o *OutboundOptions) { o.PayloadFilename = "po.edi\nX-Inject: 1" }},
		{"fn_nul", func(o *OutboundOptions) { o.PayloadFilename = "po.edi\x00.exe" }},
		{"msgid_crlf", func(o *OutboundOptions) { o.MessageID = "<id@ex>\r\nEvil: 1" }},
	} {
		opts := base
		mut.fn(&opts)
		if _, _, _, err := BuildOutbound(opts); err == nil {
			t.Fatalf("%s: expected BuildOutbound error", mut.name)
		}
	}

	// Quotes in PayloadFilename are backslash-escaped inside MIME header params.
	qOpts := base
	qOpts.Sign = false
	qOpts.Encrypt = true
	qOpts.PayloadFilename = `po"850\test.edi`
	_, body, _, err := BuildOutbound(qOpts)
	if err != nil {
		t.Fatalf("BuildOutbound escaped quotes: %v", err)
	}
	plain, _, err := DecryptCMS(body, station.Cert, station.Key)
	if err != nil {
		t.Fatalf("DecryptCMS: %v", err)
	}
	if !bytes.Contains(plain, []byte(`filename="po\"850\\test.edi"`)) {
		t.Fatalf("expected escaped filename in inner MIME, got:\n%s", string(plain))
	}

	// BuildMDN sanitizes CRLF/NUL in OriginalMessageID, Disposition, ReportingUA, ReceivedContentMIC.
	_, mdnBody, err := BuildMDN(MDNOptions{
		AS2From:            "STN",
		AS2To:              "SND",
		OriginalMessageID:  "<id@ex>\r\nX-Smuggled: bad",
		Disposition:        "processed\r\nX-Evil: 2",
		ReportingUA:        "ua\nEvil: 3",
		ReceivedContentMIC: "abc=, sha-256\x00\r\nX-MIC: 4",
	})
	if err != nil {
		t.Fatalf("BuildMDN: %v", err)
	}
	if bytes.Contains(mdnBody, []byte("\nX-Smuggled:")) || bytes.Contains(mdnBody, []byte("\nX-Evil:")) || bytes.Contains(mdnBody, []byte("\nEvil:")) || bytes.Contains(mdnBody, []byte("\nX-MIC:")) || bytes.ContainsRune(mdnBody, 0) {
		t.Fatalf("BuildMDN failed to sanitize header injection:\n%s", string(mdnBody))
	}
}

func TestSendOutboundRefusesRedirects(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("st-redir", 365)
	partner, _ := certs.GenerateRSACertPair("prt-redir", 365)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/secret" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("TOP_SECRET_INTERNAL_DATA"))
			return
		}
		http.Redirect(w, r, "/secret", http.StatusFound)
	}))
	defer srv.Close()

	for _, cli := range []*http.Client{nil, {}} {
		res, err := SendOutbound(context.Background(), cli, OutboundOptions{
			TargetURL:        srv.URL + "/as2",
			AS2From:          "PRT",
			AS2To:            "STN",
			Payload:          []byte("ISA*00~"),
			Sign:             true,
			Encrypt:          true,
			RequestSignedMDN: true,
			SenderCert:       partner.Cert,
			SenderKey:        partner.Key,
			PartnerCert:      station.Cert,
		})
		if err != nil {
			t.Fatalf("SendOutbound unexpected error: %v", err)
		}
		if res.Delivered || res.HTTPStatus != http.StatusFound || bytes.Contains(res.RawMDNBody, []byte("TOP_SECRET_INTERNAL_DATA")) {
			t.Fatalf("SendOutbound followed redirect unexpectedly: %+v", res)
		}
	}
}
