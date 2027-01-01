package as2

import (
	"bytes"
	"encoding/asn1"
	"net/http"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func TestP0NITCVD_BERNodeCap(t *testing.T) {
	// Construct an indefinite-length constructed OCTET STRING containing >maxBERNodes empty chunks (0x04 0x00).
	const chunks = maxBERNodes + 100
	buf := make([]byte, 0, 4+chunks*2)
	buf = append(buf, 0x24, 0x80)
	for i := 0; i < chunks; i++ {
		buf = append(buf, 0x04, 0x00)
	}
	buf = append(buf, 0x00, 0x00)

	_, err := berToDER(buf)
	if err == nil || !strings.Contains(err.Error(), "maxBERNodes") {
		t.Fatalf("expected maxBERNodes error, got %v", err)
	}
}

func TestP0NITCVD_TrailingBytesAndSignerCap(t *testing.T) {
	pair, err := certs.GenerateRSACertPair("SIGNER", 30)
	if err != nil {
		t.Fatalf("GenerateRSACertPair: %v", err)
	}
	payload := []byte("ISA*00*          *00*          ~")

	sigDER, err := SignDetachedCMS(payload, pair.Cert, pair.Key, "sha-256")
	if err != nil {
		t.Fatalf("SignDetachedCMS: %v", err)
	}
	withTrailing := append(append([]byte(nil), sigDER...), 0x00, 0x01, 0x02)
	vr := VerifyDetachedCMSWithCerts(withTrailing, payload, nil)
	if vr.Verified {
		t.Fatalf("expected trailing bytes after CMS SignedData to fail verification")
	}

	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(sigDER, &ci); err != nil {
		t.Fatalf("unmarshal ci: %v", err)
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		t.Fatalf("unmarshal sd: %v", err)
	}
	for len(sd.SignerInfos) <= maxCMSSignerInfos {
		sd.SignerInfos = append(sd.SignerInfos, sd.SignerInfos[0])
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatalf("marshal sd: %v", err)
	}
	ci.Content.Bytes = sdDER
	ci.Content.FullBytes = nil
	overDER, err := asn1.Marshal(ci)
	if err != nil {
		t.Fatalf("marshal ci: %v", err)
	}
	vrOver := VerifyDetachedCMSWithCerts(overDER, payload, nil)
	if vrOver.Verified || !strings.Contains(vrOver.Error, "maxCMSSignerInfos") {
		t.Fatalf("expected maxCMSSignerInfos error, got %+v", vrOver)
	}
}

func TestP0NITCVJ_RejectEncryptedMDNPayload(t *testing.T) {
	station, err := certs.GenerateRSACertPair("STATION", 30)
	if err != nil {
		t.Fatalf("GenerateRSACertPair station: %v", err)
	}
	partner, err := certs.GenerateRSACertPair("PARTNER", 30)
	if err != nil {
		t.Fatalf("GenerateRSACertPair partner: %v", err)
	}

	mdnCT, mdnBody, err := BuildMDN(MDNOptions{
		AS2From:           "STATION",
		AS2To:             "PARTNER",
		OriginalMessageID: "<orig-po-1@partner.example>",
		Disposition:       "automatic-action/MDN-sent-automatically; processed",
		HumanText:         "Processed",
		Sign:              true,
		MicAlg:            "sha-256",
		Cert:              partner.Cert,
		PrivateKey:        partner.Key,
	})
	if err != nil {
		t.Fatalf("BuildMDN: %v", err)
	}
	mimeEntity := bytes.Join([][]byte{
		[]byte("Content-Type: " + mdnCT),
		[]byte(""),
		mdnBody,
	}, []byte("\r\n"))
	envDER, err := EncryptCMS(mimeEntity, station.Cert, "aes256-cbc")
	if err != nil {
		t.Fatalf("EncryptCMS: %v", err)
	}

	hdr := make(http.Header)
	hdr.Set("AS2-From", "PARTNER")
	hdr.Set("AS2-To", "STATION")
	hdr.Set("Message-ID", "<replayed-mdn-1@attacker.example>")
	hdr.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`)
	hdr.Set("Disposition-Notification-To", "edi@partner.example")

	res, err := ProcessInbound(InboundRequest{
		Headers:          hdr,
		RawBody:          envDER,
		StationCert:      station.Cert,
		StationKey:       station.Key,
		PartnerCert:      partner.Cert,
		ExpectedAS2To:    "STATION",
		RequireSigned:    true,
		RequireEncrypted: true,
	})
	if err != nil {
		t.Fatalf("ProcessInbound unexpected error: %v", err)
	}
	if !IsErrorDisposition(res.Disposition) {
		t.Fatalf("expected error disposition for encrypted MDN replay, got %q", res.Disposition)
	}
	if !strings.Contains(strings.ToLower(res.Error), "disposition-notification") {
		t.Fatalf("expected disposition-notification rejection reason, got %q", res.Error)
	}
	if !isDispositionNotificationPayload("message/disposition-notification") {
		t.Fatalf("expected message/disposition-notification detected")
	}
	if isDispositionNotificationPayload(";;;bad") {
		t.Fatalf("expected invalid Content-Type not matched")
	}

	// Cover decodeBase64Fast branches (whitespace, unpadded raw, invalid).
	if dec, err := decodeBase64Fast([]byte("SGVs bG8=\r\n")); err != nil || string(dec) != "Hello" {
		t.Fatalf("decodeBase64Fast whitespace = (%q, %v)", dec, err)
	}
	if dec, err := decodeBase64Fast([]byte("SGVsbG8")); err != nil || string(dec) != "Hello" {
		t.Fatalf("decodeBase64Fast raw = (%q, %v)", dec, err)
	}
	if _, err := decodeBase64Fast([]byte("!!!not-base64!!!")); err == nil {
		t.Fatalf("expected invalid base64 error")
	}
	if _, err := decodeBase64Fast([]byte("a b !!!")); err == nil {
		t.Fatalf("expected invalid spaced base64 error")
	}

	// Cover DecompressCMS trailing bytes.
	comp, err := CompressCMS([]byte("hello world"))
	if err != nil {
		t.Fatalf("CompressCMS: %v", err)
	}
	if _, _, err := DecompressCMS(append(comp, 0x00), 0, 0); err == nil {
		t.Fatalf("expected trailing bytes error in DecompressCMS")
	}

	// Cover maxCMSCertificates & extractOctetString trailing bytes.
	var manyCerts []byte
	for i := 0; i <= maxCMSCertificates; i++ {
		manyCerts = append(manyCerts, station.Cert.Raw...)
	}
	if _, err := parseEmbeddedCMSCerts(manyCerts); err == nil {
		t.Fatalf("expected maxCMSCertificates error")
	}
	if _, err := extractOctetString([]byte{0x04, 0x02, 0xaa, 0xbb, 0xcc}); err == nil {
		t.Fatalf("expected trailing bytes error in extractOctetString")
	}
	if _, err := berToDER([]byte{0x04, 0x01, 0xaa, 0x00}); err == nil {
		t.Fatalf("expected trailing bytes error in berToDER")
	}
	// Cover DecryptCMS trailing bytes & invalid ContentInfo.
	if _, _, err := DecryptCMS([]byte{0x30, 0x03, 0x02, 0x01, 0x01, 0x00}, station.Cert, station.Key); err == nil {
		t.Fatalf("expected trailing bytes error in DecryptCMS")
	}
	// Cover ProcessInbound with multipart/report MDN content-type directly.
	rawMR := bytes.Join([][]byte{
		[]byte("Content-Type: multipart/report; report-type=disposition-notification; boundary=\"b1\""),
		[]byte(""),
		[]byte("--b1"),
		[]byte("Content-Type: message/disposition-notification"),
		[]byte(""),
		[]byte("Disposition: automatic-action/MDN-sent-automatically; processed"),
		[]byte("--b1--"),
	}, []byte("\r\n"))
	envMR, err := EncryptCMS(rawMR, station.Cert, "aes256-cbc")
	if err != nil {
		t.Fatalf("EncryptCMS rawMR: %v", err)
	}
	hdrMR := make(http.Header)
	hdrMR.Set("AS2-From", "PARTNER")
	hdrMR.Set("AS2-To", "STATION")
	hdrMR.Set("Message-ID", "<raw-mr@attacker.example>")
	hdrMR.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data`)
	if resMR, err := ProcessInbound(InboundRequest{Headers: hdrMR, RawBody: envMR, StationCert: station.Cert, StationKey: station.Key}); err != nil || !IsErrorDisposition(resMR.Disposition) {
		t.Fatalf("expected unsigned encrypted multipart/report rejected, got res=%+v err=%v", resMR, err)
	}
	// Cover DecryptCMS AuthEnveloped trailing bytes and maxCMSRecipients.
	var envCI cmsContentInfo
	if _, err := asn1.Unmarshal(envMR, &envCI); err != nil {
		t.Fatalf("unmarshal envCI: %v", err)
	}
	envCI.Content.Bytes = append(append([]byte(nil), envCI.Content.Bytes...), 0x00)
	envCI.Content.FullBytes = nil
	badEnv, err := asn1.Marshal(envCI)
	if err != nil {
		t.Fatalf("marshal badEnv: %v", err)
	}
	if _, _, err := DecryptCMS(badEnv, station.Cert, station.Key); err == nil {
		t.Fatalf("expected trailing bytes error in EnvelopedData")
	}
	envGCM, err := EncryptCMS([]byte("gcm payload"), station.Cert, "aes256-gcm")
	if err != nil {
		t.Fatalf("EncryptCMS gcm: %v", err)
	}
	var gcmCI cmsContentInfo
	if _, err := asn1.Unmarshal(envGCM, &gcmCI); err != nil {
		t.Fatalf("unmarshal gcmCI: %v", err)
	}
	gcmCI.Content.Bytes = append(append([]byte(nil), gcmCI.Content.Bytes...), 0x00)
	gcmCI.Content.FullBytes = nil
	badGCM, err := asn1.Marshal(gcmCI)
	if err != nil {
		t.Fatalf("marshal badGCM: %v", err)
	}
	if _, _, err := DecryptCMS(badGCM, station.Cert, station.Key); err == nil {
		t.Fatalf("expected trailing bytes error in AuthEnvelopedData")
	}
	if _, err := berToDER(nil); err == nil {
		t.Fatalf("expected empty BER error")
	}
	if _, err := berToDER([]byte{0x30, 0x80, 0x04, 0x01, 0x00}); err == nil {
		t.Fatalf("expected missing EOC error")
	}
	if _, _, _, _, err := parseBERTagAt([]byte{0x1f, 0x80, 0x01}, 0, 3); err == nil {
		t.Fatalf("expected non-minimal high-tag error")
	}
	if _, _, _, _, err := parseBERTagAt([]byte{0x1f, 0x1e}, 0, 2); err == nil {
		t.Fatalf("expected high-tag < 31 error")
	}
	if _, _, _, _, _, err := parseBERTag(nil); err == nil {
		t.Fatalf("expected empty tag error")
	}
	if _, _, _, _, _, err := parseBERTag([]byte{0x04, 0x01}); err != nil {
		t.Fatalf("unexpected parseBERTag error: %v", err)
	}
	if _, ok := isStrictDER([]byte{0x04, 0x80}); ok {
		t.Fatalf("expected indefinite length rejected by isStrictDER")
	}
	if _, ok := isStrictDER([]byte{0x30, 0x00}); !ok {
		t.Fatalf("expected empty SEQUENCE accepted by isStrictDER")
	}
	if _, ok := isStrictDER([]byte{0x30, 0x02, 0x04, 0x00}); !ok {
		t.Fatalf("expected nested empty OCTET STRING accepted by isStrictDER")
	}
	if _, ok := isStrictDER([]byte{0x1f, 0x1f, 0x00}); !ok {
		t.Fatalf("expected high-tag 31 accepted by isStrictDER")
	}
	if _, ok := isStrictDER([]byte{0x24, 0x00}); ok {
		t.Fatalf("expected constructed OCTET STRING rejected by isStrictDER")
	}
}
