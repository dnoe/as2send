package as2

import (
	"bytes"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func TestNIT765And766Coverage(t *testing.T) {
	if got := UnquoteAS2Name("  ACME  "); got != "ACME" {
		t.Fatalf("got %q", got)
	}
	if got := UnquoteAS2Name(`"   "`); got != "" {
		t.Fatalf("got %q", got)
	}
	hdrs, _, _, err := BuildOutbound(OutboundOptions{
		AS2From: "S", AS2To: "R", Payload: []byte("ISA*x~\r\n"), SuppressMDN: true,
	})
	if err != nil || hdrs.Get("Disposition-Notification-To") != "" {
		t.Fatalf("SuppressMDN failed: err=%v dnt=%q", err, hdrs.Get("Disposition-Notification-To"))
	}
	var buf bytes.Buffer
	for i := 0; i < 66; i++ {
		buf.WriteString("--b\r\nContent-Type: text/plain\r\n\r\nx\r\n")
	}
	buf.WriteString("--b--\r\n")
	if _, _, _, _, err := ExtractMultipartParts(`multipart/report; boundary="b"`, buf.Bytes()); err == nil {
		t.Fatal("expected maxMultipartParts error")
	}
	noMDN := []byte("--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n")
	if _, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="b"`, noMDN, nil); err == nil {
		t.Fatal("expected missing MDN part error")
	}
	noDisp := []byte("--b\r\nContent-Type: message/disposition-notification\r\n\r\nOriginal-Message-ID: <1@x>\r\n\r\n--b--\r\n")
	if _, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="b"`, noDisp, nil); err == nil {
		t.Fatal("expected missing Disposition error")
	}
	if _, err := ParseMDN(`multipart/report; report-type=delivery-status; boundary="b"`, noDisp, nil); err == nil {
		t.Fatal("expected unexpected report-type error")
	}
	p1, err := certs.GenerateRSACertPair("p1.test", 30)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := certs.GenerateRSACertPair("p2.test", 30)
	if err != nil {
		t.Fatal(err)
	}
	mdnCT, mdnBody, err := BuildMDN(MDNOptions{
		AS2From: "S", AS2To: "R", OriginalMessageID: "<1@x>",
		Disposition: "automatic-action/MDN-sent-automatically; processed",
		Sign:        true, MicAlg: "sha-256", Cert: p2.Cert, PrivateKey: p2.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseMDNWithCerts(mdnCT, mdnBody, []*x509.Certificate{p1.Cert, p2.Cert})
	if err != nil || !parsed.VerifyResult.TrustedByPartner {
		t.Fatalf("ParseMDNWithCerts failed: err=%v trusted=%v", err, parsed.VerifyResult.TrustedByPartner)
	}
	if _, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="b"`, []byte("--b\r\nnot-headers\r\n--b--\r\n"), nil); err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("expected malformed subpart error, got %v", err)
	}
}
