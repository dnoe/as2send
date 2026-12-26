package as2

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func TestNITDSD_SendOutboundRequiresTrustedMDNSigner(t *testing.T) {
	sender, err := certs.GenerateRSACertPair("dsd-sender", 30)
	if err != nil {
		t.Fatal(err)
	}
	partnerSecondary, err := certs.GenerateRSACertPair("dsd-partner-secondary", 30)
	if err != nil {
		t.Fatal(err)
	}
	attacker, err := certs.GenerateRSACertPair("dsd-attacker", 30)
	if err != nil {
		t.Fatal(err)
	}

	var mdnSigner *certs.CertPair
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Compute MIC matching plain unencrypted/unsigned payload.
		mic, err := ComputeMIC([]byte("ISA*00*test~"), "sha-256")
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		ct, body, err := BuildMDN(MDNOptions{
			AS2From:            "PARTNER",
			AS2To:              "SENDER",
			OriginalMessageID:  r.Header.Get("Message-ID"),
			Disposition:        "processed",
			ReceivedContentMIC: mic,
			Sign:               true,
			MicAlg:             "sha-256",
			Cert:               mdnSigner.Cert,
			PrivateKey:         mdnSigner.Key,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	// 1. Neither PartnerCert nor PartnerSecondaryCert configured with RequestSignedMDN=true must fail closed.
	mdnSigner = attacker
	if res, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:        srv.URL,
		AS2From:          "SENDER",
		AS2To:            "PARTNER",
		Payload:          []byte("ISA*00*test~"),
		Sign:             false,
		Encrypt:          false,
		RequestSignedMDN: true,
		SenderCert:       sender.Cert,
		SenderKey:        sender.Key,
	}); err == nil {
		t.Fatalf("expected error when RequestSignedMDN=true with no partner certs, got res=%+v", res)
	}

	// 2. PartnerCert == nil, PartnerSecondaryCert != nil: attacker-signed forged MDN must be rejected!
	mdnSigner = attacker
	res, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:            srv.URL,
		AS2From:              "SENDER",
		AS2To:                "PARTNER",
		Payload:              []byte("ISA*00*test~"),
		Sign:                 false,
		Encrypt:              false,
		RequestSignedMDN:     true,
		SenderCert:           sender.Cert,
		SenderKey:            sender.Key,
		PartnerSecondaryCert: partnerSecondary.Cert,
	})
	if err != nil {
		t.Fatalf("unexpected transport/parse error: %v", err)
	}
	if res.Delivered {
		t.Fatalf("expected forged attacker MDN to be rejected when PartnerCert==nil & PartnerSecondaryCert!=nil, got Delivered=true")
	}
	if res.MDN == nil || res.MDN.VerifyResult.TrustedByPartner {
		t.Fatalf("expected TrustedByPartner=false for attacker cert, got %+v", res.MDN)
	}

	// 3. PartnerCert == nil, PartnerSecondaryCert != nil: MDN signed by PartnerSecondaryCert succeeds.
	mdnSigner = partnerSecondary
	resOK, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:            srv.URL,
		AS2From:              "SENDER",
		AS2To:                "PARTNER",
		Payload:              []byte("ISA*00*test~"),
		Sign:                 false,
		Encrypt:              false,
		RequestSignedMDN:     true,
		SenderCert:           sender.Cert,
		SenderKey:            sender.Key,
		PartnerSecondaryCert: partnerSecondary.Cert,
	})
	if err != nil || !resOK.Delivered || !resOK.MDN.VerifyResult.TrustedByPartner {
		t.Fatalf("expected PartnerSecondaryCert-signed MDN to succeed, got res=%+v err=%v", resOK, err)
	}

	// 4. Explicit CLI diagnostic opt-in AllowUntrustedMDNSigner accepts self-signed MDN without partner cert.
	mdnSigner = attacker
	resDiag, err := SendOutbound(context.Background(), srv.Client(), OutboundOptions{
		TargetURL:               srv.URL,
		AS2From:                 "SENDER",
		AS2To:                   "PARTNER",
		Payload:                 []byte("ISA*00*test~"),
		Sign:                    false,
		Encrypt:                 false,
		RequestSignedMDN:        true,
		AllowUntrustedMDNSigner: true,
		SenderCert:              sender.Cert,
		SenderKey:               sender.Key,
	})
	if err != nil || !resDiag.Delivered {
		t.Fatalf("expected AllowUntrustedMDNSigner=true diagnostic send to succeed, got res=%+v err=%v", resDiag, err)
	}
}
