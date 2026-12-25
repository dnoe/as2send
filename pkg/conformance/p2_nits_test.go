package conformance

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
)

func TestVerifyWireMDNRejectsEmptyOriginalMessageID(t *testing.T) {
	mdn := &as2.ParsedMDN{
		Disposition:       "automatic-action/MDN-sent-automatically; processed",
		OriginalMessageID: "",
	}
	err := verifyWireMDN(http.Header{}, mdn, "", "<sent-1@example>", "mic, sha-256", ExpectedOutput{
		MDNSigned: false,
	})
	if err == nil {
		t.Fatal("expected verifyWireMDN to reject empty Original-Message-ID")
	}
}

func TestResolveSameOriginURLAndRedirectRefusal(t *testing.T) {
	got, err := ResolveSameOriginURL("https://as2hook.dev", "/loop/LOOP-123")
	if err != nil || got != "https://as2hook.dev/loop/LOOP-123" {
		t.Fatalf("relative URL: got %q err=%v", got, err)
	}
	got, err = ResolveSameOriginURL("https://as2hook.dev", "https://as2hook.dev/loop/LOOP-123")
	if err != nil || got != "https://as2hook.dev/loop/LOOP-123" {
		t.Fatalf("same-origin URL: got %q err=%v", got, err)
	}
	got, err = ResolveSameOriginURL("https://as2hook.dev", "https://api.as2hook.dev/loop/LOOP-123")
	if err != nil || got != "https://api.as2hook.dev/loop/LOOP-123" {
		t.Fatalf("api subdomain URL: got %q err=%v", got, err)
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "http://api.as2hook.dev/loop/LOOP-123"); err == nil {
		t.Fatal("expected error on HTTPS-to-HTTP api subdomain downgrade")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "http://as2hook.dev/loop/LOOP-123"); err == nil {
		t.Fatal("expected error on HTTPS-to-HTTP downgrade")
	}
	if _, err := ResolveSameOriginURL("not-a-url", "/loop/1"); err == nil {
		t.Fatal("expected error on invalid base host")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", ""); err == nil {
		t.Fatal("expected error on empty URL")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "://bad"); err == nil {
		t.Fatal("expected error on unparseable URL")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "http://169.254.169.254/latest/meta-data/"); err == nil {
		t.Fatal("expected error on cross-origin SSRF URL")
	}

	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://127.0.0.1:9/evil", http.StatusTemporaryRedirect)
	}))
	defer redirSrv.Close()

	pair, err := certs.GenerateRSACertPair("test.as2send", 30)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Run(context.Background(), Config{
		DirectURL:      redirSrv.URL,
		AS2To:          "TEST",
		PartnerCertPEM: pair.CertPEM,
		Filter:         "^aes256_sha256_x12_850$",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if rep.Failed == 0 {
		t.Fatalf("expected redirect vector to fail rather than follow 307 redirect: %+v", rep)
	}

	// Custom HTTPClient also refuses redirects.
	rep2, err := Run(context.Background(), Config{
		DirectURL:      redirSrv.URL,
		AS2To:          "TEST",
		PartnerCertPEM: pair.CertPEM,
		HTTPClient:     redirSrv.Client(),
		Filter:         "^aes256_sha256_x12_850$",
	})
	if err != nil || rep2.Failed == 0 {
		t.Fatalf("expected custom HTTPClient to refuse 307 redirect: err=%v rep=%+v", err, rep2)
	}
}
