package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
)

func TestP1NitsCLI(t *testing.T) {
	dir := t.TempDir()

	// 1. keygen --force over 0644 file MUST tighten permissions to 0600 (NIT-CVK).
	certPath := filepath.Join(dir, "st.pem")
	keyPath := filepath.Join(dir, "st.key")
	if err := os.WriteFile(keyPath, []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"keygen", "--out-cert", certPath, "--out-key", keyPath, "--force"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("keygen --force exit=%d stderr=%s", code, errBuf.String())
	}
	fi, err := os.Stat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0600 {
		t.Fatalf("expected key mode 0600 after --force, got %o", fi.Mode().Perm())
	}

	// 2. keygen --out-cert == --out-key and --days <= 0 / > 36500 exit 2.
	same := filepath.Join(dir, "same.pem")
	if code := run([]string{"keygen", "--out-cert", same, "--out-key", same}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("same cert/key path exit=%d want 2", code)
	}
	if code := run([]string{"keygen", "--out-cert", certPath, "--out-key", keyPath, "--days", "0"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("days=0 exit=%d want 2", code)
	}
	if code := run([]string{"keygen", "--out-cert", certPath, "--out-key", keyPath, "--days", "106752"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("days=106752 exit=%d want 2", code)
	}

	// 3. writeFileSafe without --force refuses overwrite.
	if err := writeFileSafe(keyPath, []byte("x"), 0600, false); err == nil {
		t.Fatalf("expected writeFileSafe O_EXCL error")
	}

	// 4. mic --help and verify-mdn --help exit 0 (NIT-CVM).
	if code := run([]string{"mic", "--help"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("mic --help exit=%d want 0", code)
	}
	if code := run([]string{"verify-mdn", "--help"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify-mdn --help exit=%d want 0", code)
	}

	// 5. mic extracts Part1Raw on multipart/signed input.
	pair, err := certs.GenerateRSACertPair("mic-test", 30)
	if err != nil {
		t.Fatal(err)
	}
	hdrs, body, wantMIC, err := as2.BuildOutbound(as2.OutboundOptions{
		AS2From: "A", AS2To: "B", Payload: []byte("EDI-DATA"), Sign: true,
		SenderCert: pair.Cert, SenderKey: pair.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	var mimeMsg bytes.Buffer
	mimeMsg.WriteString("Content-Type: " + hdrs.Get("Content-Type") + "\r\n\r\n")
	mimeMsg.Write(body)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mic", "-", "--alg", "sha-256"}, bytes.NewReader(mimeMsg.Bytes()), &out, &errBuf); code != 0 {
		t.Fatalf("mic multipart exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), wantMIC) {
		t.Fatalf("expected mic output to contain %s, got:\n%s", wantMIC, out.String())
	}

	// 6. verify-mdn --require-signed without --partner-cert rejects self-signed MDN (NIT-CVK).
	mdnCT, mdnBody, err := as2.BuildMDN(as2.MDNOptions{
		AS2To: "B", OriginalMessageID: "<m1@example.com>", Disposition: "processed",
		Sign: true, Cert: pair.Cert, PrivateKey: pair.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	var mdnWire bytes.Buffer
	mdnWire.WriteString("Content-Type: " + mdnCT + "\r\n\r\n")
	mdnWire.Write(mdnBody)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify-mdn", "-", "--require-signed"}, bytes.NewReader(mdnWire.Bytes()), &out, &errBuf); code == 0 {
		t.Fatalf("expected verify-mdn --require-signed without --partner-cert to fail, got exit 0")
	}

	// 7. verify-mdn --expected-message-id rejects mismatch.
	certBundle := filepath.Join(dir, "bundle.pem")
	if err := os.WriteFile(certBundle, pair.CertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"verify-mdn", "-", "--partner-cert", certBundle, "--expected-message-id", "<wrong@example.com>"}, bytes.NewReader(mdnWire.Bytes()), &out, &errBuf); code == 0 {
		t.Fatalf("expected verify-mdn mismatched --expected-message-id to fail")
	}

	// 8. readInput rejects >64 MiB stdin payload (NIT-CVK).
	huge := bytes.NewReader(make([]byte, maxInputBytes+1))
	if _, err := readInput("-", huge); err == nil {
		t.Fatalf("expected >64 MiB stdin error")
	}

	// 9. dispositionIsProcessed and writeFileSafe error paths.
	if !dispositionIsProcessed("processed") || dispositionIsProcessed("failed") {
		t.Fatalf("unexpected dispositionIsProcessed result")
	}
	if err := writeFileSafe(filepath.Join(dir, "no-such-dir", "k"), []byte("x"), 0600, false); err == nil {
		t.Fatalf("expected writeFileSafe missing dir error (exclusive)")
	}
	if err := writeFileSafe(filepath.Join(dir, "no-such-dir", "k"), []byte("x"), 0600, true); err == nil {
		t.Fatalf("expected writeFileSafe missing dir error (force)")
	}
	// 10. version and readInput regular file limit check.
	out.Reset()
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "as2send") {
		t.Fatalf("version exit=%d out=%s", code, out.String())
	}
	if _, err := readInput(filepath.Join(dir, "does-not-exist.edi"), nil); err == nil {
		t.Fatalf("expected missing file error")
	}
	smallFile := filepath.Join(dir, "small.edi")
	if err := os.WriteFile(smallFile, []byte("ISA*00*"), 0644); err != nil {
		t.Fatal(err)
	}
	if data, err := readInput(smallFile, nil); err != nil || string(data) != "ISA*00*" {
		t.Fatalf("readInput(small) got %q err=%v", string(data), err)
	}
}
