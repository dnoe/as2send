package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
	"github.com/dnoe/as2send/pkg/conformance"
)

func TestVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"version"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "as2send "+version) {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("help exit=%d", code)
	}
	if !strings.Contains(out.String(), "as2send loopback") {
		t.Fatalf("expected usage text, got %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run(nil, nil, &out, &errBuf); code != 2 {
		t.Fatalf("empty args exit=%d want 2", code)
	}
	if code := run([]string{"bogus"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("unknown subcommand exit=%d want 2", code)
	}
}

func TestKeygenAndCertInfo(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "station.pem")
	keyPath := filepath.Join(dir, "station.key")

	var out, errBuf bytes.Buffer
	code := run([]string{"keygen", "--cn", "walmart-test", "--days", "90", "--out-cert", certPath, "--out-key", keyPath}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("keygen exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "walmart-test") {
		t.Fatalf("unexpected keygen output: %s", out.String())
	}

	// Refuse overwrite without --force.
	errBuf.Reset()
	if code := run([]string{"keygen", "--out-cert", certPath, "--out-key", keyPath}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected overwrite refusal exit=1, got %d", code)
	}

	// --force with --json overwrites cleanly.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"keygen", "--cn", "walmart-test-2", "--out-cert", certPath, "--out-key", keyPath, "--force", "--json"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("keygen --force exit=%d stderr=%s", code, errBuf.String())
	}

	// Inspect generated cert.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"cert-info", certPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("cert-info exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "RSA 2048-bit") || !strings.Contains(out.String(), "walmart-test-2") {
		t.Fatalf("unexpected cert-info output: %s", out.String())
	}

	// Inspect from stdin JSON.
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"cert-info", "-", "--json"}, bytes.NewReader(certBytes), &out, &errBuf); code != 0 {
		t.Fatalf("cert-info stdin exit=%d", code)
	}
	var info certs.CertInfo
	if err := json.Unmarshal(out.Bytes(), &info); err != nil || info.CommonName != "walmart-test-2" {
		t.Fatalf("unexpected JSON cert-info: %s err=%v", out.String(), err)
	}
}

func TestMICCommand(t *testing.T) {
	crlfInput := []byte("Content-Type: application/edi-x12\r\n\r\nISA*00~\r\n")
	var out, errBuf bytes.Buffer
	if code := run([]string{"mic", "-", "--strict-crlf"}, bytes.NewReader(crlfInput), &out, &errBuf); code != 0 {
		t.Fatalf("clean MIC exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Exact CRLF match") {
		t.Fatalf("unexpected MIC output: %s", out.String())
	}

	lfInput := []byte("Content-Type: application/edi-x12\n\nISA*00~\n")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mic", "-", "--alg", "sha-1", "--strict-crlf", "--json"}, bytes.NewReader(lfInput), &out, &errBuf); code != 2 {
		t.Fatalf("strict LF MIC exit=%d want 2", code)
	}
	var res as2.DualMICResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || !res.CRLFViolation || res.BareLFCount != 3 || res.Algorithm != "sha-1" {
		t.Fatalf("unexpected LF MIC JSON: %s err=%v", out.String(), err)
	}
}

func TestX12Command(t *testing.T) {
	sample := filepath.Join("..", "..", "testdata", "sample_850.edi")
	var out, errBuf bytes.Buffer
	if code := run([]string{"x12", sample}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("x12 exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ST 850 #0001") || !strings.Contains(out.String(), "PO-2026-8841") {
		t.Fatalf("unexpected x12 output: %s", out.String())
	}

	out.Reset()
	if code := run([]string{"x12", "-", "--json"}, bytes.NewReader([]byte(`{"not":"x12"}`)), &out, &errBuf); code != 1 {
		t.Fatalf("non-x12 exit=%d want 1", code)
	}
}

func TestSendAndVerifyMDNAndLoopback(t *testing.T) {
	station, err := certs.GenerateRSACertPair("station.test", 365)
	if err != nil {
		t.Fatal(err)
	}
	partner, err := certs.GenerateRSACertPair("partner.test", 365)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	stationCertPath := filepath.Join(dir, "station.pem")
	partnerCertPath := filepath.Join(dir, "partner.pem")
	partnerKeyPath := filepath.Join(dir, "partner.key")
	mdnPath := filepath.Join(dir, "receipt.mdn")
	if err := os.WriteFile(stationCertPath, station.CertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partnerCertPath, partner.CertPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(partnerKeyPath, partner.KeyPEM, 0600); err != nil {
		t.Fatal(err)
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/loopback/sessions":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(loopbackSessionResp{
				SessionID:                "LOOP-TEST",
				AS2ID:                    "LOOP-TEST",
				InboundURL:               srv.URL + "/loop/LOOP-TEST",
				StationCertPEM:           string(station.CertPEM),
				StationFingerprintSHA256: certs.CertFingerprint(station.Cert),
			})
		case "/as2", "/as2-ephemeral", "/loop/LOOP-TEST":
			raw, _ := io.ReadAll(r.Body)
			var prtCert *x509.Certificate
			if r.URL.Path == "/as2" {
				prtCert = partner.Cert
			}
			res, procErr := as2.ProcessInbound(as2.InboundRequest{
				Headers:      r.Header,
				RawBody:      raw,
				StationCert:  station.Cert,
				StationKey:   station.Key,
				PartnerCert:  prtCert,
				LoopbackMode: r.URL.Path == "/loop/LOOP-TEST" || r.URL.Path == "/as2-ephemeral",
			})
			if procErr != nil {
				http.Error(w, procErr.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", res.MDNContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(res.MDNBody)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Clean `send` with --save-mdn and --json.
	var out, errBuf bytes.Buffer
	code := run([]string{
		"send",
		"--url", srv.URL + "/as2",
		"--from", "PARTNER",
		"--to", "STATION",
		"--cert", partnerCertPath,
		"--key", partnerKeyPath,
		"--partner-cert", stationCertPath,
		"--compress",
		"--save-mdn", mdnPath,
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("send exit=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var sendRes as2.OutboundResult
	if err := json.Unmarshal(out.Bytes(), &sendRes); err != nil || !sendRes.MICMatched || sendRes.MDN == nil || !sendRes.MDN.SignatureVerified {
		t.Fatalf("unexpected send JSON: %s err=%v", out.String(), err)
	}

	// 2. Verify saved MDN with expected MIC and pinned partner cert.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"verify-mdn", mdnPath, "--partner-cert", stationCertPath, "--expected-mic", sendRes.ComputedMIC}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("verify-mdn exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "MIC Matched:          true") {
		t.Fatalf("unexpected verify-mdn output: %s", out.String())
	}

	// Mismatched valid-format --expected-mic must exit 1.
	out.Reset()
	if code := run([]string{"verify-mdn", mdnPath, "--expected-mic", "AAAA, sha-256", "--json"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("verify-mdn mismatched MIC exit=%d want 1", code)
	}
	// Malformed --expected-mic must exit 2.
	out.Reset()
	if code := run([]string{"verify-mdn", mdnPath, "--expected-mic", "wrong, sha-256", "--json"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("verify-mdn malformed MIC exit=%d want 2", code)
	}

	// 3. Backward-compatible flag-first invocation (without `send`).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--url", srv.URL + "/as2-ephemeral", "--to", "STATION", "--partner-cert", stationCertPath}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("flag-first send exit=%d stderr=%s", code, errBuf.String())
	}

	// 4. Loopback clean run against mock loopback endpoint.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"loopback", "--host", srv.URL, "--hash", "sha-1"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("loopback exit=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}

	// 5. Loopback --inject-lf detects integrity-check-failed disposition (exits 1).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"loopback", "--host", srv.URL, "--inject-lf", "--json"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("loopback --inject-lf exit=%d want 1 (out=%s)", code, out.String())
	}
	if !strings.Contains(out.String(), "integrity-check-failed") {
		t.Fatalf("expected integrity-check-failed disposition, got: %s", out.String())
	}

	// 6. Send via stdin (--file -) with --compress=false and unsigned MDN.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"send",
		"--url", srv.URL + "/as2-ephemeral",
		"--to", "STATION",
		"--partner-cert", stationCertPath,
		"--file", "-",
		"--unsigned-mdn",
	}, strings.NewReader(builtInSample850), &out, &errBuf); code != 0 {
		t.Fatalf("stdin send exit=%d stderr=%s", code, errBuf.String())
	}
}

func TestCLIValidationAndErrorPaths(t *testing.T) {
	var out, errBuf bytes.Buffer

	cases := [][]string{
		{"send"},
		{"send", "--url", "https://example.com", "--to", "A"},
		{"send", "--url", "https://example.com", "--to", "A", "--cert", "only-cert.pem", "--encrypt=false"},
		{"send", "--url", "https://example.com", "--to", "A", "--cipher", "badcipher", "--encrypt=false"},
		{"send", "--url", "https://example.com", "--to", "A", "--hash", "md5", "--encrypt=false"},
		{"send", "--url", "https://example.com", "--to", "A", "--partner-cert", "/no/such/file.pem"},
		{"send", "--url", "https://example.com", "--to", "A", "--cert", "/no/such.pem", "--key", "/no/such.key", "--encrypt=false"},
		{"send", "--url", "https://example.com", "--to", "A", "--file", "/no/such.edi", "--encrypt=false"},
		{"loopback", "--cipher", "bad"},
		{"loopback", "--hash", "md5"},
		{"loopback", "--host", ""},
		{"loopback", "--file", "/no/such.edi"},
		{"mic"},
		{"mic", "-", "--alg", "md5"},
		{"verify-mdn"},
		{"verify-mdn", "-"},
		{"verify-mdn", "/no/such.mdn"},
		{"x12"},
		{"x12", "/no/such.edi"},
		{"cert-info"},
		{"cert-info", "/no/such.pem"},
	}
	for _, args := range cases {
		out.Reset()
		errBuf.Reset()
		code := run(args, strings.NewReader("plain body without content-type"), &out, &errBuf)
		if code == 0 {
			t.Fatalf("expected non-zero exit for args %v", args)
		}
	}

	// Test HTTP 202 async MDN exit code 0 in evaluateOutboundExit.
	asyncSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
	}))
	defer asyncSrv.Close()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"send", "--url", asyncSrv.URL, "--to", "ASYNC", "--encrypt=false", "--unsigned-mdn", "--async-mdn-url", "https://cb.example/mdn",
	}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("async send exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "async (202 Accepted)") {
		t.Fatalf("expected async output, got %s", out.String())
	}

	// Test reorderFlags directly across --, =, short/long value flags.
	re := reorderFlags([]string{"pos1", "--alg", "sha-1", "--json=true", "--", "--literal"}, map[string]bool{"alg": true})
	if strings.Join(re, " ") != "--alg sha-1 --json=true pos1 -- --literal" {
		t.Fatalf("unexpected reorderFlags output: %v", re)
	}
}

func TestAdditionalCLIBranches(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("station.edge", 365)
	dir := t.TempDir()
	stationCertPath := filepath.Join(dir, "station.pem")
	_ = os.WriteFile(stationCertPath, station.CertPEM, 0644)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/badjson/api/loopback/sessions":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte("{not-json"))
		case "/badcert/api/loopback/sessions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(loopbackSessionResp{
				SessionID: "LOOP-BAD", InboundURL: "/loop/LOOP-BAD", StationCertPEM: "bad-pem",
			})
		case "/api/loopback/sessions", "/rel/api/loopback/sessions":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(loopbackSessionResp{
				SessionID: "LOOP-REL", InboundURL: "/loop/LOOP-REL", StationCertPEM: string(station.CertPEM),
			})
		case "/loop/LOOP-REL", "/rel/loop/LOOP-REL":
			raw, _ := io.ReadAll(r.Body)
			res, err := as2.ProcessInbound(as2.InboundRequest{
				Headers: r.Header, RawBody: raw, StationCert: station.Cert, StationKey: station.Key, LoopbackMode: true,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", res.MDNContentType)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(res.MDNBody)
		default:
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	// 1. send HTTP 500 + --save-mdn invalid directory.
	if code := run([]string{"send", "--url", srv.URL + "/err", "--to", "ST", "--partner-cert", stationCertPath}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("send 500 exit=%d want 1", code)
	}
	if code := run([]string{"send", "--url", srv.URL + "/loop/LOOP-REL", "--to", "ST", "--partner-cert", stationCertPath, "--save-mdn", filepath.Join(dir, "missing-dir", "mdn.txt")}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("save-mdn bad path exit=%d want 1", code)
	}
	if code := run([]string{"send", "--url", srv.URL + "/loop/LOOP-REL", "--to", "ST", "--partner-cert", stationCertPath, "--compress", "--compress-after-sign"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("compress-after-sign exit=%d stderr=%s", code, errBuf.String())
	}

	// 2. loopback relative InboundURL with stdin, plus error modes.
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"loopback", "--host", srv.URL + "/rel", "--file", "-"}, strings.NewReader(builtInSample850), &out, &errBuf); code != 0 {
		t.Fatalf("relative loopback exit=%d stderr=%s", code, errBuf.String())
	}
	for _, hostSuffix := range []string{"/badjson", "/badcert", "/500"} {
		if code := run([]string{"loopback", "--host", srv.URL + hostSuffix}, nil, &out, &errBuf); code != 1 {
			t.Fatalf("loopback %s exit=%d want 1", hostSuffix, code)
		}
	}

	// 3. keygen negative days and unwritable dir.
	if code := run([]string{"keygen", "--days", "-1"}, nil, &out, &errBuf); code != 2 {
		t.Fatalf("keygen negative days exit=%d want 2", code)
	}
	if code := run([]string{"keygen", "--out-cert", filepath.Join(dir, "no-dir", "a.pem"), "--out-key", filepath.Join(dir, "no-dir", "a.key")}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("keygen bad dir exit=%d want 1", code)
	}

	// 4. verify-mdn with explicit --content-type on unsigned MDN + error paths.
	mdnCT, mdnBody, err := as2.BuildMDN(as2.MDNOptions{
		AS2From: "P", AS2To: "S", OriginalMessageID: "<1@test>", ReceivedContentMIC: "YWJj, sha-256", Disposition: "processed",
	})
	if err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run([]string{"verify-mdn", "-", "--content-type", mdnCT, "--expected-mic", "YWJj, sha-256"}, bytes.NewReader(mdnBody), &out, &errBuf); code != 0 {
		t.Fatalf("verify-mdn unsigned explicit CT exit=%d stderr=%s", code, errBuf.String())
	}
	if code := run([]string{"verify-mdn", "-", "--content-type", mdnCT, "--partner-cert", filepath.Join(dir, "missing.pem")}, bytes.NewReader(mdnBody), &out, &errBuf); code != 1 {
		t.Fatalf("verify-mdn missing partner cert exit=%d want 1", code)
	}
	if code := run([]string{"cert-info", "-"}, strings.NewReader("not-pem"), &out, &errBuf); code != 1 {
		t.Fatalf("cert-info bad pem exit=%d want 1", code)
	}
}

func FuzzReorderFlags(f *testing.F) {
	f.Add("file.edi --alg sha-256 --json")
	f.Add("--strict-crlf - -- --literal")
	f.Fuzz(func(t *testing.T, line string) {
		args := strings.Fields(line)
		_ = reorderFlags(args, map[string]bool{"alg": true, "partner-cert": true})
	})
}

func TestCompiledBinaryEndToEnd(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "as2send")
	if os.PathSeparator == '\\' {
		binPath += ".exe"
	}
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build failed: %v\n%s", err, string(out))
	}

	verOut, err := exec.Command(binPath, "version").CombinedOutput()
	if err != nil || !strings.Contains(string(verOut), "as2send ") {
		t.Fatalf("binary version failed: %v %s", err, string(verOut))
	}

	x12Out, err := exec.Command(binPath, "x12", filepath.Join("..", "..", "testdata", "sample_810.edi"), "--json").CombinedOutput()
	if err != nil || !strings.Contains(string(x12Out), "INV-2026-100") {
		t.Fatalf("binary x12 failed: %v %s", err, string(x12Out))
	}
}

func TestConformanceCLI(t *testing.T) {
	dir := t.TempDir()
	station, _ := certs.GenerateRSACertPair("cli-conf-station", 30)
	sender, _ := certs.GenerateRSACertPair("cli-conf-sender", 30)
	partnerCertPath := filepath.Join(dir, "station.pem")
	senderCertPath := filepath.Join(dir, "sender.pem")
	senderKeyPath := filepath.Join(dir, "sender.key")
	_ = os.WriteFile(partnerCertPath, station.CertPEM, 0644)
	_ = os.WriteFile(senderCertPath, sender.CertPEM, 0644)
	_ = os.WriteFile(senderKeyPath, sender.KeyPEM, 0600)

	var corrupt bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		res, err := as2.ProcessInbound(as2.InboundRequest{
			Headers: r.Header, RawBody: raw, StationCert: station.Cert, StationKey: station.Key, LoopbackMode: true,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", res.MDNContentType)
		w.WriteHeader(http.StatusOK)
		if corrupt {
			_, _ = w.Write([]byte("corrupt"))
			return
		}
		_, _ = w.Write(res.MDNBody)
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	// Invalid usage checks -> exit 2.
	for _, args := range [][]string{
		{"conformance", "--bogus-flag"},
		{"conformance", "--cert", senderCertPath},
		{"conformance", "--url", srv.URL},
		{"conformance", "--url", srv.URL, "--to", "ST", "--partner-cert", filepath.Join(dir, "missing.pem")},
		{"conformance", "--url", srv.URL, "--to", "ST", "--partner-cert", partnerCertPath, "--cert", filepath.Join(dir, "missing.pem"), "--key", senderKeyPath},
		{"conformance", "--url", srv.URL, "--to", "ST", "--partner-cert", partnerCertPath, "--filter", "[invalid"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, nil, &out, &errBuf); code != 2 {
			t.Fatalf("args %v exit=%d want 2 stderr=%s", args, code, errBuf.String())
		}
	}

	// Passing direct run with --json.
	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"conformance",
		"--url", srv.URL,
		"--to", "ST-CONF",
		"--partner-cert", partnerCertPath,
		"--cert", senderCertPath,
		"--key", senderKeyPath,
		"--filter", "^aes256_sha256_x12_850$",
		"--json",
	}, nil, &out, &errBuf)
	if code != 0 {
		t.Fatalf("conformance json exit=%d stderr=%s", code, errBuf.String())
	}
	var rep conformance.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil || rep.Passed != 1 || rep.Failed != 0 {
		t.Fatalf("unexpected conformance report JSON: %s err=%v", out.String(), err)
	}

	// Failing run -> exit 1 + table format.
	corrupt = true
	out.Reset()
	errBuf.Reset()
	if code := run([]string{
		"conformance",
		"--url", srv.URL,
		"--to", "ST-CONF",
		"--partner-cert", partnerCertPath,
		"--filter", "^aes256_sha256_x12_850$",
	}, nil, &out, &errBuf); code != 1 || !strings.Contains(out.String(), "FAIL") {
		t.Fatalf("expected failure exit=1 and FAIL table, got exit=%d out=%s", code, out.String())
	}
}

func TestNIT626VerifyMDNAndOutboundExitCodes(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("cli-st", 365)
	dir := t.TempDir()
	prtPath := filepath.Join(dir, "prt.pem")
	_ = os.WriteFile(prtPath, station.CertPEM, 0644)

	// 1. verify-mdn rejects case-flipped Base64 MIC, accepts sha256 vs sha-256,
	//    and rejects unsigned MDN when --partner-cert or --require-signed is given.
	sigCT, sigBody, err := as2.BuildMDN(as2.MDNOptions{
		AS2From: "ST", AS2To: "SND", OriginalMessageID: "<m1@test>",
		Disposition: "processed", ReceivedContentMIC: "AAAA, sha-256",
		Sign: true, MicAlg: "sha-256", Cert: station.Cert, PrivateKey: station.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"verify-mdn", "-", "--content-type", sigCT, "--partner-cert", prtPath, "--expected-mic", "aaaa, sha-256"}, bytes.NewReader(sigBody), &out, &errBuf); code == 0 {
		t.Fatalf("expected verify-mdn to reject case-flipped Base64 MIC")
	}
	if code := run([]string{"verify-mdn", "-", "--content-type", sigCT, "--partner-cert", prtPath, "--expected-mic", "AAAA,sha256"}, bytes.NewReader(sigBody), &out, &errBuf); code != 0 {
		t.Fatalf("expected verify-mdn to accept valid signed MDN with sha256 alias, got code=%d err=%s", code, errBuf.String())
	}

	unsCT, unsBody, _ := as2.BuildMDN(as2.MDNOptions{
		AS2From: "ST", AS2To: "SND", OriginalMessageID: "<m2@test>",
		Disposition: "processed", ReceivedContentMIC: "AAAA, sha-256", Sign: false,
	})
	if code := run([]string{"verify-mdn", "-", "--content-type", unsCT, "--partner-cert", prtPath, "--expected-mic", "AAAA, sha-256"}, bytes.NewReader(unsBody), &out, &errBuf); code == 0 {
		t.Fatalf("expected verify-mdn to exit non-zero on unsigned MDN with --partner-cert")
	}
	if code := run([]string{"verify-mdn", "-", "--content-type", unsCT, "--require-signed", "--expected-mic", "AAAA, sha-256"}, bytes.NewReader(unsBody), &out, &errBuf); code == 0 {
		t.Fatalf("expected verify-mdn to exit non-zero on unsigned MDN with --require-signed")
	}

	// 2. send exit codes: unsigned downgrade -> exit 1, wrong Original-Message-ID -> exit 1,
	//    200 OK async ack -> exit 0, --unsigned-mdn without MIC -> exit 0.
	mode := "unsigned_downgrade"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		msgID := r.Header.Get("Message-ID")
		switch mode {
		case "unsigned_downgrade":
			ct, b, _ := as2.BuildMDN(as2.MDNOptions{
				AS2From: "ST", AS2To: "SND", OriginalMessageID: msgID,
				Disposition: "processed", ReceivedContentMIC: "AAAA, sha-256", Sign: false,
			})
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write(b)
		case "wrong_msgid":
			ct, b, _ := as2.BuildMDN(as2.MDNOptions{
				AS2From: "ST", AS2To: "SND", OriginalMessageID: "<wrong@id>",
				Disposition: "processed", ReceivedContentMIC: "AAAA, sha-256",
				Sign: true, Cert: station.Cert, PrivateKey: station.Key,
			})
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write(b)
		case "async_200_ok":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("OK"))
		case "unsigned_no_mic":
			ct, b, _ := as2.BuildMDN(as2.MDNOptions{
				AS2From: "ST", AS2To: "SND", OriginalMessageID: msgID,
				Disposition: "processed", Sign: false,
			})
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write(b)
		}
	}))
	defer srv.Close()

	if code := run([]string{"send", "--url", srv.URL, "--to", "ST", "--partner-cert", prtPath}, nil, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit on unsigned MDN downgrade")
	}
	mode = "wrong_msgid"
	if code := run([]string{"send", "--url", srv.URL, "--to", "ST", "--partner-cert", prtPath}, nil, &out, &errBuf); code == 0 {
		t.Fatalf("expected non-zero exit on wrong Original-Message-ID")
	}
	mode = "async_200_ok"
	out.Reset()
	if code := run([]string{"send", "--url", srv.URL, "--to", "ST", "--partner-cert", prtPath, "--async-mdn-url", "https://cb.example/mdn"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on 200 OK async ack, got %d stderr=%s", code, errBuf.String())
	}
	mode = "unsigned_no_mic"
	if code := run([]string{"send", "--url", srv.URL, "--to", "ST", "--encrypt=false", "--unsigned-mdn"}, nil, &out, &errBuf); code != 0 {
		t.Fatalf("expected exit 0 on --unsigned-mdn without MIC, got %d stderr=%s", code, errBuf.String())
	}

	// 3. Reject unexpected positional args on no-arg commands (exit 2).
	for _, args := range [][]string{
		{"send", "--url", srv.URL, "--to", "ST", "--encrypt=false", "extra-arg"},
		{"loopback", "extra-arg"},
		{"conformance", "--host", srv.URL, "extra-arg"},
		{"keygen", "extra-arg"},
	} {
		out.Reset()
		errBuf.Reset()
		if code := run(args, nil, &out, &errBuf); code != 2 {
			t.Fatalf("args %v exit=%d want 2", args, code)
		}
	}

	// 4. --save-mdn and --json still persist/emit on MDN parse error.
	badSRV := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", `multipart/report; report-type=disposition-notification; boundary="x"`)
		_, _ = w.Write([]byte("corrupt-unparseable-mdn"))
	}))
	defer badSRV.Close()
	savedCorrupt := filepath.Join(dir, "corrupt_mdn.txt")
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"send", "--url", badSRV.URL, "--to", "ST", "--encrypt=false", "--unsigned-mdn", "--save-mdn", savedCorrupt, "--json"}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on unparseable MDN, got %d", code)
	}
	if b, err := os.ReadFile(savedCorrupt); err != nil || !strings.Contains(string(b), "corrupt-unparseable-mdn") {
		t.Fatalf("expected --save-mdn to save unparseable body, got err=%v body=%q", err, string(b))
	}
	if !strings.Contains(out.String(), "parse returned MDN") {
		t.Fatalf("expected --json output on MDN parse error, got %s", out.String())
	}
}
