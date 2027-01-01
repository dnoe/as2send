package conformance

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
	"github.com/dnoe/as2send/pkg/x12"
)

func TestLoadVectorsAndGoldenPayloads(t *testing.T) {
	vecs, err := LoadVectors()
	if err != nil {
		t.Fatalf("LoadVectors: %v", err)
	}
	if len(vecs) != 20 {
		t.Fatalf("expected 20 golden vectors, got %d", len(vecs))
	}
	seen := make(map[string]bool, len(vecs))
	for _, v := range vecs {
		if v.ID == "" || seen[v.ID] {
			t.Fatalf("duplicate or empty vector ID %q", v.ID)
		}
		seen[v.ID] = true
		if v.PayloadFile != "" {
			raw, err := LoadPayload(v.PayloadFile)
			if err != nil {
				t.Fatalf("vector %s payload: %v", v.ID, err)
			}
			sum, ok := x12.ParseSummary(raw)
			if !ok {
				t.Fatalf("vector %s payload %q failed x12.ParseSummary", v.ID, v.PayloadFile)
			}
			if len(sum.Warnings) > 0 {
				t.Fatalf("vector %s golden payload %q produced unexpected warnings: %v", v.ID, v.PayloadFile, sum.Warnings)
			}
			if v.Expect.EDIVersion != "" && sum.ISA.ControlVersion != v.Expect.EDIVersion {
				t.Fatalf("vector %s EDI version=%q want %q", v.ID, sum.ISA.ControlVersion, v.Expect.EDIVersion)
			}
			if v.Expect.ISAControlNumber != "" && sum.ISA.ControlNumber != v.Expect.ISAControlNumber {
				t.Fatalf("vector %s ISA=%q want %q", v.ID, sum.ISA.ControlNumber, v.Expect.ISAControlNumber)
			}
		}
	}
	if _, err := LoadPayload("nonexistent.edi"); err == nil {
		t.Fatal("expected error for missing payload")
	}
}

type mockLoopbackServer struct {
	t           *testing.T
	sessionID   string
	station     *certs.CertPair
	mu          sync.Mutex
	partnerCert *x509.Certificate
	handshakes  []handshakeEvent
	subs        map[chan handshakeEvent]struct{}
	corruptMDN  bool
}

func newMockLoopbackServer(t *testing.T) (*mockLoopbackServer, *httptest.Server) {
	t.Helper()
	pair, err := certs.GenerateRSACertPair("LOOP-TEST.as2hook.dev", 30)
	if err != nil {
		t.Fatal(err)
	}
	m := &mockLoopbackServer{
		t:         t,
		sessionID: "LOOP-TEST",
		station:   pair,
		subs:      make(map[chan handshakeEvent]struct{}),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/loopback/sessions", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"session_id":       m.sessionID,
			"as2_id":           m.sessionID,
			"inbound_url":      "/loop/" + m.sessionID,
			"station_cert_pem": string(m.station.CertPEM),
		})
	})
	mux.HandleFunc("/api/loopback/sessions/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/loopback/sessions/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] != m.sessionID {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 1 {
			m.mu.Lock()
			snap := append([]handshakeEvent(nil), m.handshakes...)
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":       m.sessionID,
				"as2_id":           m.sessionID,
				"inbound_url":      "/loop/" + m.sessionID,
				"station_cert_pem": string(m.station.CertPEM),
				"handshakes":       snap,
			})
			return
		}
		switch parts[1] {
		case "partner-cert":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
			txt := strings.TrimSpace(string(raw))
			if txt == "" {
				m.mu.Lock()
				m.partnerCert = nil
				m.mu.Unlock()
				w.WriteHeader(http.StatusOK)
				return
			}
			cert, err := certs.LoadCertBytes([]byte(txt))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			m.partnerCert = cert
			m.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case "events":
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			ch := make(chan handshakeEvent, 16)
			m.mu.Lock()
			m.subs[ch] = struct{}{}
			m.mu.Unlock()
			defer func() {
				m.mu.Lock()
				delete(m.subs, ch)
				m.mu.Unlock()
			}()
			_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"session_id\":%q}\n\n", m.sessionID)
			flusher.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case hs := <-ch:
					b, _ := json.Marshal(hs)
					_, _ = fmt.Fprintf(w, "event: handshake\ndata: %s\n\n", b)
					flusher.Flush()
				}
			}

		case "simulate":
			var req struct {
				InjectLFBug bool `json:"inject_lf_bug"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			partner, _ := certs.GenerateRSACertPair("DEMO-SUPPLIER", 30)
			edi, _ := LoadPayload("x12_850_00501.edi")
			hdrs, body, _, err := as2.BuildOutbound(as2.OutboundOptions{
				AS2From:            "DEMO-SUPPLIER",
				AS2To:              m.sessionID,
				Payload:            edi,
				PayloadContentType: "application/edi-x12",
				PayloadFilename:    "po_850.edi",
				Sign:               true,
				HashAlg:            "sha-256",
				Encrypt:            true,
				CipherAlg:          as2.CipherAES256CBC,
				Compress:           true,
				RequestSignedMDN:   true,
				SenderCert:         partner.Cert,
				SenderKey:          partner.Key,
				PartnerCert:        m.station.Cert,
				InjectBareLF:       req.InjectLFBug,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			res, hs := m.processAndRecord(hdrs, body)
			mdnParsed, _ := as2.ParseMDN(res.MDNContentType, res.MDNBody, m.station.Cert)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":            true,
				"message_id":    hs.WireMessageID,
				"inject_lf_bug": req.InjectLFBug,
				"http_status":   http.StatusOK,
				"mdn":           mdnParsed,
			})
		}
	})
	mux.HandleFunc("/loop/", func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		res, _ := m.processAndRecord(r.Header, rawBody)
		w.Header().Set("MIME-Version", "1.0")
		w.Header().Set("AS2-Version", "1.2")
		w.Header().Set("AS2-From", as2.QuoteAS2Name(m.sessionID))
		w.Header().Set("AS2-To", as2.QuoteAS2Name(res.AS2From))
		w.Header().Set("Message-ID", res.MDNMessageID)
		w.Header().Set("Content-Type", res.MDNContentType)
		w.WriteHeader(http.StatusOK)
		if m.corruptMDN {
			_, _ = w.Write([]byte("not a valid mdn"))
			return
		}
		_, _ = w.Write(res.MDNBody)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return m, srv
}

func (m *mockLoopbackServer) processAndRecord(hdrs http.Header, rawBody []byte) (*as2.InboundResult, handshakeEvent) {
	m.mu.Lock()
	pc := m.partnerCert
	m.mu.Unlock()

	res, err := as2.ProcessInbound(as2.InboundRequest{
		Headers:      hdrs,
		RawBody:      rawBody,
		StationCert:  m.station.Cert,
		StationKey:   m.station.Key,
		PartnerCert:  pc,
		LoopbackMode: true,
	})
	if err != nil {
		m.t.Fatalf("ProcessInbound error: %v", err)
	}

	isNeg := as2.IsErrorDisposition(res.Disposition)
	crlfWarn := (res.Signed && !res.SignatureVerify.Verified && res.CanonicalSigPassed) || (!res.SignatureVerify.Verified && res.DualMIC.CRLFViolation)
	micOK := !crlfWarn && (!res.Signed || res.SignatureVerify.Verified)
	encOK := res.Disposition != "processed/Error: decryption-failed"

	var hs handshakeEvent
	hs.ReceivedAt = time.Now().UTC()
	hs.LatencyMs = 5
	hs.WireMessageID = res.MessageID
	hs.AS2From = res.AS2From
	hs.AS2To = res.AS2To
	hs.Error = res.Error
	hs.Checks.Encryption.OK = encOK
	hs.Checks.Encryption.Used = res.Encrypted
	hs.Checks.Encryption.Cipher = res.EncryptionCipher
	hs.Checks.Compression.OK = res.Disposition != "processed/Error: decompression-failed"
	hs.Checks.Compression.Used = res.Compressed
	hs.Checks.Signature.OK = !isNeg && (!res.Signed || res.SignatureVerify.Verified)
	hs.Checks.Signature.Used = res.Signed
	hs.Checks.Signature.Alg = res.DualMIC.Algorithm
	hs.Checks.MIC.OK = encOK && hs.Checks.Compression.OK && micOK
	hs.Checks.MIC.CRLFWarning = crlfWarn
	hs.Checks.MIC.RawWireMIC = res.DualMIC.RawMIC
	hs.Checks.MIC.CanonicalCRLFMIC = res.DualMIC.CanonicalMIC
	hs.Checks.MDN.StatusCode = http.StatusOK
	hs.Checks.MDN.Signed = res.MDNSignedRequested
	hs.Checks.MDN.Disposition = "automatic-action/MDN-sent-automatically; " + res.Disposition

	if sum, ok := x12.ParseSummary(res.DecryptedPayload); ok {
		type txItem = struct {
			STCode string `json:"st_code"`
		}
		var txs []txItem
		for _, tx := range sum.Transactions {
			txs = append(txs, txItem{STCode: tx.SetID})
		}
		hs.WebhookPreview.Data.EDISummary = &struct {
			Standard         string   `json:"standard"`
			Version          string   `json:"version"`
			ISAControlNumber string   `json:"isa_control_number"`
			TransactionSets  []txItem `json:"transaction_sets"`
		}{
			Standard:         "X12",
			Version:          sum.ISA.ControlVersion,
			ISAControlNumber: sum.ISA.ControlNumber,
			TransactionSets:  txs,
		}
	}

	m.mu.Lock()
	m.handshakes = append(m.handshakes, hs)
	for ch := range m.subs {
		select {
		case ch <- hs:
		default:
		}
	}
	m.mu.Unlock()
	return res, hs
}

func TestConformanceInProcess(t *testing.T) {
	mock, srv := newMockLoopbackServer(t)

	// 1. Full 20/20 loopback mode pass.
	rep, err := Run(context.Background(), Config{Host: srv.URL})
	if err != nil {
		t.Fatalf("Run(loopback): %v", err)
	}
	if rep.Mode != "loopback" || rep.Passed != 20 || rep.Failed != 0 || rep.Skipped != 0 {
		var buf bytes.Buffer
		FormatTable(&buf, rep)
		t.Fatalf("loopback suite mismatch passed=%d failed=%d skipped=%d\n%s",
			rep.Passed, rep.Failed, rep.Skipped, buf.String())
	}

	var tableBuf bytes.Buffer
	FormatTable(&tableBuf, rep)
	if !strings.Contains(tableBuf.String(), "Summary: 20 passed, 0 failed, 0 skipped") {
		t.Fatalf("unexpected FormatTable output:\n%s", tableBuf.String())
	}

	// 2. Direct mode: 18 pass, 2 loopback_only skip.
	directRep, err := Run(context.Background(), Config{
		DirectURL:      srv.URL + "/loop/" + mock.sessionID,
		AS2To:          mock.sessionID,
		PartnerCertPEM: mock.station.CertPEM,
		ExtraHeaders:   map[string]string{"X-Test-Runner": "as2send-conformance"},
	})
	if err != nil {
		t.Fatalf("Run(direct): %v", err)
	}
	if directRep.Mode != "direct" || directRep.Passed != 18 || directRep.Failed != 0 || directRep.Skipped != 2 {
		var buf bytes.Buffer
		FormatTable(&buf, directRep)
		t.Fatalf("direct suite mismatch passed=%d failed=%d skipped=%d\n%s",
			directRep.Passed, directRep.Failed, directRep.Skipped, buf.String())
	}

	// 3. Filter + negative server failure detection + FormatTable failure rendering.
	mock.corruptMDN = true
	failRep, err := Run(context.Background(), Config{
		Host:   srv.URL,
		Filter: "^aes256_sha256_x12_850$",
	})
	if err != nil {
		t.Fatalf("Run(filtered): %v", err)
	}
	if failRep.Failed != 1 || failRep.Passed != 0 || len(failRep.Results) != 1 {
		t.Fatalf("expected 1 failed filtered vector, got %+v", failRep)
	}
	tableBuf.Reset()
	FormatTable(&tableBuf, failRep)
	if !strings.Contains(tableBuf.String(), "FAIL") {
		t.Fatalf("expected FAIL row in FormatTable, got:\n%s", tableBuf.String())
	}
	FormatTable(&tableBuf, nil) // ensure nil-safe
}

func TestConformanceConfigErrors(t *testing.T) {
	if _, err := Run(context.Background(), Config{Filter: "[invalid-regex"}); err == nil {
		t.Fatal("expected error for invalid filter regex")
	}
	if _, err := Run(context.Background(), Config{DirectURL: "https://example.com/as2"}); err == nil {
		t.Fatal("expected error when AS2To missing in direct mode")
	}
	if _, err := Run(context.Background(), Config{DirectURL: "https://example.com/as2", AS2To: "STATION"}); err == nil {
		t.Fatal("expected error when PartnerCertPEM missing in direct mode")
	}
	if _, err := Run(context.Background(), Config{DirectURL: "https://example.com/as2", AS2To: "STATION", PartnerCertPEM: []byte("bad pem")}); err == nil {
		t.Fatal("expected error for invalid partner PEM")
	}
	if _, err := Run(context.Background(), Config{Host: "http://127.0.0.1:1"}); err == nil {
		t.Fatal("expected error for unreachable loopback host")
	}
}

func TestConformanceLive(t *testing.T) {
	host := strings.TrimSpace(os.Getenv("AS2HOOK_E2E_HOST"))
	directURL := strings.TrimSpace(os.Getenv("AS2_E2E_URL"))
	if host == "" && directURL == "" {
		t.Skip("set AS2HOOK_E2E_HOST=https://as2hook.dev or AS2_E2E_URL to run live RFC 4130 E2E conformance")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	if host != "" {
		rep, err := Run(ctx, Config{Host: host, Timeout: 60 * time.Second})
		if err != nil {
			t.Fatalf("live loopback Run(%s): %v", host, err)
		}
		var buf bytes.Buffer
		FormatTable(&buf, rep)
		t.Log("\n" + buf.String())
		if rep.Failed > 0 || rep.Passed == 0 {
			t.Fatalf("live conformance failed (%d passed, %d failed)", rep.Passed, rep.Failed)
		}
		return
	}

	certEnv := strings.TrimSpace(os.Getenv("AS2_E2E_PARTNER_CERT"))
	certPEM := []byte(certEnv)
	if !strings.Contains(certEnv, "BEGIN CERTIFICATE") {
		b, err := os.ReadFile(certEnv)
		if err != nil {
			t.Fatalf("read AS2_E2E_PARTNER_CERT %q: %v", certEnv, err)
		}
		certPEM = b
	}
	rep, err := Run(ctx, Config{
		DirectURL:      directURL,
		AS2To:          os.Getenv("AS2_E2E_TO"),
		AS2From:        os.Getenv("AS2_E2E_FROM"),
		PartnerCertPEM: certPEM,
		Timeout:        60 * time.Second,
	})
	if err != nil {
		t.Fatalf("live direct Run(%s): %v", directURL, err)
	}
	var buf bytes.Buffer
	FormatTable(&buf, rep)
	t.Log("\n" + buf.String())
	if rep.Failed > 0 || rep.Passed == 0 {
		t.Fatalf("live direct conformance failed (%d passed, %d failed)", rep.Passed, rep.Failed)
	}
}

func TestVerifyAssertionsAndWireErrorBranches(t *testing.T) {
	trueV, falseV := true, false
	pair, err := certs.GenerateRSACertPair("verify-station", 30)
	if err != nil {
		t.Fatal(err)
	}

	// 1. verifyWireMDN failure paths.
	baseHdrs := make(http.Header)
	baseHdrs.Set("AS2-From", "STATION-A")
	baseMDN := &as2.ParsedMDN{
		OriginalMessageID: "<1@test>",
		Disposition:       "processed",
		Signed:            true,
		SignatureVerified: true,
		ReceivedMIC:       "abc=, sha-256",
		VerifyResult:      as2.VerifyResult{TrustedByPartner: true},
	}
	baseExp := ExpectedOutput{
		Dispositions:       []string{"processed"},
		IsErrorDisposition: false,
		MDNSigned:          true,
		VerifyMDNSignature: true,
		ExpectMICMatch:     true,
	}
	if err := verifyWireMDN(baseHdrs, baseMDN, "OTHER", "<1@test>", "abc=, sha-256", baseExp); err == nil {
		t.Fatal("expected AS2-From mismatch")
	}
	if err := verifyWireMDN(baseHdrs, baseMDN, "STATION-A", "<2@test>", "abc=, sha-256", baseExp); err == nil {
		t.Fatal("expected Original-Message-ID mismatch")
	}
	badErrExp := baseExp
	badErrExp.IsErrorDisposition = true
	if err := verifyWireMDN(baseHdrs, baseMDN, "STATION-A", "<1@test>", "abc=, sha-256", badErrExp); err == nil {
		t.Fatal("expected error disposition flag mismatch")
	}
	badDispExp := baseExp
	badDispExp.Dispositions = []string{"something-else"}
	if err := verifyWireMDN(baseHdrs, baseMDN, "STATION-A", "<1@test>", "abc=, sha-256", badDispExp); err == nil {
		t.Fatal("expected disposition substring mismatch")
	}
	unsignedExp := baseExp
	unsignedExp.MDNSigned = false
	if err := verifyWireMDN(baseHdrs, baseMDN, "STATION-A", "<1@test>", "abc=, sha-256", unsignedExp); err == nil {
		t.Fatal("expected Signed mismatch")
	}
	untrustedMDN := *baseMDN
	untrustedMDN.VerifyResult.TrustedByPartner = false
	if err := verifyWireMDN(baseHdrs, &untrustedMDN, "STATION-A", "<1@test>", "abc=, sha-256", baseExp); err == nil {
		t.Fatal("expected untrusted MDN error")
	}
	if err := verifyWireMDN(baseHdrs, baseMDN, "STATION-A", "<1@test>", "wrong=, sha-256", baseExp); err == nil {
		t.Fatal("expected MIC mismatch error")
	}

	// 2. verifyHandshake + verifyEDISummary failure paths.
	mkHS := func() *handshakeEvent {
		type txItem = struct {
			STCode string `json:"st_code"`
		}
		hs := &handshakeEvent{
			AS2From: "SENDER",
		}
		hs.Checks.Encryption.OK = true
		hs.Checks.Encryption.Used = true
		hs.Checks.Encryption.Cipher = "aes256-cbc"
		hs.Checks.Compression.Used = true
		hs.Checks.Signature.Used = true
		hs.Checks.Signature.OK = true
		hs.Checks.Signature.Alg = "sha-256"
		hs.Checks.MIC.OK = true
		hs.Checks.MIC.CRLFWarning = false
		hs.Checks.MIC.RawWireMIC = "a"
		hs.Checks.MIC.CanonicalCRLFMIC = "a"
		hs.WebhookPreview.Data.EDISummary = &struct {
			Standard         string   `json:"standard"`
			Version          string   `json:"version"`
			ISAControlNumber string   `json:"isa_control_number"`
			TransactionSets  []txItem `json:"transaction_sets"`
		}{
			Standard: "X12", Version: "00501", ISAControlNumber: "000049182",
			TransactionSets: []txItem{{STCode: "850"}},
		}
		return hs
	}
	hs := mkHS()
	badChecks := []ExpectedOutput{
		{ExpectedAS2From: "OTHER"},
		{EncryptionOK: &falseV},
		{EncryptionUsed: &falseV},
		{EncryptionCipher: "3des-cbc"},
		{CompressionUsed: &falseV},
		{SignatureUsed: &falseV},
		{SignatureOK: &falseV},
		{SignatureAlg: "sha-512"},
		{MICOK: &falseV},
		{CRLFWarning: &trueV},
		{RawMICDiffersFromCanonical: true},
		{EDIStandard: "EDIFACT"},
		{EDIVersion: "00401"},
		{ISAControlNumber: "999999"},
		{STCodes: []string{"810"}},
	}
	for i, exp := range badChecks {
		if err := verifyHandshake(hs, exp); err == nil {
			t.Fatalf("badChecks[%d] unexpectedly passed", i)
		}
	}
	hs.WebhookPreview.Data.EDISummary = nil
	if err := verifyEDISummary(hs, ExpectedOutput{EDIStandard: "X12"}); err == nil {
		t.Fatal("expected nil edi_summary error")
	}

	// 3. Wire helper & HTTP helper error branches.
	if _, err := buildVectorWire(VectorSpec{WireKind: "bogus"}, pair.Cert, pair.Key, pair.Cert, "A", "B"); err == nil {
		t.Fatal("expected unknown wire_kind error")
	}
	if _, err := buildVectorWire(VectorSpec{PayloadFile: "missing.edi"}, pair.Cert, pair.Key, pair.Cert, "A", "B"); err == nil {
		t.Fatal("expected missing payload error")
	}
	if _, err := stripCertsFromSignedDataDER([]byte{0x01, 0x02}); err == nil {
		t.Fatal("expected invalid DER error")
	}
	if s := truncateForErr([]byte(strings.Repeat("x", 250))); len(s) != 203 || !strings.HasSuffix(s, "...") {
		t.Fatalf("unexpected truncateForErr output len=%d", len(s))
	}

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/loopback/sessions":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("down"))
		case strings.HasSuffix(r.URL.Path, "/partner-cert"):
			w.WriteHeader(http.StatusBadRequest)
		case strings.HasSuffix(r.URL.Path, "/simulate"):
			w.WriteHeader(http.StatusInternalServerError)
		case strings.HasSuffix(r.URL.Path, "/events"):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprint(w, ": comment\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"handshakes":[]}`)
		}
	}))
	defer errSrv.Close()
	c := errSrv.Client()
	ctx := context.Background()
	if _, err := allocateLoopbackSession(ctx, c, errSrv.URL); err == nil {
		t.Fatal("expected HTTP 503 error")
	}
	if err := setLoopbackPartnerCert(ctx, c, errSrv.URL, "S1", "tok1", "bad"); err == nil {
		t.Fatal("expected partner-cert HTTP 400 error")
	}
	if _, err := triggerLoopbackSimulate(ctx, c, errSrv.URL, "S1", "tok1", false); err == nil {
		t.Fatal("expected simulate HTTP 500 error")
	}
	if _, err := fetchHandshakeByMessageID(ctx, c, errSrv.URL, "S1", "tok1", "<m1>"); err == nil {
		t.Fatal("expected missing handshake error")
	}
	if err := runLoopbackSimulateSSE(ctx, c, errSrv.URL, "S1", "tok1", pair.Cert, ExpectedOutput{}); err == nil {
		t.Fatal("expected SSE closed-before-ready error")
	}

	// 4. Exercise runSingleVector failure paths + context cancellation in waitSSEEvent.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ch := make(chan sseFrame)
	if err := waitSSEEvent(cancelCtx, ch, "ready", nil); err == nil {
		t.Fatal("expected context canceled error in waitSSEEvent")
	}
	hsCh := make(chan sseFrame, 2)
	hsCh <- sseFrame{Event: "handshake", Data: "not-json"}
	hsCh <- sseFrame{Event: "handshake", Data: `{"wire_message_id":"<other>"}`}
	close(hsCh)
	var gotHS handshakeEvent
	if err := waitSSEHandshake(context.Background(), hsCh, "<want>", &gotHS); err == nil {
		t.Fatal("expected SSE closed error in waitSSEHandshake")
	}

	env := runEnv{
		mode:        "loopback",
		baseHost:    errSrv.URL,
		sessionID:   "S1",
		targetURL:   errSrv.URL + "/loop/S1",
		as2To:       "S1",
		defaultFrom: "SND",
		senderCert:  pair.Cert,
		senderKey:   pair.Key,
		partnerCert: pair.Cert,
	}
	if r := runSingleVector(ctx, c, env, VectorSpec{Mode: "loopback_simulate_sse"}); r.Status != "fail" {
		t.Fatalf("expected fail on simulate error, got %+v", r)
	}
	if r := runSingleVector(ctx, c, env, VectorSpec{WireKind: "certless_signed_data"}); r.Status != "fail" {
		t.Fatalf("expected fail on partner-cert upload error, got %+v", r)
	}
	if r := runSingleVector(ctx, c, env, VectorSpec{Cipher: "des"}); r.Status != "fail" {
		t.Fatalf("expected fail on invalid cipher buildVectorWire, got %+v", r)
	}
	env500 := env
	env500.targetURL = errSrv.URL + "/api/loopback/sessions" // returns 503
	if r := runSingleVector(ctx, c, env500, VectorSpec{PayloadFile: "x12_850_00501.edi", Sign: true, Encrypt: true, Expect: ExpectedOutput{HTTPStatus: 200}}); r.Status != "fail" {
		t.Fatalf("expected fail on HTTP 503, got %+v", r)
	}

	// Server returns valid signed MDN but misses handshake or fails verifyHandshake.
	goodMDNSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"session_id":"S1","handshakes":[{"wire_message_id":%q,"checks":{"encryption":{"ok":false}}}]}`, "<other>")
			return
		}
		ct, body, _ := as2.BuildMDN(as2.MDNOptions{
			AS2From: "S1", AS2To: "SND", OriginalMessageID: r.Header.Get("Message-ID"),
			Disposition: "processed", ReceivedContentMIC: "wrong=, sha-256", Sign: true, Cert: pair.Cert, PrivateKey: pair.Key,
		})
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write(body)
	}))
	defer goodMDNSrv.Close()
	envGood := env
	envGood.baseHost = goodMDNSrv.URL
	envGood.targetURL = goodMDNSrv.URL + "/loop/S1"
	if r := runSingleVector(ctx, goodMDNSrv.Client(), envGood, VectorSpec{
		PayloadFile: "x12_850_00501.edi", Sign: true, Encrypt: true, RequestSignedMDN: true,
		Expect: ExpectedOutput{HTTPStatus: 200, Dispositions: []string{"processed"}, MDNSigned: true, ExpectMICMatch: true},
	}); r.Status != "fail" {
		t.Fatalf("expected fail on verifyWireMDN MIC mismatch, got %+v", r)
	}
	if r := runSingleVector(ctx, goodMDNSrv.Client(), envGood, VectorSpec{
		PayloadFile: "x12_850_00501.edi", Sign: true, Encrypt: true, RequestSignedMDN: true,
		Expect: ExpectedOutput{HTTPStatus: 200, Dispositions: []string{"processed"}, MDNSigned: true, VerifyMDNSignature: true},
	}); r.Status != "fail" {
		t.Fatalf("expected fail on missing handshake in GET session, got %+v", r)
	}
}

func TestLoopbackSimulateSSEHappyPath(t *testing.T) {
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/loopback/sessions/S1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, _ := w.(http.Flusher)
			_, _ = fmt.Fprint(w, "event: ready\ndata: {\"session_id\":\"S1\"}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = fmt.Fprint(w, "event: handshake\ndata: {\"wire_message_id\":\"<sim-clean@test>\",\"checks\":{\"encryption\":{\"ok\":true,\"used\":true},\"compression\":{\"ok\":true,\"used\":true},\"signature\":{\"ok\":true,\"used\":true,\"alg\":\"sha-256\"},\"mic\":{\"ok\":true,\"crlf_warning\":false,\"raw_wire_mic\":\"AAA=, sha-256\",\"canonical_crlf_mic\":\"AAA=, sha-256\"}},\"webhook_preview\":{\"data\":{\"edi_summary\":{\"standard\":\"X12\",\"version\":\"00501\",\"isa_control_number\":\"000049182\",\"transaction_sets\":[{\"st_code\":\"850\"}]}}}}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			_, _ = fmt.Fprint(w, "event: handshake\ndata: {\"wire_message_id\":\"<sim-lf@test>\",\"checks\":{\"encryption\":{\"ok\":true,\"used\":true},\"compression\":{\"ok\":true,\"used\":true},\"signature\":{\"ok\":false,\"used\":true},\"mic\":{\"ok\":false,\"crlf_warning\":true,\"raw_wire_mic\":\"BBB=, sha-256\",\"canonical_crlf_mic\":\"AAA=, sha-256\"}}}\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		case "/api/loopback/sessions/S1/simulate":
			var req struct {
				InjectLFBug bool `json:"inject_lf_bug"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			msgID := "<sim-clean@test>"
			if req.InjectLFBug {
				msgID = "<sim-lf@test>"
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"http_status":200,"ok":true,"message_id":%q,"mdn":{"signed":true,"signature_verified":true}}`, msgID)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()

	exp := ExpectedOutput{
		EDIStandard:      "X12",
		EDIVersion:       "00501",
		ISAControlNumber: "000049182",
		STCodes:          []string{"850"},
	}
	if err := runLoopbackSimulateSSE(context.Background(), sseSrv.Client(), sseSrv.URL, "S1", "tok1", nil, exp); err != nil {
		t.Fatalf("runLoopbackSimulateSSE failed: %v", err)
	}
}

func TestRunInProcess(t *testing.T) {
	rep, err := RunInProcess(context.Background(), Config{})
	if err != nil {
		t.Fatalf("RunInProcess error: %v", err)
	}
	if rep.Failed != 0 || rep.Passed == 0 {
		t.Fatalf("expected all in-process vectors to pass, got passed=%d failed=%d", rep.Passed, rep.Failed)
	}
	// Exercise in-process HTTP error/edge branches.
	srv, c, err := newInProcessLoopbackServer()
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	resp, err := c.Get(srv.URL + "/api/loopback/sessions")
	if err != nil {
		t.Fatalf("GET /api/loopback/sessions failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405, got %d", resp.StatusCode)
	}
	resp, err = c.Get(srv.URL + "/api/loopback/sessions/WRONG")
	if err != nil {
		t.Fatalf("GET /api/loopback/sessions/WRONG failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
	req, err := http.NewRequest(http.MethodPut, srv.URL+"/api/loopback/sessions/LOOP-OFFLINE/partner-cert", strings.NewReader("bad-pem"))
	if err != nil {
		t.Fatalf("NewRequest PUT partner-cert failed: %v", err)
	}
	resp, err = c.Do(req)
	if err != nil {
		t.Fatalf("PUT partner-cert failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	resp, err = c.Get(srv.URL + "/api/loopback/sessions/LOOP-OFFLINE/unknown")
	if err != nil {
		t.Fatalf("GET /api/loopback/sessions/LOOP-OFFLINE/unknown failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
	resp, err = c.Get(srv.URL + "/loop/WRONG")
	if err != nil {
		t.Fatalf("GET /loop/WRONG failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 on headerless /loop/ request, got %d", resp.StatusCode)
	}
	ln := newInMemListener("test.local:80")
	if got := ln.Addr().Network(); got != "inmem" {
		t.Fatalf("ln.Addr().Network() = %q, want %q", got, "inmem")
	}
	if got := ln.Addr().String(); got != "test.local:80" {
		t.Fatalf("ln.Addr().String() = %q, want %q", got, "test.local:80")
	}
	conn, err := ln.DialContext(context.Background(), "tcp", "other:80")
	if err != nil {
		t.Fatalf("ln.DialContext failed: %v", err)
	}
	_ = conn.Close()
	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close failed: %v", err)
	}
	if _, err := ln.DialContext(context.Background(), "tcp", "other:80"); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ln.DialContext after Close = %v, want net.ErrClosed", err)
	}
	if _, err := RunInProcess(context.Background(), Config{Filter: "[bad"}); err == nil {
		t.Fatal("expected invalid filter regex error")
	}
}
