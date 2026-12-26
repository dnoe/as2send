package conformance

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
	"github.com/dnoe/as2send/pkg/x12"
)

type inMemAddr string

func (a inMemAddr) Network() string { return "inmem" }
func (a inMemAddr) String() string  { return string(a) }

// inMemListener is an in-memory net.Listener backed by net.Pipe so httptest.Server
// executes 100% in-process with zero TCP sockets or external network dialing.
type inMemListener struct {
	addr   inMemAddr
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newInMemListener(addr string) *inMemListener {
	return &inMemListener{
		addr:   inMemAddr(addr),
		ch:     make(chan net.Conn, 16),
		closed: make(chan struct{}),
	}
}

func (l *inMemListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *inMemListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *inMemListener) Addr() net.Addr { return l.addr }

func (l *inMemListener) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	select {
	case l.ch <- serverConn:
		return clientConn, nil
	case <-l.closed:
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, net.ErrClosed
	case <-ctx.Done():
		_ = clientConn.Close()
		_ = serverConn.Close()
		return nil, ctx.Err()
	}
}

type inProcessLoopback struct {
	sessionID   string
	station     *certs.CertPair
	demoPartner *certs.CertPair
	mu          sync.Mutex
	partnerCert *x509.Certificate
	handshakes  []handshakeEvent
	subs        map[chan handshakeEvent]struct{}
}

func newInProcessLoopbackServer() (*httptest.Server, *http.Client, error) {
	station, err := certs.GenerateRSACertPair("LOOP-OFFLINE.as2send.local", 30)
	if err != nil {
		return nil, nil, fmt.Errorf("generate station cert: %w", err)
	}
	demoPartner, err := certs.GenerateRSACertPair("DEMO-SUPPLIER.as2send.local", 30)
	if err != nil {
		return nil, nil, fmt.Errorf("generate demo partner cert: %w", err)
	}
	lp := &inProcessLoopback{
		sessionID:   "LOOP-OFFLINE",
		station:     station,
		demoPartner: demoPartner,
		subs:        make(map[chan handshakeEvent]struct{}),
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
			"session_id":       lp.sessionID,
			"as2_id":           lp.sessionID,
			"inbound_url":      "/loop/" + lp.sessionID,
			"station_cert_pem": string(lp.station.CertPEM),
		})
	})

	mux.HandleFunc("/api/loopback/sessions/", func(w http.ResponseWriter, r *http.Request) {
		rest := strings.TrimPrefix(r.URL.Path, "/api/loopback/sessions/")
		parts := strings.Split(strings.Trim(rest, "/"), "/")
		if len(parts) == 0 || parts[0] != lp.sessionID {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 1 {
			lp.mu.Lock()
			snap := append([]handshakeEvent(nil), lp.handshakes...)
			lp.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"session_id":       lp.sessionID,
				"as2_id":           lp.sessionID,
				"inbound_url":      "/loop/" + lp.sessionID,
				"station_cert_pem": string(lp.station.CertPEM),
				"handshakes":       snap,
			})
			return
		}
		switch parts[1] {
		case "partner-cert":
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
			txt := strings.TrimSpace(string(raw))
			if txt == "" {
				lp.mu.Lock()
				lp.partnerCert = nil
				lp.mu.Unlock()
				w.WriteHeader(http.StatusOK)
				return
			}
			cert, err := certs.LoadCertBytes([]byte(txt))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			lp.mu.Lock()
			lp.partnerCert = cert
			lp.mu.Unlock()
			w.WriteHeader(http.StatusOK)

		case "events":
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			ch := make(chan handshakeEvent, 16)
			lp.mu.Lock()
			lp.subs[ch] = struct{}{}
			lp.mu.Unlock()
			defer func() {
				lp.mu.Lock()
				delete(lp.subs, ch)
				lp.mu.Unlock()
			}()
			_, _ = fmt.Fprintf(w, "event: ready\ndata: {\"session_id\":%q}\n\n", lp.sessionID)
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
			edi, err := LoadPayload("x12_850_00501.edi")
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			hdrs, body, _, err := as2.BuildOutbound(as2.OutboundOptions{
				AS2From:            "DEMO-SUPPLIER",
				AS2To:              lp.sessionID,
				Payload:            edi,
				PayloadContentType: "application/edi-x12",
				PayloadFilename:    "po_850.edi",
				Sign:               true,
				HashAlg:            "sha-256",
				Encrypt:            true,
				CipherAlg:          as2.CipherAES256CBC,
				Compress:           true,
				RequestSignedMDN:   true,
				SenderCert:         lp.demoPartner.Cert,
				SenderKey:          lp.demoPartner.Key,
				PartnerCert:        lp.station.Cert,
				InjectBareLF:       req.InjectLFBug,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			res, hs, err := lp.processAndRecord(hdrs, body)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			mdnParsed, _ := as2.ParseMDN(res.MDNContentType, res.MDNBody, lp.station.Cert)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":            true,
				"message_id":    hs.WireMessageID,
				"inject_lf_bug": req.InjectLFBug,
				"http_status":   http.StatusOK,
				"mdn":           mdnParsed,
			})
		default:
			http.NotFound(w, r)
		}
	})

	mux.HandleFunc("/loop/", func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		res, _, err := lp.processAndRecord(r.Header, rawBody)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("MIME-Version", "1.0")
		w.Header().Set("AS2-Version", "1.2")
		w.Header().Set("AS2-From", as2.QuoteAS2Name(lp.sessionID))
		w.Header().Set("AS2-To", as2.QuoteAS2Name(res.AS2From))
		w.Header().Set("Message-ID", res.MDNMessageID)
		w.Header().Set("Content-Type", res.MDNContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(res.MDNBody)
	})

	ln := newInMemListener("inprocess.as2send.local:80")
	srv := httptest.NewUnstartedServer(mux)
	srv.Listener = ln
	srv.Start()

	tr := &http.Transport{
		DialContext: ln.DialContext,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return srv, client, nil
}

func (lp *inProcessLoopback) processAndRecord(hdrs http.Header, rawBody []byte) (*as2.InboundResult, handshakeEvent, error) {
	lp.mu.Lock()
	pc := lp.partnerCert
	lp.mu.Unlock()

	start := time.Now()
	res, err := as2.ProcessInbound(as2.InboundRequest{
		Headers:      hdrs,
		RawBody:      rawBody,
		StationCert:  lp.station.Cert,
		StationKey:   lp.station.Key,
		PartnerCert:  pc,
		LoopbackMode: true,
	})
	if err != nil {
		return nil, handshakeEvent{}, err
	}

	isNeg := as2.IsErrorDisposition(res.Disposition)
	crlfWarn := (res.Signed && !res.SignatureVerify.Verified && res.CanonicalSigPassed) || (!res.SignatureVerify.Verified && res.DualMIC.CRLFViolation)
	micOK := !crlfWarn && (!res.Signed || res.SignatureVerify.Verified)
	encOK := res.Disposition != "processed/Error: decryption-failed"

	var hs handshakeEvent
	hs.ReceivedAt = time.Now().UTC()
	hs.LatencyMs = time.Since(start).Milliseconds()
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

	lp.mu.Lock()
	lp.handshakes = append(lp.handshakes, hs)
	for ch := range lp.subs {
		select {
		case ch <- hs:
		default:
		}
	}
	lp.mu.Unlock()
	return res, hs, nil
}

// RunInProcess executes the full RFC 4130 conformance suite against an ephemeral
// in-process httptest.Server wrapping pkg/as2.ProcessInbound over in-memory pipes,
// performing zero outbound TCP or external network connections.
func RunInProcess(ctx context.Context, cfg Config) (*Report, error) {
	srv, client, err := newInProcessLoopbackServer()
	if err != nil {
		return nil, err
	}
	defer func() {
		client.CloseIdleConnections()
		srv.CloseClientConnections()
		srv.Close()
	}()
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	client.Timeout = cfg.Timeout
	cfg.Host = srv.URL
	cfg.DirectURL = ""
	cfg.HTTPClient = client
	rep, err := Run(ctx, cfg)
	if err != nil {
		return nil, err
	}
	rep.Target = "in-process"
	return rep, nil
}
