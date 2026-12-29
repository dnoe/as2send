package conformance

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
)

const DefaultHost = "https://as2hook.dev"

// Config configures an end-to-end RFC 4130 conformance run.
type Config struct {
	Host           string
	DirectURL      string
	AS2To          string
	AS2From        string
	PartnerCertPEM []byte
	SenderCert     *x509.Certificate
	SenderKey      crypto.PrivateKey
	Filter         string
	Timeout        time.Duration
	HTTPClient     *http.Client
	ExtraHeaders   map[string]string
}

// VectorResult captures the outcome of executing one golden vector.
type VectorResult struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Status      string   `json:"status"` // "pass", "fail", "skip"
	DurationMs  int64    `json:"duration_ms"`
	HTTPStatus  int      `json:"http_status,omitempty"`
	Disposition string   `json:"disposition,omitempty"`
	MessageID   string   `json:"message_id,omitempty"`
	Details     []string `json:"details,omitempty"`
	Error       string   `json:"error,omitempty"`
}

// Report summarizes a complete conformance suite run.
type Report struct {
	Target     string         `json:"target"`
	Mode       string         `json:"mode"` // "loopback" or "direct"
	SessionID  string         `json:"session_id,omitempty"`
	StartedAt  time.Time      `json:"started_at"`
	DurationMs int64          `json:"duration_ms"`
	Passed     int            `json:"passed"`
	Failed     int            `json:"failed"`
	Skipped    int            `json:"skipped"`
	Results    []VectorResult `json:"results"`
}

type loopbackSessionResp struct {
	SessionID      string           `json:"session_id"`
	SessionToken   string           `json:"session_token,omitempty"`
	AS2ID          string           `json:"as2_id"`
	InboundURL     string           `json:"inbound_url"`
	StationCertPEM string           `json:"station_cert_pem"`
	Handshakes     []handshakeEvent `json:"handshakes,omitempty"`
}

type handshakeEvent struct {
	ReceivedAt     time.Time       `json:"received_at"`
	LatencyMs      int64           `json:"latency_ms"`
	WireMessageID  string          `json:"wire_message_id"`
	AS2From        string          `json:"as2_from"`
	AS2To          string          `json:"as2_to"`
	Checks         handshakeChecks `json:"checks"`
	WebhookPreview webhookPreview  `json:"webhook_preview"`
	Error          string          `json:"error,omitempty"`
}

type handshakeChecks struct {
	Encryption struct {
		OK     bool   `json:"ok"`
		Used   bool   `json:"used"`
		Cipher string `json:"cipher"`
	} `json:"encryption"`
	Compression struct {
		OK   bool `json:"ok"`
		Used bool `json:"used"`
	} `json:"compression"`
	Signature struct {
		OK   bool   `json:"ok"`
		Used bool   `json:"used"`
		Alg  string `json:"alg"`
	} `json:"signature"`
	MIC struct {
		OK               bool   `json:"ok"`
		CRLFWarning      bool   `json:"crlf_warning"`
		RawWireMIC       string `json:"raw_wire_mic"`
		CanonicalCRLFMIC string `json:"canonical_crlf_mic"`
	} `json:"mic"`
	MDN struct {
		StatusCode  int    `json:"status_code"`
		Signed      bool   `json:"signed"`
		Disposition string `json:"disposition"`
	} `json:"mdn"`
}

type webhookPreview struct {
	Data struct {
		EDISummary *struct {
			Standard         string `json:"standard"`
			Version          string `json:"version"`
			ISAControlNumber string `json:"isa_control_number"`
			TransactionSets  []struct {
				STCode string `json:"st_code"`
			} `json:"transaction_sets"`
		} `json:"edi_summary"`
	} `json:"data"`
}

type simulateResponse struct {
	OK          bool           `json:"ok"`
	MessageID   string         `json:"message_id"`
	InjectLFBug bool           `json:"inject_lf_bug"`
	HTTPStatus  int            `json:"http_status"`
	MDN         *as2.ParsedMDN `json:"mdn"`
}

// ResolveSameOriginURL resolves rawURL against baseHost and rejects any URL
// whose scheme, userinfo, or origin differs from baseHost (preventing cross-origin SSRF,
// userinfo Authorization injection, or HTTPS-to-HTTP downgrades).
func ResolveSameOriginURL(baseHost, rawURL string) (string, error) {
	base, err := url.Parse(strings.TrimSpace(baseHost))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return "", fmt.Errorf("invalid base host %q", baseHost)
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("empty URL")
	}
	target, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse URL %q: %w", rawURL, err)
	}
	if !target.IsAbs() {
		target = base.ResolveReference(target)
	}
	if target.User != nil {
		return "", errors.New("URL must not contain userinfo")
	}
	if !strings.EqualFold(target.Scheme, base.Scheme) {
		return "", fmt.Errorf("scheme mismatch: got %s, want %s", target.Scheme, base.Scheme)
	}
	normPort := func(u *url.URL) string {
		if p := u.Port(); p != "" {
			return p
		}
		if strings.EqualFold(u.Scheme, "https") {
			return "443"
		}
		return "80"
	}
	bHost := strings.ToLower(base.Hostname())
	tHost := strings.ToLower(target.Hostname())
	samePort := normPort(base) == normPort(target)
	sameHost := tHost == bHost && samePort
	apiSubdomain := !strings.Contains(base.Host, ":") && tHost == "api."+bHost && samePort
	if !sameHost && !apiSubdomain {
		return "", fmt.Errorf("origin mismatch: got %s://%s, want %s://%s", target.Scheme, target.Host, base.Scheme, base.Host)
	}
	return target.String(), nil
}

// Run executes the embedded RFC 4130 golden test vectors against a loopback host
// (like https://as2hook.dev) or a direct RFC 4130 AS2 endpoint.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else {
		c := *client
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &c
	}
	as2From := strings.TrimSpace(cfg.AS2From)
	if as2From == "" {
		as2From = "AS2SEND-CONFORMANCE"
	}

	var filterRe *regexp.Regexp
	if strings.TrimSpace(cfg.Filter) != "" {
		re, err := regexp.Compile(cfg.Filter)
		if err != nil {
			return nil, fmt.Errorf("invalid filter regex %q: %w", cfg.Filter, err)
		}
		filterRe = re
	}

	senderCert, senderKey := cfg.SenderCert, cfg.SenderKey
	if senderCert == nil || senderKey == nil {
		pair, err := certs.GenerateRSACertPair(as2From+".as2send", 30)
		if err != nil {
			return nil, fmt.Errorf("generate ephemeral sender cert: %w", err)
		}
		senderCert, senderKey = pair.Cert, pair.Key
	}
	senderCertPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: senderCert.Raw}))

	vectors, err := LoadVectors()
	if err != nil {
		return nil, err
	}

	started := time.Now().UTC()
	rep := &Report{StartedAt: started}

	var baseHost, targetURL, as2To, sessionID, sessionToken string
	var partnerCert *x509.Certificate

	if strings.TrimSpace(cfg.DirectURL) != "" {
		rep.Mode = "direct"
		rep.Target = strings.TrimSpace(cfg.DirectURL)
		targetURL = rep.Target
		as2To = strings.TrimSpace(cfg.AS2To)
		if as2To == "" {
			return nil, errors.New("AS2To is required in direct mode")
		}
		if len(cfg.PartnerCertPEM) == 0 {
			return nil, errors.New("PartnerCertPEM is required in direct mode")
		}
		cert, err := certs.LoadCertBytes(cfg.PartnerCertPEM)
		if err != nil {
			return nil, fmt.Errorf("parse partner certificate: %w", err)
		}
		partnerCert = cert
	} else {
		rep.Mode = "loopback"
		host := strings.TrimRight(strings.TrimSpace(cfg.Host), "/")
		if host == "" {
			host = DefaultHost
		}
		baseHost = host
		rep.Target = baseHost

		sess, err := allocateLoopbackSession(ctx, client, baseHost)
		if err != nil {
			return nil, err
		}
		sessionID = sess.SessionID
		sessionToken = sess.SessionToken
		rep.SessionID = sessionID
		as2To = sess.AS2ID
		if as2To == "" {
			as2To = sess.SessionID
		}
		targetURL, err = ResolveSameOriginURL(baseHost, sess.InboundURL)
		if err != nil {
			return nil, fmt.Errorf("invalid loopback inbound_url: %w", err)
		}
		cert, err := certs.LoadCertBytes([]byte(sess.StationCertPEM))
		if err != nil {
			return nil, fmt.Errorf("parse station certificate from loopback session: %w", err)
		}
		partnerCert = cert
	}

	for _, v := range vectors {
		if filterRe != nil && !filterRe.MatchString(v.ID) {
			continue
		}
		vStart := time.Now()
		var vr VectorResult
		if rep.Mode == "direct" && v.LoopbackOnly {
			vr = VectorResult{
				ID:          v.ID,
				Description: v.Description,
				Status:      "skip",
				Details:     []string{"skipped in direct mode (requires loopback session API)"},
			}
		} else {
			vr = runSingleVector(ctx, client, runEnv{
				mode:          rep.Mode,
				baseHost:      baseHost,
				sessionID:     sessionID,
				sessionToken:  sessionToken,
				targetURL:     targetURL,
				as2To:         as2To,
				defaultFrom:   as2From,
				senderCert:    senderCert,
				senderKey:     senderKey,
				senderCertPEM: senderCertPEM,
				partnerCert:   partnerCert,
				extraHeaders:  cfg.ExtraHeaders,
			}, v)
		}
		vr.DurationMs = time.Since(vStart).Milliseconds()
		rep.Results = append(rep.Results, vr)
		switch vr.Status {
		case "pass":
			rep.Passed++
		case "fail":
			rep.Failed++
		case "skip":
			rep.Skipped++
		}
	}

	rep.DurationMs = time.Since(started).Milliseconds()
	return rep, nil
}

type runEnv struct {
	mode          string
	baseHost      string
	sessionID     string
	sessionToken  string
	targetURL     string
	as2To         string
	defaultFrom   string
	senderCert    *x509.Certificate
	senderKey     crypto.PrivateKey
	senderCertPEM string
	partnerCert   *x509.Certificate
	extraHeaders  map[string]string
}

func runSingleVector(ctx context.Context, client *http.Client, env runEnv, v VectorSpec) VectorResult {
	res := VectorResult{
		ID:          v.ID,
		Description: v.Description,
		Status:      "pass",
	}

	if v.Mode == "loopback_simulate_sse" {
		if err := runLoopbackSimulateSSE(ctx, client, env.baseHost, env.sessionID, env.sessionToken, env.partnerCert, v.Expect); err != nil {
			res.Status = "fail"
			res.Error = err.Error()
		}
		return res
	}

	if env.mode == "loopback" && v.WireKind == "certless_signed_data" {
		if err := setLoopbackPartnerCert(ctx, client, env.baseHost, env.sessionID, env.sessionToken, env.senderCertPEM); err != nil {
			res.Status = "fail"
			res.Error = fmt.Sprintf("upload partner cert: %v", err)
			return res
		}
		defer func() {
			_ = setLoopbackPartnerCert(ctx, client, env.baseHost, env.sessionID, env.sessionToken, "")
		}()
	}

	built, err := buildVectorWire(v, env.senderCert, env.senderKey, env.partnerCert, env.defaultFrom, env.as2To)
	if err != nil {
		res.Status = "fail"
		res.Error = fmt.Sprintf("build wire message: %v", err)
		return res
	}
	res.MessageID = built.MessageID

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, env.targetURL, bytes.NewReader(built.Body))
	if err != nil {
		res.Status = "fail"
		res.Error = fmt.Sprintf("create POST request: %v", err)
		return res
	}
	for k, vals := range built.Headers {
		for _, val := range vals {
			req.Header.Add(k, val)
		}
	}
	for k, val := range env.extraHeaders {
		req.Header.Set(k, val)
	}

	resp, err := client.Do(req)
	if err != nil {
		res.Status = "fail"
		res.Error = fmt.Sprintf("POST %s: %v", env.targetURL, err)
		return res
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		res.Status = "fail"
		res.Error = fmt.Sprintf("read HTTP response: %v", err)
		return res
	}
	res.HTTPStatus = resp.StatusCode

	if v.Expect.HTTPStatus > 0 && resp.StatusCode != v.Expect.HTTPStatus {
		res.Status = "fail"
		res.Error = fmt.Sprintf("HTTP status %d, want %d (body=%s)", resp.StatusCode, v.Expect.HTTPStatus, truncateForErr(respBody))
		return res
	}

	mdn, err := as2.ParseMDN(resp.Header.Get("Content-Type"), respBody, env.partnerCert)
	if err != nil {
		res.Status = "fail"
		res.Error = fmt.Sprintf("parse returned MDN: %v", err)
		return res
	}
	res.Disposition = mdn.Disposition

	if err := verifyWireMDN(resp.Header, mdn, env.as2To, built.MessageID, built.ComputedMIC, v.Expect); err != nil {
		res.Status = "fail"
		res.Error = err.Error()
		return res
	}

	if env.mode == "loopback" {
		hs, err := fetchHandshakeByMessageID(ctx, client, env.baseHost, env.sessionID, env.sessionToken, built.MessageID)
		if err != nil {
			res.Status = "fail"
			res.Error = err.Error()
			return res
		}
		if err := verifyHandshake(hs, v.Expect); err != nil {
			res.Status = "fail"
			res.Error = err.Error()
			return res
		}
	}

	return res
}

func verifyWireMDN(hdrs http.Header, mdn *as2.ParsedMDN, expectedAS2From, msgID, computedMIC string, exp ExpectedOutput) error {
	if mdnFrom := as2.UnquoteAS2Name(hdrs.Get("AS2-From")); mdnFrom != "" && expectedAS2From != "" {
		if !strings.EqualFold(mdnFrom, expectedAS2From) {
			return fmt.Errorf("MDN AS2-From header %q does not match %q", mdnFrom, expectedAS2From)
		}
	}
	if !strings.EqualFold(strings.TrimSpace(mdn.OriginalMessageID), msgID) {
		return fmt.Errorf("MDN Original-Message-ID %q != sent %q", mdn.OriginalMessageID, msgID)
	}
	if isErr := as2.IsErrorDisposition(mdn.Disposition); isErr != exp.IsErrorDisposition {
		return fmt.Errorf("MDN disposition %q error=%v, want error=%v", mdn.Disposition, isErr, exp.IsErrorDisposition)
	}
	if len(exp.Dispositions) > 0 {
		dispLower := strings.ToLower(mdn.Disposition)
		matched := false
		for _, want := range exp.Dispositions {
			if strings.Contains(dispLower, strings.ToLower(want)) {
				matched = true
				break
			}
		}
		if !matched {
			return fmt.Errorf("MDN disposition %q does not contain any of %v", mdn.Disposition, exp.Dispositions)
		}
	}
	if mdn.Signed != exp.MDNSigned {
		return fmt.Errorf("MDN signed=%v, want %v", mdn.Signed, exp.MDNSigned)
	}
	if exp.VerifyMDNSignature {
		if !mdn.SignatureVerified || !mdn.VerifyResult.TrustedByPartner {
			return fmt.Errorf("MDN signature verification failed (verified=%v trusted=%v err=%s)",
				mdn.SignatureVerified, mdn.VerifyResult.TrustedByPartner, mdn.SignatureError)
		}
	}
	if exp.ExpectMICMatch && !as2.MICsEqual(mdn.ReceivedMIC, computedMIC) {
		return fmt.Errorf("MDN Received-Content-MIC %q != computed %q", mdn.ReceivedMIC, computedMIC)
	}
	return nil
}

func verifyHandshake(hs *handshakeEvent, exp ExpectedOutput) error {
	if exp.ExpectedAS2From != "" && !strings.EqualFold(as2.UnquoteAS2Name(hs.AS2From), exp.ExpectedAS2From) {
		return fmt.Errorf("loopback handshake as2_from=%q, want %q", hs.AS2From, exp.ExpectedAS2From)
	}
	if exp.EncryptionOK != nil && hs.Checks.Encryption.OK != *exp.EncryptionOK {
		return fmt.Errorf("loopback checks.encryption.ok=%v, want %v", hs.Checks.Encryption.OK, *exp.EncryptionOK)
	}
	if exp.EncryptionUsed != nil && hs.Checks.Encryption.Used != *exp.EncryptionUsed {
		return fmt.Errorf("loopback checks.encryption.used=%v, want %v", hs.Checks.Encryption.Used, *exp.EncryptionUsed)
	}
	if exp.EncryptionCipher != "" && hs.Checks.Encryption.Cipher != exp.EncryptionCipher {
		return fmt.Errorf("loopback checks.encryption.cipher=%q, want %q", hs.Checks.Encryption.Cipher, exp.EncryptionCipher)
	}
	if exp.CompressionUsed != nil && hs.Checks.Compression.Used != *exp.CompressionUsed {
		return fmt.Errorf("loopback checks.compression.used=%v, want %v", hs.Checks.Compression.Used, *exp.CompressionUsed)
	}
	if exp.SignatureUsed != nil && hs.Checks.Signature.Used != *exp.SignatureUsed {
		return fmt.Errorf("loopback checks.signature.used=%v, want %v", hs.Checks.Signature.Used, *exp.SignatureUsed)
	}
	if exp.SignatureOK != nil && hs.Checks.Signature.OK != *exp.SignatureOK {
		return fmt.Errorf("loopback checks.signature.ok=%v, want %v", hs.Checks.Signature.OK, *exp.SignatureOK)
	}
	if exp.SignatureAlg != "" && hs.Checks.Signature.Alg != exp.SignatureAlg {
		return fmt.Errorf("loopback checks.signature.alg=%q, want %q", hs.Checks.Signature.Alg, exp.SignatureAlg)
	}
	if exp.MICOK != nil && hs.Checks.MIC.OK != *exp.MICOK {
		return fmt.Errorf("loopback checks.mic.ok=%v, want %v", hs.Checks.MIC.OK, *exp.MICOK)
	}
	if exp.CRLFWarning != nil && hs.Checks.MIC.CRLFWarning != *exp.CRLFWarning {
		return fmt.Errorf("loopback checks.mic.crlf_warning=%v, want %v", hs.Checks.MIC.CRLFWarning, *exp.CRLFWarning)
	}
	if exp.RawMICDiffersFromCanonical && hs.Checks.MIC.RawWireMIC == hs.Checks.MIC.CanonicalCRLFMIC {
		return fmt.Errorf("expected raw_wire_mic (%q) != canonical_crlf_mic", hs.Checks.MIC.RawWireMIC)
	}
	return verifyEDISummary(hs, exp)
}

func verifyEDISummary(hs *handshakeEvent, exp ExpectedOutput) error {
	if exp.EDIStandard == "" && exp.EDIVersion == "" && exp.ISAControlNumber == "" && len(exp.STCodes) == 0 {
		return nil
	}
	sum := hs.WebhookPreview.Data.EDISummary
	if sum == nil {
		return errors.New("loopback webhook_preview.data.edi_summary is nil")
	}
	if exp.EDIStandard != "" && sum.Standard != exp.EDIStandard {
		return fmt.Errorf("edi_summary.standard=%q, want %q", sum.Standard, exp.EDIStandard)
	}
	if exp.EDIVersion != "" && sum.Version != exp.EDIVersion {
		return fmt.Errorf("edi_summary.version=%q, want %q", sum.Version, exp.EDIVersion)
	}
	if exp.ISAControlNumber != "" && sum.ISAControlNumber != exp.ISAControlNumber {
		return fmt.Errorf("edi_summary.isa_control_number=%q, want %q", sum.ISAControlNumber, exp.ISAControlNumber)
	}
	if len(exp.STCodes) > 0 {
		got := make([]string, 0, len(sum.TransactionSets))
		for _, tx := range sum.TransactionSets {
			got = append(got, tx.STCode)
		}
		if strings.Join(got, ",") != strings.Join(exp.STCodes, ",") {
			return fmt.Errorf("edi_summary st_codes=%v, want %v", got, exp.STCodes)
		}
	}
	return nil
}

func allocateLoopbackSession(ctx context.Context, client *http.Client, baseHost string) (*loopbackSessionResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseHost+"/api/loopback/sessions", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("allocate loopback session on %s: %w", baseHost, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("POST /api/loopback/sessions HTTP %d: %s", resp.StatusCode, truncateForErr(raw))
	}
	var sess loopbackSessionResp
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, fmt.Errorf("decode loopback session JSON: %w", err)
	}
	return &sess, nil
}

func setLoopbackPartnerCert(ctx context.Context, client *http.Client, baseHost, sessionID, sessionToken, pemText string) error {
	url := fmt.Sprintf("%s/api/loopback/sessions/%s/partner-cert", baseHost, sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, strings.NewReader(pemText))
	if err != nil {
		return err
	}
	if sessionToken != "" {
		req.Header.Set("X-Loopback-Session-Token", sessionToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("PUT %s HTTP %d: %s", url, resp.StatusCode, truncateForErr(raw))
	}
	return nil
}

func fetchHandshakeByMessageID(ctx context.Context, client *http.Client, baseHost, sessionID, sessionToken, msgID string) (*handshakeEvent, error) {
	url := fmt.Sprintf("%s/api/loopback/sessions/%s", baseHost, sessionID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if sessionToken != "" {
		req.Header.Set("X-Loopback-Session-Token", sessionToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s HTTP %d: %s", url, resp.StatusCode, truncateForErr(raw))
	}
	var sess loopbackSessionResp
	if err := json.Unmarshal(raw, &sess); err != nil {
		return nil, fmt.Errorf("decode session inspection JSON: %w", err)
	}
	for i := len(sess.Handshakes) - 1; i >= 0; i-- {
		if strings.EqualFold(strings.TrimSpace(sess.Handshakes[i].WireMessageID), strings.TrimSpace(msgID)) {
			hs := sess.Handshakes[i]
			return &hs, nil
		}
	}
	return nil, fmt.Errorf("handshake for Message-ID %q not recorded in loopback session %s", msgID, sessionID)
}

type sseFrame struct {
	Event string
	Data  string
	Err   error
}

func runLoopbackSimulateSSE(ctx context.Context, client *http.Client, baseHost, sessionID, sessionToken string, partnerCert *x509.Certificate, exp ExpectedOutput) error {
	sseCtx, sseCancel := context.WithTimeout(ctx, 20*time.Second)
	defer sseCancel()

	eventsURL := fmt.Sprintf("%s/api/loopback/sessions/%s/events", baseHost, sessionID)
	sseReq, err := http.NewRequestWithContext(sseCtx, http.MethodGet, eventsURL, nil)
	if err != nil {
		return err
	}
	if sessionToken != "" {
		sseReq.Header.Set("X-Loopback-Session-Token", sessionToken)
	}
	sseResp, err := client.Do(sseReq)
	if err != nil {
		return fmt.Errorf("connect SSE %s: %w", eventsURL, err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s HTTP %d", eventsURL, sseResp.StatusCode)
	}

	frames := make(chan sseFrame, 32)
	go readSSEStream(sseCtx, sseResp.Body, frames)

	if err := waitSSEEvent(sseCtx, frames, "ready", nil); err != nil {
		return fmt.Errorf("wait SSE ready: %w", err)
	}

	for _, injectLF := range []bool{false, true} {
		simResp, err := triggerLoopbackSimulate(sseCtx, client, baseHost, sessionID, sessionToken, injectLF)
		if err != nil {
			return err
		}
		if simResp.HTTPStatus != http.StatusOK || !simResp.OK || simResp.MDN == nil {
			return fmt.Errorf("simulate(inject_lf=%v) bad response: %+v", injectLF, simResp)
		}
		if simResp.MDN.Signed && !simResp.MDN.SignatureVerified {
			return fmt.Errorf("simulate(inject_lf=%v) returned unverified MDN signature", injectLF)
		}

		var hs handshakeEvent
		if err := waitSSEHandshake(sseCtx, frames, simResp.MessageID, &hs); err != nil {
			return fmt.Errorf("SSE handshake for inject_lf=%v (%s): %w", injectLF, simResp.MessageID, err)
		}
		trueVal, falseVal := true, false
		if !injectLF {
			err = verifyHandshake(&hs, ExpectedOutput{
				EncryptionUsed:   &trueVal,
				CompressionUsed:  &trueVal,
				SignatureUsed:    &trueVal,
				SignatureOK:      &trueVal,
				SignatureAlg:     "sha-256",
				MICOK:            &trueVal,
				CRLFWarning:      &falseVal,
				EDIStandard:      exp.EDIStandard,
				EDIVersion:       exp.EDIVersion,
				ISAControlNumber: exp.ISAControlNumber,
				STCodes:          exp.STCodes,
			})
		} else {
			err = verifyHandshake(&hs, ExpectedOutput{
				EncryptionUsed:             &trueVal,
				CompressionUsed:            &trueVal,
				SignatureUsed:              &trueVal,
				SignatureOK:                &falseVal,
				MICOK:                      &falseVal,
				CRLFWarning:                &trueVal,
				RawMICDiffersFromCanonical: true,
			})
		}
		if err != nil {
			return fmt.Errorf("simulate(inject_lf=%v): %w", injectLF, err)
		}
	}
	return nil
}

func triggerLoopbackSimulate(ctx context.Context, client *http.Client, baseHost, sessionID, sessionToken string, injectLF bool) (*simulateResponse, error) {
	url := fmt.Sprintf("%s/api/loopback/sessions/%s/simulate", baseHost, sessionID)
	payload, _ := json.Marshal(map[string]bool{"inject_lf_bug": injectLF})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if sessionToken != "" {
		req.Header.Set("X-Loopback-Session-Token", sessionToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("POST %s HTTP %d: %s", url, resp.StatusCode, truncateForErr(raw))
	}
	var out simulateResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode simulate response: %w", err)
	}
	return &out, nil
}

const maxSSEDataBytes = 1 << 20

func readSSEStream(ctx context.Context, r io.Reader, out chan<- sseFrame) {
	defer close(out)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxSSEDataBytes)
	var curEvent string
	var dataLines []string
	dataBytes := 0
	send := func(f sseFrame) bool {
		select {
		case out <- f:
			return true
		case <-ctx.Done():
			return false
		}
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if curEvent != "" || len(dataLines) > 0 {
				if !send(sseFrame{Event: curEvent, Data: strings.Join(dataLines, "\n")}) {
					return
				}
				curEvent = ""
				dataLines = nil
				dataBytes = 0
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			chunk := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			dataBytes += len(chunk) + 1
			if dataBytes > maxSSEDataBytes {
				send(sseFrame{Err: errors.New("SSE event data exceeds 1 MiB limit")})
				return
			}
			dataLines = append(dataLines, chunk)
		}
	}
	if err := sc.Err(); err != nil {
		send(sseFrame{Err: err})
	}
}

func waitSSEEvent(ctx context.Context, frames <-chan sseFrame, wantEvent string, dest *string) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case f, ok := <-frames:
			if !ok {
				return fmt.Errorf("SSE stream closed before %q", wantEvent)
			}
			if f.Err != nil {
				return f.Err
			}
			if f.Event == wantEvent {
				if dest != nil {
					*dest = f.Data
				}
				return nil
			}
		}
	}
}

func waitSSEHandshake(ctx context.Context, frames <-chan sseFrame, msgID string, dest *handshakeEvent) error {
	for {
		var raw string
		if err := waitSSEEvent(ctx, frames, "handshake", &raw); err != nil {
			return err
		}
		var hs handshakeEvent
		if err := json.Unmarshal([]byte(raw), &hs); err != nil {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(hs.WireMessageID), strings.TrimSpace(msgID)) {
			*dest = hs
			return nil
		}
	}
}

func truncateForErr(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

// FormatTable writes a human-readable conformance summary table to w.
func FormatTable(w io.Writer, rep *Report) {
	if rep == nil {
		return
	}
	fmt.Fprintf(w, "Target:  %s (mode=%s", rep.Target, rep.Mode)
	if rep.SessionID != "" {
		fmt.Fprintf(w, ", session=%s", rep.SessionID)
	}
	fmt.Fprintf(w, ")\n")

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "STATUS\tVECTOR\tHTTP\tMS\tDISPOSITION / DETAIL")
	for _, r := range rep.Results {
		detail := r.Disposition
		if r.Status == "fail" {
			detail = r.Error
		} else if r.Status == "skip" && len(r.Details) > 0 {
			detail = r.Details[0]
		} else if detail == "" {
			detail = r.Description
		}
		fmt.Fprintf(tw, "%s\t%s\t%d\t%d\t%s\n", strings.ToUpper(r.Status), r.ID, r.HTTPStatus, r.DurationMs, detail)
	}
	_ = tw.Flush()
	fmt.Fprintf(w, "Summary: %d passed, %d failed, %d skipped (%d ms)\n",
		rep.Passed, rep.Failed, rep.Skipped, rep.DurationMs)
}
