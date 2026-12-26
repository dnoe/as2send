package as2

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"
)

type OutboundOptions struct {
	TargetURL               string
	AS2From                 string
	AS2To                   string
	MessageID               string
	Subject                 string
	Payload                 []byte
	PayloadContentType      string
	PayloadFilename         string
	Sign                    bool
	HashAlg                 string
	Encrypt                 bool
	CipherAlg               CipherAlg
	Compress                bool
	CompressAfterSign       bool
	RequestSignedMDN        bool
	SuppressMDN             bool   // When true, omits Disposition-Notification-To (no MDN requested).
	MDNNotificationTo       string // Optional RFC 2822/3798 addr-spec for Disposition-Notification-To.
	AsyncMDNURL             string
	SenderCert              *x509.Certificate
	SenderKey               crypto.PrivateKey
	PartnerCert             *x509.Certificate
	PartnerSecondaryCert    *x509.Certificate
	InjectBareLF            bool // Diagnostic test flag: injects bare LF into signed Part 1
	AllowUntrustedMDNSigner bool // Diagnostic CLI-only flag: accept self-signed/unpinned MDN signers
}

type OutboundResult struct {
	MessageID      string      `json:"message_id"`
	ComputedMIC    string      `json:"computed_mic"`
	HTTPStatus     int         `json:"http_status"`
	AsyncMDN       bool        `json:"async_mdn"`
	MDN            *ParsedMDN  `json:"mdn,omitempty"`
	MICMatched     bool        `json:"mic_matched"`
	Delivered      bool        `json:"delivered"`
	FailureReason  string      `json:"failure_reason,omitempty"`
	WireHeaders    http.Header `json:"-"`
	WireBody       []byte      `json:"-"`
	MDNContentType string      `json:"-"`
	RawMDNBody     []byte      `json:"-"`
}

func NewMessageID(domain string) string {
	if domain == "" {
		domain = "as2send.local"
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("<%d.%s@%s>", time.Now().UTC().UnixNano(), hex.EncodeToString(b[:]), domain)
}

// BuildOutbound constructs an RFC 4130 AS2 HTTP request body and headers.
func BuildOutbound(opts OutboundOptions) (http.Header, []byte, string, error) {
	if opts.AS2From == "" || opts.AS2To == "" {
		return nil, nil, "", fmt.Errorf("AS2From and AS2To are required")
	}
	opts.MessageID = strings.TrimSpace(opts.MessageID)
	if opts.MessageID != "" && containsControlChars(opts.MessageID) {
		return nil, nil, "", fmt.Errorf("invalid Message-ID: control characters not allowed")
	}
	if opts.MessageID == "" {
		opts.MessageID = NewMessageID("as2hook.dev")
	}
	if opts.PayloadContentType == "" {
		opts.PayloadContentType = "application/edi-x12"
	}
	if containsControlChars(opts.PayloadContentType) {
		return nil, nil, "", fmt.Errorf("invalid PayloadContentType: control characters not allowed")
	}
	mediaType, ctParams, err := mime.ParseMediaType(opts.PayloadContentType)
	if err != nil || mediaType == "" {
		return nil, nil, "", fmt.Errorf("invalid PayloadContentType %q", opts.PayloadContentType)
	}
	delete(ctParams, "name")
	cleanBaseCT := mime.FormatMediaType(mediaType, ctParams)
	if cleanBaseCT == "" {
		cleanBaseCT = mediaType
	}
	if opts.PayloadFilename == "" {
		opts.PayloadFilename = "payload.edi"
	}
	if containsControlChars(opts.PayloadFilename) {
		return nil, nil, "", fmt.Errorf("invalid PayloadFilename: control characters not allowed")
	}
	safeFilename := escapeMIMEQuoted(sanitizeAS2HeaderValue(opts.PayloadFilename))
	if safeFilename == "" {
		safeFilename = "payload.edi"
	}
	if opts.HashAlg == "" {
		opts.HashAlg = "sha-256"
	}
	if opts.CipherAlg == "" {
		opts.CipherAlg = CipherAES256CBC
	}

	normHash, err := NormalizeMICAlg(opts.HashAlg)
	if err != nil {
		return nil, nil, "", err
	}
	parsedCipher, err := ParseCipherAlg(string(opts.CipherAlg))
	if err != nil {
		return nil, nil, "", err
	}

	innerPayload := opts.Payload
	if opts.Sign && !isBinaryPayload(cleanBaseCT, "", opts.Payload) {
		innerPayload, _ = CanonicalizeCRLF(opts.Payload)
	}

	// Build inner MIME entity (Content-Type + Content-Disposition + CRLFCRLF + payload).
	var inner bytes.Buffer
	inner.WriteString("Content-Type: " + cleanBaseCT + "; name=\"" + safeFilename + "\"\r\n")
	inner.WriteString("Content-Transfer-Encoding: binary\r\n")
	inner.WriteString("Content-Disposition: attachment; filename=\"" + safeFilename + "\"\r\n\r\n")
	inner.Write(innerPayload)

	currentCT := ""
	currentMIME := inner.Bytes()

	// Optional Compress-Before-Sign (standard RFC 4130 / Drummond Group order).
	if opts.Compress && !opts.CompressAfterSign {
		currentMIME, currentCT, err = wrapCompressedMIME(currentMIME)
		if err != nil {
			return nil, nil, "", err
		}
	}

	// Per RFC 4130 §7.3.1 / RFC 5402:
	// - Signed: MIC over Part 1 of multipart/signed (including its MIME headers).
	// - Encrypted/Compressed unsigned: MIC over decrypted/uncompressed inner MIME entity (headers + body).
	// - Plain unsigned & unencrypted: MIC over raw HTTP body.
	micTarget := currentMIME
	if !opts.Sign {
		if opts.Encrypt || opts.Compress {
			micTarget = inner.Bytes()
		} else {
			micTarget = opts.Payload
		}
	}
	computedMIC, err := ComputeMIC(micTarget, normHash)
	if err != nil {
		return nil, nil, "", err
	}

	if opts.Sign {
		if opts.SenderCert == nil || opts.SenderKey == nil {
			return nil, nil, "", fmt.Errorf("sender cert/key required for signing")
		}
		sigDER, err := SignDetachedCMS(currentMIME, opts.SenderCert, opts.SenderKey, normHash)
		if err != nil {
			return nil, nil, "", fmt.Errorf("sign outbound AS2: %w", err)
		}

		wirePart1 := currentMIME
		if opts.InjectBareLF {
			// Replace CRLF with bare LF AFTER signing to simulate broken EDI clients.
			wirePart1 = bytes.ReplaceAll(currentMIME, []byte("\r\n"), []byte("\n"))
		}

		boundary := randomBoundary("as2hook_out")
		var signed bytes.Buffer
		signed.WriteString("--" + boundary + "\r\n")
		signed.Write(wirePart1)
		signed.WriteString("\r\n--" + boundary + "\r\n")
		signed.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
		signed.WriteString("Content-Transfer-Encoding: base64\r\n")
		signed.WriteString("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n")
		signed.WriteString(wrapBase6476(sigDER))
		signed.WriteString("--" + boundary + "--\r\n")

		currentCT = fmt.Sprintf(`multipart/signed; protocol="application/pkcs7-signature"; micalg=%s; boundary="%s"`, normHash, boundary)
		// Wrap signed entity with its Content-Type header if Encrypt or CompressAfterSign follows.
		if opts.Encrypt || (opts.Compress && opts.CompressAfterSign) {
			var wrapped bytes.Buffer
			wrapped.WriteString("Content-Type: " + currentCT + "\r\n\r\n")
			wrapped.Write(signed.Bytes())
			currentMIME = wrapped.Bytes()
		} else {
			currentMIME = signed.Bytes()
		}
	} else if !opts.Compress || opts.CompressAfterSign {
		if !opts.Encrypt && !(opts.Compress && opts.CompressAfterSign) {
			currentCT = cleanBaseCT
			currentMIME = opts.Payload
		}
	}

	if opts.Compress && opts.CompressAfterSign {
		currentMIME, currentCT, err = wrapCompressedMIME(currentMIME)
		if err != nil {
			return nil, nil, "", err
		}
	}

	var body []byte
	var outerCT string
	var outerCTE string

	if opts.Encrypt {
		if opts.PartnerCert == nil {
			return nil, nil, "", fmt.Errorf("partner certificate required for encryption")
		}
		encDER, err := EncryptCMS(currentMIME, opts.PartnerCert, parsedCipher)
		if err != nil {
			return nil, nil, "", fmt.Errorf("encrypt outbound AS2: %w", err)
		}
		body = encDER
		smimeType := "enveloped-data"
		if parsedCipher == CipherAES256GCM || parsedCipher == CipherAES128GCM {
			smimeType = "authEnveloped-data"
		}
		outerCT = fmt.Sprintf(`application/pkcs7-mime; smime-type=%s; name="smime.p7m"`, smimeType)
		outerCTE = "binary"
	} else {
		if currentCT != "" && strings.HasPrefix(currentCT, "application/pkcs7-mime") {
			_, b, _, splitErr := SplitRawMIMEEntity(currentMIME)
			if splitErr == nil {
				body = b
			} else {
				body = currentMIME
			}
			outerCT = currentCT
			outerCTE = "binary"
		} else {
			body = currentMIME
			outerCT = currentCT
		}
	}

	quotedFrom := QuoteAS2Name(UnquoteAS2Name(opts.AS2From))
	quotedTo := QuoteAS2Name(UnquoteAS2Name(opts.AS2To))
	if quotedFrom == "" || quotedTo == "" {
		return nil, nil, "", fmt.Errorf("AS2From and AS2To are required")
	}

	hdrs := make(http.Header)
	hdrs.Set("AS2-Version", "1.2")
	hdrs.Set("AS2-From", quotedFrom)
	hdrs.Set("AS2-To", quotedTo)
	hdrs.Set("Message-ID", opts.MessageID)
	hdrs.Set("MIME-Version", "1.0")
	hdrs.Set("Content-Type", outerCT)
	if outerCTE != "" {
		hdrs.Set("Content-Transfer-Encoding", outerCTE)
	}
	if opts.Subject != "" {
		hdrs.Set("Subject", sanitizeAS2HeaderValue(opts.Subject))
	} else {
		hdrs.Set("Subject", "AS2 EDI Transmission")
	}
	if !opts.SuppressMDN {
		dnt := sanitizeAS2HeaderValue(opts.MDNNotificationTo)
		if dnt == "" {
			dnt = "edi@as2hook.dev"
		}
		hdrs.Set("Disposition-Notification-To", dnt)
		if opts.RequestSignedMDN {
			hdrs.Set("Disposition-Notification-Options", buildOutboundDNO(normHash))
		}
		if opts.AsyncMDNURL != "" {
			hdrs.Set("Receipt-Delivery-Option", sanitizeAS2HeaderValue(opts.AsyncMDNURL))
		}
	}

	return hdrs, body, computedMIC, nil
}

func buildOutboundDNO(preferredAlg string) string {
	algs := []string{preferredAlg}
	for _, fallback := range []string{"sha-256", "sha-384", "sha-512", "sha-1"} {
		if fallback != preferredAlg {
			algs = append(algs, fallback)
		}
	}
	return "signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, " + strings.Join(algs, ", ")
}

func wrapCompressedMIME(innerMIME []byte) ([]byte, string, error) {
	compDER, err := CompressCMS(innerMIME)
	if err != nil {
		return nil, "", fmt.Errorf("compress outbound AS2: %w", err)
	}
	ct := `application/pkcs7-mime; smime-type=compressed-data; name="smime.p7z"`
	var out bytes.Buffer
	out.WriteString("Content-Type: " + ct + "\r\n")
	out.WriteString("Content-Transfer-Encoding: binary\r\n")
	out.WriteString("Content-Disposition: attachment; filename=\"smime.p7z\"\r\n\r\n")
	out.Write(compDER)
	return out.Bytes(), ct, nil
}

// SendOutbound builds and transmits an AS2 message over HTTP(S) and parses/verifies the returned MDN.
func SendOutbound(ctx context.Context, client *http.Client, opts OutboundOptions) (*OutboundResult, error) {
	if opts.RequestSignedMDN && !opts.SuppressMDN && opts.PartnerCert == nil && opts.PartnerSecondaryCert == nil && !opts.AllowUntrustedMDNSigner {
		return nil, fmt.Errorf("partner certificate required when RequestSignedMDN is true")
	}
	if client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = http.ProxyFromEnvironment
		client = &http.Client{
			Timeout:   30 * time.Second,
			Transport: tr,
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
	hdrs, body, computedMIC, err := BuildOutbound(opts)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.TargetURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, vals := range hdrs {
		for _, v := range vals {
			req.Header.Add(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return nil, err
	}
	msgID := hdrs.Get("Message-ID")
	out := &OutboundResult{
		MessageID:      msgID,
		ComputedMIC:    computedMIC,
		HTTPStatus:     resp.StatusCode,
		WireHeaders:    hdrs,
		WireBody:       body,
		MDNContentType: resp.Header.Get("Content-Type"),
		RawMDNBody:     respBody,
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		out.FailureReason = fmt.Sprintf("partner returned HTTP %d", resp.StatusCode)
		return out, nil
	}

	trimmedResp := bytes.TrimSpace(respBody)
	if opts.AsyncMDNURL != "" && (resp.StatusCode == http.StatusAccepted || len(trimmedResp) == 0 || !isMDNContentType(resp.Header.Get("Content-Type"), respBody)) {
		out.AsyncMDN = true
		return out, nil
	}

	if len(trimmedResp) > 0 {
		var verifyCerts []*x509.Certificate
		if opts.PartnerCert != nil {
			verifyCerts = append(verifyCerts, opts.PartnerCert)
		}
		if opts.PartnerSecondaryCert != nil {
			verifyCerts = append(verifyCerts, opts.PartnerSecondaryCert)
		}
		mdn, err := ParseMDNWithCerts(resp.Header.Get("Content-Type"), respBody, verifyCerts)
		if err != nil {
			out.FailureReason = fmt.Sprintf("parse returned MDN (HTTP %d): %v", resp.StatusCode, err)
			return out, fmt.Errorf("parse returned MDN (HTTP %d): %w", resp.StatusCode, err)
		}
		out.MDN = mdn
		out.MICMatched = MICsEqual(mdn.ReceivedMIC, computedMIC)
		micRequired := opts.RequestSignedMDN || strings.TrimSpace(mdn.ReceivedMIC) != ""

		switch {
		case IsErrorDisposition(mdn.Disposition):
			out.FailureReason = fmt.Sprintf("partner returned negative MDN: %s", mdn.Disposition)
		case strings.TrimSpace(mdn.OriginalMessageID) == "" || strings.TrimSpace(mdn.OriginalMessageID) != msgID:
			out.FailureReason = fmt.Sprintf("MDN Original-Message-ID %q does not match sent %q", mdn.OriginalMessageID, msgID)
		case opts.RequestSignedMDN && (!mdn.Signed || !mdn.SignatureVerified || (!opts.AllowUntrustedMDNSigner && !mdn.VerifyResult.TrustedByPartner)):
			out.FailureReason = "partner MDN signature missing or unverified"
		case micRequired && !out.MICMatched:
			out.FailureReason = fmt.Sprintf("MDN Received-Content-MIC %q does not match computed %q", mdn.ReceivedMIC, computedMIC)
		default:
			out.Delivered = true
		}
		return out, nil
	}

	if opts.RequestSignedMDN {
		out.FailureReason = "partner returned empty HTTP body without synchronous MDN"
		return out, nil
	}
	out.Delivered = true
	return out, nil
}

func isMDNContentType(ct string, body []byte) bool {
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	switch strings.ToLower(mt) {
	case "multipart/report", "multipart/signed":
		return true
	case "application/pkcs7-mime", "application/x-pkcs7-mime":
		st := strings.ToLower(strings.TrimSpace(params["smime-type"]))
		if st == "signed-data" {
			return true
		}
		if st == "" {
			return isSignedCMS(unwrapBinaryOrBase64(body, ""))
		}
	}
	return false
}
