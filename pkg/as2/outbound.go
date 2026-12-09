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
	"net/http"
	"strings"
	"time"
)

type OutboundOptions struct {
	TargetURL          string
	AS2From            string
	AS2To              string
	MessageID          string
	Subject            string
	Payload            []byte
	PayloadContentType string
	PayloadFilename    string
	Sign               bool
	HashAlg            string
	Encrypt            bool
	CipherAlg          CipherAlg
	Compress           bool
	CompressAfterSign  bool
	RequestSignedMDN   bool
	AsyncMDNURL        string
	SenderCert         *x509.Certificate
	SenderKey          crypto.PrivateKey
	PartnerCert        *x509.Certificate
	InjectBareLF       bool // Diagnostic test flag: injects bare LF into signed Part 1
}

type OutboundResult struct {
	MessageID      string     `json:"message_id"`
	ComputedMIC    string     `json:"computed_mic"`
	HTTPStatus     int        `json:"http_status"`
	AsyncMDN       bool       `json:"async_mdn"`
	MDNContentType string     `json:"-"`
	MDN            *ParsedMDN `json:"mdn,omitempty"`
	MICMatched     bool       `json:"mic_matched"`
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
	if opts.MessageID == "" {
		opts.MessageID = NewMessageID("as2send.local")
	}
	if opts.PayloadContentType == "" {
		opts.PayloadContentType = "application/edi-x12"
	}
	if opts.PayloadFilename == "" {
		opts.PayloadFilename = "payload.edi"
	}
	if opts.HashAlg == "" {
		opts.HashAlg = "sha-256"
	}
	if opts.CipherAlg == "" {
		opts.CipherAlg = CipherAES256CBC
	}

	// Build inner MIME entity (Content-Type + Content-Disposition + CRLFCRLF + payload).
	var inner bytes.Buffer
	inner.WriteString("Content-Type: " + opts.PayloadContentType + "; name=\"" + opts.PayloadFilename + "\"\r\n")
	inner.WriteString("Content-Transfer-Encoding: binary\r\n")
	inner.WriteString("Content-Disposition: attachment; filename=\"" + opts.PayloadFilename + "\"\r\n\r\n")
	inner.Write(opts.Payload)

	currentCT := ""
	currentMIME := inner.Bytes()
	var err error

	// Optional Compress-Before-Sign (standard RFC 4130 / Drummond Group order).
	if opts.Compress && !opts.CompressAfterSign {
		currentMIME, currentCT, err = wrapCompressedMIME(currentMIME)
		if err != nil {
			return nil, nil, "", err
		}
	}

	// Compute MIC over the entity that will be Part 1 of multipart/signed (or raw payload if unsigned).
	micTarget := currentMIME
	if !opts.Sign {
		micTarget = opts.Payload
	}
	computedMIC, err := ComputeMIC(micTarget, opts.HashAlg)
	if err != nil {
		return nil, nil, "", err
	}

	if opts.Sign {
		if opts.SenderCert == nil || opts.SenderKey == nil {
			return nil, nil, "", fmt.Errorf("sender cert/key required for signing")
		}
		sigDER, err := SignDetachedCMS(currentMIME, opts.SenderCert, opts.SenderKey, opts.HashAlg)
		if err != nil {
			return nil, nil, "", fmt.Errorf("sign outbound AS2: %w", err)
		}

		wirePart1 := currentMIME
		if opts.InjectBareLF {
			// Replace CRLF with bare LF AFTER signing to simulate broken EDI clients!
			wirePart1 = bytes.ReplaceAll(currentMIME, []byte("\r\n"), []byte("\n"))
		}

		boundary := randomBoundary("as2send_out")
		micAlg, _ := NormalizeMICAlg(opts.HashAlg)
		var signed bytes.Buffer
		signed.WriteString("--" + boundary + "\r\n")
		signed.Write(wirePart1)
		signed.WriteString("\r\n--" + boundary + "\r\n")
		signed.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
		signed.WriteString("Content-Transfer-Encoding: base64\r\n")
		signed.WriteString("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n")
		signed.WriteString(wrapBase6476(sigDER))
		signed.WriteString("--" + boundary + "--\r\n")

		currentCT = fmt.Sprintf(`multipart/signed; protocol="application/pkcs7-signature"; micalg=%s; boundary="%s"`, micAlg, boundary)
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
			currentCT = opts.PayloadContentType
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
		encDER, err := EncryptCMS(currentMIME, opts.PartnerCert, opts.CipherAlg)
		if err != nil {
			return nil, nil, "", fmt.Errorf("encrypt outbound AS2: %w", err)
		}
		body = encDER
		outerCT = `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`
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

	hdrs := make(http.Header)
	hdrs.Set("AS2-Version", "1.2")
	hdrs.Set("AS2-From", opts.AS2From)
	hdrs.Set("AS2-To", opts.AS2To)
	hdrs.Set("Message-ID", opts.MessageID)
	hdrs.Set("MIME-Version", "1.0")
	hdrs.Set("User-Agent", "as2send")
	hdrs.Set("Content-Type", outerCT)
	if outerCTE != "" {
		hdrs.Set("Content-Transfer-Encoding", outerCTE)
	}
	if opts.Subject != "" {
		hdrs.Set("Subject", opts.Subject)
	} else {
		hdrs.Set("Subject", "AS2 EDI Transmission")
	}
	hdrs.Set("Disposition-Notification-To", opts.AS2From)
	if opts.RequestSignedMDN {
		hdrs.Set("Disposition-Notification-Options", "signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, sha-256, sha-1")
	}
	if opts.AsyncMDNURL != "" {
		hdrs.Set("Receipt-Delivery-Option", opts.AsyncMDNURL)
	}

	return hdrs, body, computedMIC, nil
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
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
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
	out := &OutboundResult{
		MessageID:   hdrs.Get("Message-ID"),
		ComputedMIC: computedMIC,
		HTTPStatus:  resp.StatusCode,
		AsyncMDN:    opts.AsyncMDNURL != "" && resp.StatusCode == http.StatusAccepted,
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 && len(respBody) > 0 && !out.AsyncMDN {
		out.MDNContentType = resp.Header.Get("Content-Type")
		mdn, err := ParseMDN(out.MDNContentType, respBody, opts.PartnerCert)
		if err != nil {
			return out, fmt.Errorf("parse returned MDN (HTTP %d): %w", resp.StatusCode, err)
		}
		out.MDN = mdn
		out.MICMatched = strings.EqualFold(strings.TrimSpace(mdn.ReceivedMIC), strings.TrimSpace(computedMIC))
	}
	return out, nil
}
