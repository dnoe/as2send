package as2

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"strings"
)

type MDNOptions struct {
	AS2From            string
	AS2To              string
	MessageID          string
	OriginalMessageID  string
	ReceivedContentMIC string
	Disposition        string // e.g. "processed" or "processed/Error: integrity-check-failed"
	HumanText          string
	Sign               bool
	MicAlg             string
	Cert               *x509.Certificate
	PrivateKey         crypto.PrivateKey
	ReportingUA        string
}

type ParsedMDN struct {
	Signed            bool         `json:"signed"`
	SignatureVerified bool         `json:"signature_verified"`
	SignatureError    string       `json:"signature_error,omitempty"`
	OriginalMessageID string       `json:"original_message_id"`
	ReceivedMIC       string       `json:"received_content_mic"`
	Disposition       string       `json:"disposition"`
	FinalRecipient    string       `json:"final_recipient"`
	ReportingUA       string       `json:"reporting_ua"`
	HumanText         string       `json:"human_text"`
	RawBody           []byte       `json:"-"`
	VerifyResult      VerifyResult `json:"verify_result"`
}

func randomBoundary(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// BuildMDN builds an RFC 4130 multipart/report MDN (optionally wrapped in multipart/signed).
func BuildMDN(opts MDNOptions) (contentType string, body []byte, err error) {
	disposition := sanitizeAS2HeaderValue(opts.Disposition)
	if disposition == "" {
		disposition = "processed"
	}
	reportingUA := sanitizeAS2HeaderValue(opts.ReportingUA)
	if reportingUA == "" {
		reportingUA = "as2hook.dev"
	}
	origMsgID := sanitizeAS2HeaderValue(opts.OriginalMessageID)
	quotedRecipient := QuoteAS2Name(UnquoteAS2Name(opts.AS2To))
	receivedMIC := sanitizeAS2HeaderValue(opts.ReceivedContentMIC)

	humanText := opts.HumanText
	if humanText == "" {
		humanText = fmt.Sprintf("The AS2 message %s has been received and %s by as2hook.", origMsgID, disposition)
	}
	humanText = strings.ReplaceAll(strings.ReplaceAll(humanText, "\x00", ""), "\r\n", "\n")
	humanText = strings.ReplaceAll(humanText, "\r", "\n")
	humanText = strings.ReplaceAll(humanText, "\n", "\r\n")

	reportBoundary := randomBoundary("as2hook_mdn")
	var mdnReport bytes.Buffer
	mdnReport.WriteString("--" + reportBoundary + "\r\n")
	mdnReport.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	mdnReport.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
	mdnReport.WriteString(humanText)
	mdnReport.WriteString("\r\n")

	mdnReport.WriteString("--" + reportBoundary + "\r\n")
	mdnReport.WriteString("Content-Type: message/disposition-notification\r\n")
	mdnReport.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
	mdnReport.WriteString("Reporting-UA: " + reportingUA + "\r\n")
	mdnReport.WriteString("Original-Recipient: rfc822; " + quotedRecipient + "\r\n")
	mdnReport.WriteString("Final-Recipient: rfc822; " + quotedRecipient + "\r\n")
	mdnReport.WriteString("Original-Message-ID: " + origMsgID + "\r\n")
	mdnReport.WriteString("Disposition: automatic-action/MDN-sent-automatically; " + disposition + "\r\n")
	if receivedMIC != "" {
		mdnReport.WriteString("Received-Content-MIC: " + receivedMIC + "\r\n")
	}
	mdnReport.WriteString("--" + reportBoundary + "--\r\n")

	reportCT := fmt.Sprintf(`multipart/report; report-type=disposition-notification; boundary="%s"`, reportBoundary)
	if !opts.Sign || opts.Cert == nil || opts.PrivateKey == nil {
		return reportCT, mdnReport.Bytes(), nil
	}

	micAlg, err := NormalizeMICAlg(opts.MicAlg)
	if err != nil {
		micAlg = "sha-256"
	}

	// Per RFC 4130 / RFC 1847, Part 1 of multipart/signed includes its own MIME headers + CRLFCRLF + body.
	var part1 bytes.Buffer
	part1.WriteString("Content-Type: " + reportCT + "\r\n\r\n")
	part1.Write(mdnReport.Bytes())

	sigDER, err := SignDetachedCMS(part1.Bytes(), opts.Cert, opts.PrivateKey, micAlg)
	if err != nil {
		return "", nil, fmt.Errorf("sign MDN: %w", err)
	}
	sigB64 := wrapBase6476(sigDER)

	signedBoundary := randomBoundary("as2hook_sig")
	var signed bytes.Buffer
	signed.WriteString("--" + signedBoundary + "\r\n")
	signed.Write(part1.Bytes())
	signed.WriteString("\r\n--" + signedBoundary + "\r\n")
	signed.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
	signed.WriteString("Content-Transfer-Encoding: base64\r\n")
	signed.WriteString("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n")
	signed.WriteString(sigB64)
	signed.WriteString("--" + signedBoundary + "--\r\n")

	signedCT := fmt.Sprintf(`multipart/signed; protocol="application/pkcs7-signature"; micalg=%s; boundary="%s"`, micAlg, signedBoundary)
	return signedCT, signed.Bytes(), nil
}

// IsErrorDisposition reports whether an RFC 4130 disposition string represents an error or failure.
func IsErrorDisposition(disposition string) bool {
	d := strings.ToLower(strings.TrimSpace(disposition))
	if d == "" {
		return true
	}
	return strings.Contains(d, "error:") || strings.Contains(d, "failure:") || strings.Contains(d, "/failed") || strings.Contains(d, "; failed") || strings.HasPrefix(d, "failed")
}

// ParseMDN parses a synchronous or asynchronous RFC 4130 MDN (signed or unsigned)
// and verifies its detached PKCS#7 signature when verifyCert is provided.
func ParseMDN(contentType string, body []byte, verifyCert *x509.Certificate) (*ParsedMDN, error) {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, fmt.Errorf("parse MDN Content-Type: %w", err)
	}
	out := &ParsedMDN{RawBody: body}

	reportCT := contentType
	reportBody := body

	if strings.EqualFold(mediaType, "multipart/signed") {
		out.Signed = true
		sp, err := ExtractSignedParts(contentType, body)
		if err != nil {
			return nil, fmt.Errorf("extract signed MDN parts: %w", err)
		}
		vr := VerifyDetachedCMS(sp.SignatureDER, sp.Part1Raw, verifyCert)
		out.VerifyResult = vr
		out.SignatureVerified = vr.Verified
		out.SignatureError = vr.Error

		p1Hdr, p1Body, _, err := SplitRawMIMEEntity(sp.Part1Raw)
		if err != nil {
			return nil, fmt.Errorf("split signed MDN part1: %w", err)
		}
		reportCT = ExtractRawHeader(p1Hdr, "Content-Type")
		reportBody = p1Body
	}

	_, _, parts, _, err := ExtractMultipartParts(reportCT, reportBody)
	if err != nil {
		return nil, fmt.Errorf("extract multipart/report MDN: %w", err)
	}
	for _, part := range parts {
		hdr, pBody, _, err := SplitRawMIMEEntity(part)
		if err != nil {
			continue
		}
		pCT := strings.ToLower(ExtractRawHeader(hdr, "Content-Type"))
		switch {
		case strings.HasPrefix(pCT, "text/plain"):
			out.HumanText = strings.TrimSpace(string(pBody))
		case strings.HasPrefix(pCT, "message/disposition-notification"):
			out.ReportingUA = ExtractRawHeader(pBody, "Reporting-UA")
			out.FinalRecipient = ExtractRawHeader(pBody, "Final-Recipient")
			out.OriginalMessageID = ExtractRawHeader(pBody, "Original-Message-ID")
			out.Disposition = ExtractRawHeader(pBody, "Disposition")
			out.ReceivedMIC = ExtractRawHeader(pBody, "Received-Content-MIC")
		}
	}
	return out, nil
}

func wrapBase6476(raw []byte) string {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.Grow(len(enc) + len(enc)/76*2 + 2)
	for i := 0; i < len(enc); i += 76 {
		end := i + 76
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
		b.WriteString("\r\n")
	}
	return b.String()
}
