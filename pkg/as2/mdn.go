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

// MDNOptions configures RFC 4130 MDN generation. AS2From is reserved for caller
// logging/correlation; the wire Reporting-UA and Final-Recipient use ReportingUA and AS2To.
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
	quotedRecipient := QuoteAS2Name(opts.AS2To)
	receivedMIC := sanitizeAS2HeaderValue(opts.ReceivedContentMIC)

	humanText := opts.HumanText
	if humanText == "" {
		humanText = fmt.Sprintf("The AS2 message %s has been received and %s by as2hook.", origMsgID, disposition)
	}
	humanText = strings.ReplaceAll(strings.ReplaceAll(humanText, "\x00", ""), "\r\n", "\n")
	humanText = strings.ReplaceAll(humanText, "\r", "\n")
	humanText = strings.ReplaceAll(humanText, "\n", "\r\n")

	humanCTE := "7bit"
	for i := 0; i < len(humanText); i++ {
		if humanText[i] >= 0x80 {
			humanCTE = "8bit"
			break
		}
	}

	reportBoundary := randomBoundary("as2hook_mdn")
	var mdnReport bytes.Buffer
	mdnReport.WriteString("--" + reportBoundary + "\r\n")
	mdnReport.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	mdnReport.WriteString("Content-Transfer-Encoding: " + humanCTE + "\r\n\r\n")
	mdnReport.WriteString(humanText)
	mdnReport.WriteString("\r\n")

	mdnReport.WriteString("--" + reportBoundary + "\r\n")
	mdnReport.WriteString("Content-Type: message/disposition-notification\r\n")
	mdnReport.WriteString("Content-Transfer-Encoding: 7bit\r\n\r\n")
	mdnReport.WriteString("Reporting-UA: " + reportingUA + "\r\n")
	mdnReport.WriteString("Original-Recipient: rfc822; " + quotedRecipient + "\r\n")
	mdnReport.WriteString("Final-Recipient: rfc822; " + quotedRecipient + "\r\n")
	mdnReport.WriteString("Original-Message-ID: " + origMsgID + "\r\n")
	dispHeader := disposition
	lowerDisp := strings.ToLower(disposition)
	if !strings.HasPrefix(lowerDisp, "automatic-action/") && !strings.HasPrefix(lowerDisp, "manual-action/") {
		dispHeader = "automatic-action/MDN-sent-automatically; " + disposition
	}
	mdnReport.WriteString("Disposition: " + dispHeader + "\r\n")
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

// stripRFC2822Comments removes parenthesized RFC 2822 comments (handling nested parens and escapes).
func stripRFC2822Comments(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && depth > 0 && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == '(' {
			depth++
			continue
		}
		if s[i] == ')' && depth > 0 {
			depth--
			continue
		}
		if depth == 0 {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// IsErrorDisposition reports whether an RFC 4130/3798 disposition string represents an error or failure.
func IsErrorDisposition(disposition string) bool {
	d := strings.ToLower(strings.TrimSpace(stripRFC2822Comments(disposition)))
	if d == "" {
		return true
	}
	if _, after, hasSemi := strings.Cut(d, ";"); hasSemi {
		d = strings.TrimSpace(after)
	}
	dispType, modPart, hasMod := strings.Cut(d, "/")
	if strings.TrimSpace(dispType) != "processed" {
		return true
	}
	if !hasMod {
		return false
	}
	if strings.Contains(modPart, ";") {
		return true
	}
	for _, mod := range strings.Split(modPart, ",") {
		kw, _, _ := strings.Cut(strings.TrimSpace(mod), ":")
		kw = strings.TrimSpace(kw)
		if kw == "error" || kw == "failure" || kw == "failed" || kw == "rejected" {
			return true
		}
	}
	return false
}

// ParseMDN parses a synchronous or asynchronous RFC 4130 MDN (signed or unsigned, including
// multipart/signed and opaque application/pkcs7-mime signed-data) and verifies its signature
// when verifyCert is provided.
func ParseMDN(contentType string, body []byte, verifyCert *x509.Certificate) (*ParsedMDN, error) {
	var certs []*x509.Certificate
	if verifyCert != nil {
		certs = []*x509.Certificate{verifyCert}
	}
	return ParseMDNWithCerts(contentType, body, certs)
}

// ParseMDNWithCerts parses an RFC 4130 MDN once and verifies its CMS signature against any
// candidate partner certificate in verifyCerts (e.g. primary + secondary rollover certs).
func ParseMDNWithCerts(contentType string, body []byte, verifyCerts []*x509.Certificate) (*ParsedMDN, error) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return nil, fmt.Errorf("parse MDN Content-Type: %w", err)
	}
	out := &ParsedMDN{RawBody: body}

	reportCT := contentType
	reportBody := body

	switch {
	case strings.EqualFold(mediaType, "multipart/signed"):
		out.Signed = true
		sp, err := ExtractSignedParts(contentType, body)
		if err != nil {
			return nil, fmt.Errorf("extract signed MDN parts: %w", err)
		}
		vr := VerifyDetachedCMSWithCerts(sp.SignatureDER, sp.Part1Raw, verifyCerts)
		out.VerifyResult = vr
		out.SignatureVerified = vr.Verified
		out.SignatureError = vr.Error

		p1Hdr, p1Body, _, err := SplitRawMIMEEntity(sp.Part1Raw)
		if err != nil {
			return nil, fmt.Errorf("split signed MDN part1: %w", err)
		}
		reportCT = ExtractRawHeader(p1Hdr, "Content-Type")
		reportBody = p1Body

	case isPKCS7MediaType(mediaType):
		smimeType := strings.TrimSpace(params["smime-type"])
		var der []byte
		isOpaqueSigned := strings.EqualFold(smimeType, "signed-data")
		if isOpaqueSigned {
			der = unwrapBinaryOrBase64(body, "")
		} else if smimeType == "" {
			der = unwrapBinaryOrBase64(body, "")
			isOpaqueSigned = isSignedCMS(der)
		}
		if isOpaqueSigned {
			out.Signed = true
			content, vr := VerifyOpaqueCMSWithCerts(der, verifyCerts)
			out.VerifyResult = vr
			out.SignatureVerified = vr.Verified
			out.SignatureError = vr.Error
			if len(content) == 0 && vr.Error != "" {
				return nil, fmt.Errorf("verify opaque signed MDN: %s", vr.Error)
			}
			p1Hdr, p1Body, _, err := SplitRawMIMEEntity(content)
			if err != nil {
				return nil, fmt.Errorf("split opaque signed MDN: %w", err)
			}
			reportCT = ExtractRawHeader(p1Hdr, "Content-Type")
			reportBody = p1Body
		}
	}

	reportMT, reportParams, err := mime.ParseMediaType(reportCT)
	if err != nil || !strings.EqualFold(reportMT, "multipart/report") {
		return nil, fmt.Errorf("extract multipart/report MDN: unexpected Content-Type %q", reportCT)
	}
	if rt := strings.TrimSpace(reportParams["report-type"]); rt == "" {
		return nil, fmt.Errorf("extract multipart/report MDN: missing report-type")
	} else if !strings.EqualFold(rt, "disposition-notification") {
		return nil, fmt.Errorf("extract multipart/report MDN: unexpected report-type %q", rt)
	}

	_, _, parts, _, err := ExtractMultipartParts(reportCT, reportBody)
	if err != nil {
		return nil, fmt.Errorf("extract multipart/report MDN: %w", err)
	}
	foundMDNPart := false
	for _, part := range parts {
		hdr, pBody, _, err := SplitRawMIMEEntity(part)
		if err != nil {
			return nil, fmt.Errorf("malformed multipart/report MDN subpart: %w", err)
		}
		rawPCT := ExtractRawHeader(hdr, "Content-Type")
		pCT := ""
		if strings.TrimSpace(rawPCT) != "" {
			mt, _, mtErr := mime.ParseMediaType(rawPCT)
			if mtErr != nil {
				return nil, fmt.Errorf("parse MDN subpart Content-Type %q: %w", rawPCT, mtErr)
			}
			pCT = strings.ToLower(strings.TrimSpace(mt))
		}
		pCTE := ExtractRawHeader(hdr, "Content-Transfer-Encoding")
		decodedBody, decErr := decodePayloadTransferEncoding(pBody, pCTE)
		if decErr != nil {
			return nil, fmt.Errorf("decode MDN part (%s): %w", pCT, decErr)
		}
		switch pCT {
		case "text/plain", "":
			out.HumanText = strings.TrimSpace(string(decodedBody))
		case "message/disposition-notification":
			if foundMDNPart {
				return nil, fmt.Errorf("duplicate message/disposition-notification subparts in MDN")
			}
			foundMDNPart = true
			// Parse only RFC 3798 per-message and per-recipient header blocks (up to 2 blocks).
			mdnHeaderBytes := extractRFC3798HeaderBlocks(decodedBody)
			reportingUAs := ExtractRawHeaderAll(mdnHeaderBytes, "Reporting-UA")
			if len(reportingUAs) > 1 {
				return nil, fmt.Errorf("duplicate Reporting-UA headers in MDN")
			}
			finalRecipients := ExtractRawHeaderAll(mdnHeaderBytes, "Final-Recipient")
			if len(finalRecipients) > 1 {
				return nil, fmt.Errorf("duplicate Final-Recipient headers in MDN")
			}
			origIDs := ExtractRawHeaderAll(mdnHeaderBytes, "Original-Message-ID")
			if len(origIDs) > 1 {
				return nil, fmt.Errorf("duplicate Original-Message-ID headers in MDN")
			}
			disps := ExtractRawHeaderAll(mdnHeaderBytes, "Disposition")
			if len(disps) > 1 {
				return nil, fmt.Errorf("duplicate Disposition headers in MDN")
			}
			mics := ExtractRawHeaderAll(mdnHeaderBytes, "Received-Content-MIC")
			if len(mics) > 1 {
				return nil, fmt.Errorf("duplicate Received-Content-MIC headers in MDN")
			}
			if len(reportingUAs) == 1 {
				out.ReportingUA = reportingUAs[0]
			}
			if len(finalRecipients) == 1 {
				out.FinalRecipient = finalRecipients[0]
			}
			if len(origIDs) == 1 {
				out.OriginalMessageID = origIDs[0]
			}
			if len(disps) == 1 {
				out.Disposition = disps[0]
			}
			if len(mics) == 1 {
				out.ReceivedMIC = mics[0]
			}
		}
	}
	if !foundMDNPart {
		return nil, fmt.Errorf("MDN missing message/disposition-notification part")
	}
	if strings.TrimSpace(out.Disposition) == "" {
		return nil, fmt.Errorf("MDN missing required Disposition header")
	}
	return out, nil
}

// extractRFC3798HeaderBlocks keeps at most the two RFC 3798 header groups
// (per-message and per-recipient) separated by blank lines.
func extractRFC3798HeaderBlocks(raw []byte) []byte {
	norm := bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	norm = bytes.ReplaceAll(norm, []byte("\r"), []byte("\n"))
	lines := bytes.Split(norm, []byte("\n"))
	var out bytes.Buffer
	groups := 0
	inGroup := false
	for _, line := range lines {
		if len(bytes.TrimSpace(line)) == 0 {
			if inGroup {
				groups++
				inGroup = false
				if groups >= 2 {
					break
				}
			}
			continue
		}
		if !inGroup {
			inGroup = true
		}
		out.Write(line)
		out.WriteByte('\n')
	}
	return out.Bytes()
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
