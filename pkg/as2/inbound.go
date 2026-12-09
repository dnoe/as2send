package as2

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
)

type InboundRequest struct {
	Headers       http.Header
	RawBody       []byte
	StationCert   *x509.Certificate
	StationKey    crypto.PrivateKey
	PartnerCert   *x509.Certificate // Optional in loopback mode
	LoopbackMode  bool
	MaxDecompSize int64
}

type InboundResult struct {
	AS2From            string           `json:"as2_from"`
	AS2To              string           `json:"as2_to"`
	MessageID          string           `json:"message_id"`
	Encrypted          bool             `json:"encrypted"`
	EncryptionCipher   string           `json:"encryption_cipher,omitempty"`
	Signed             bool             `json:"signed"`
	SignatureVerify    VerifyResult     `json:"signature_verify"`
	Compressed         bool             `json:"compressed"`
	CompressionStats   CompressionStats `json:"compression_stats,omitempty"`
	DualMIC            DualMICResult    `json:"dual_mic"`
	CanonicalSigPassed bool             `json:"canonical_sig_passed,omitempty"`
	PayloadContentType string           `json:"payload_content_type"`
	PayloadFilename    string           `json:"payload_filename,omitempty"`
	DecryptedPayload   []byte           `json:"-"`
	MDNRequested       bool             `json:"mdn_requested"`
	MDNSignedRequested bool             `json:"mdn_signed_requested"`
	AsyncMDNURL        string           `json:"async_mdn_url,omitempty"`
	Disposition        string           `json:"disposition"`
	MDNContentType     string           `json:"mdn_content_type"`
	MDNBody            []byte           `json:"-"`
	DiagnosticWarnings []string         `json:"diagnostic_warnings,omitempty"`
}

// ProcessInbound executes the RFC 4130 unwrap pipeline:
// Decrypt -> Decompress -> Extract Verbatim Signed Part 1 & Verify/Dual-MIC -> Unwrap Payload -> Build MDN.
func ProcessInbound(req InboundRequest) (*InboundResult, error) {
	as2From := strings.TrimSpace(req.Headers.Get("AS2-From"))
	as2To := strings.TrimSpace(req.Headers.Get("AS2-To"))
	msgID := strings.TrimSpace(req.Headers.Get("Message-ID"))
	if as2From == "" || as2To == "" || msgID == "" {
		return nil, errors.New("missing required RFC 4130 header (AS2-From, AS2-To, or Message-ID)")
	}

	res := &InboundResult{
		AS2From:      as2From,
		AS2To:        as2To,
		MessageID:    msgID,
		MDNRequested: strings.TrimSpace(req.Headers.Get("Disposition-Notification-To")) != "",
		AsyncMDNURL:  strings.TrimSpace(req.Headers.Get("Receipt-Delivery-Option")),
	}
	dno := strings.ToLower(req.Headers.Get("Disposition-Notification-Options"))
	res.MDNSignedRequested = strings.Contains(dno, "pkcs7-signature")

	currentCT := strings.TrimSpace(req.Headers.Get("Content-Type"))
	currentBytes := req.RawBody

	// Step 1: Decrypt EnvelopedData if present.
	if isPKCS7EnvelopedHeader(currentCT) || (currentCT == "" && IsEnvelopedCMS(currentBytes)) {
		der := unwrapBinaryOrBase64(currentBytes, req.Headers.Get("Content-Transfer-Encoding"))
		plain, cipherName, err := DecryptCMS(der, req.StationCert, req.StationKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt inbound AS2: %w", err)
		}
		res.Encrypted = true
		res.EncryptionCipher = cipherName

		hdr, body, bare, err := SplitRawMIMEEntity(plain)
		if err != nil {
			return nil, fmt.Errorf("split decrypted MIME entity: %w", err)
		}
		if bare {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings, "Decrypted inner MIME entity uses bare LF instead of CRLF")
		}
		currentCT = ExtractRawHeader(hdr, "Content-Type")
		currentBytes = body
	}

	// Step 2: Decompress RFC 3274 CompressedData if outer compressed-then-signed.
	if isPKCS7CompressedHeader(currentCT) || IsCompressedCMS(currentBytes) {
		der := unwrapBinaryOrBase64(currentBytes, "")
		decomp, stats, err := DecompressCMS(der, DefaultMaxCompressRatio, req.MaxDecompSize)
		if err != nil {
			return nil, fmt.Errorf("decompress inbound AS2: %w", err)
		}
		res.Compressed = true
		res.CompressionStats = stats
		hdr, body, _, err := SplitRawMIMEEntity(decomp)
		if err != nil {
			return nil, fmt.Errorf("split decompressed MIME entity: %w", err)
		}
		currentCT = ExtractRawHeader(hdr, "Content-Type")
		currentBytes = body
	}

	// Step 3: Verify multipart/signed without re-serializing Part 1 bytes.
	var micSourceBytes []byte
	requestedMicAlg := parseMicAlgFromOptions(dno)
	mediaType, _, _ := mime.ParseMediaType(currentCT)

	if strings.EqualFold(mediaType, "multipart/signed") {
		res.Signed = true
		sp, err := ExtractSignedParts(currentCT, currentBytes)
		if err != nil {
			return nil, fmt.Errorf("extract signed parts: %w", err)
		}
		if sp.MicAlg != "" {
			if norm, normErr := NormalizeMICAlg(sp.MicAlg); normErr == nil {
				requestedMicAlg = norm
			}
		}
		dual, err := ComputeDualMIC(sp.Part1Raw, requestedMicAlg)
		if err != nil {
			dual, _ = ComputeDualMIC(sp.Part1Raw, "sha-256")
		}
		res.DualMIC = dual
		micSourceBytes = sp.Part1Raw

		vr := VerifyDetachedCMS(sp.SignatureDER, sp.Part1Raw, req.PartnerCert)
		if !vr.Verified && dual.CRLFViolation {
			canonBytes, _ := CanonicalizeCRLF(sp.Part1Raw)
			canonVR := VerifyDetachedCMS(sp.SignatureDER, canonBytes, req.PartnerCert)
			if canonVR.Verified {
				res.CanonicalSigPassed = true
				res.DiagnosticWarnings = append(res.DiagnosticWarnings,
					fmt.Sprintf("CRLF violation detected (%d bare LF bytes): raw wire MIC (%s) fails signature check, but CRLF-canonicalized bytes pass (%s). Sender must preserve CRLF before signing.",
						dual.BareLFCount, dual.RawMIC, dual.CanonicalMIC))
			}
		}
		res.SignatureVerify = vr

		// Unwrap Part 1 MIME entity (which may itself be compressed-data in sign-then-compress mode).
		p1Hdr, p1Body, _, err := SplitRawMIMEEntity(sp.Part1Raw)
		if err != nil {
			return nil, fmt.Errorf("split signed part1 MIME entity: %w", err)
		}
		p1CT := ExtractRawHeader(p1Hdr, "Content-Type")
		p1CTE := strings.ToLower(ExtractRawHeader(p1Hdr, "Content-Transfer-Encoding"))
		isBinaryPart1 := p1CTE == "binary" || isPKCS7CompressedHeader(p1CT) || IsCompressedCMS(p1Body)
		if vr.Verified && isBinaryPart1 {
			// Random 0x0A bytes inside binary/compressed payloads are valid binary octets, not CRLF bugs.
			_, hdrBareLFs := CanonicalizeCRLF(p1Hdr)
			if hdrBareLFs == 0 {
				res.DualMIC.BareLFCount = 0
				res.DualMIC.CRLFViolation = false
				res.DualMIC.CanonicalMIC = res.DualMIC.RawMIC
			}
		} else if vr.Verified && dual.CRLFViolation {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings,
				fmt.Sprintf("Sender transmitted %d bare LF line endings in signed Part 1 (raw MIC=%s vs CRLF MIC=%s).",
					dual.BareLFCount, dual.RawMIC, dual.CanonicalMIC))
		}
		if isPKCS7CompressedHeader(p1CT) || IsCompressedCMS(p1Body) {
			cte := strings.ToLower(ExtractRawHeader(p1Hdr, "Content-Transfer-Encoding"))
			der := unwrapBinaryOrBase64(p1Body, cte)
			decomp, stats, err := DecompressCMS(der, DefaultMaxCompressRatio, req.MaxDecompSize)
			if err != nil {
				return nil, fmt.Errorf("decompress signed Part 1: %w", err)
			}
			res.Compressed = true
			res.CompressionStats = stats
			dHdr, dBody, _, err := SplitRawMIMEEntity(decomp)
			if err != nil {
				return nil, fmt.Errorf("split decompressed inner MIME entity: %w", err)
			}
			p1Hdr = dHdr
			p1CT = ExtractRawHeader(dHdr, "Content-Type")
			p1Body = dBody
		}
		res.PayloadContentType = p1CT
		res.PayloadFilename = extractFilename(p1Hdr, p1CT)
		res.DecryptedPayload = p1Body
	} else {
		micSourceBytes = currentBytes
		dual, _ := ComputeDualMIC(micSourceBytes, requestedMicAlg)
		res.DualMIC = dual
		res.PayloadContentType = currentCT
		if res.PayloadContentType == "" {
			res.PayloadContentType = "application/edi-x12"
		}
		res.DecryptedPayload = currentBytes
	}

	// Step 4: Determine MDN disposition & build MDN.
	disposition := "processed"
	humanText := fmt.Sprintf("AS2 message %s processed successfully.", msgID)
	if res.Signed && !res.SignatureVerify.Verified {
		if req.LoopbackMode {
			disposition = "processed/Error: integrity-check-failed"
			humanText = fmt.Sprintf("Loopback Diagnostic: signature verification failed (%s).", res.SignatureVerify.Error)
		} else {
			disposition = "processed/Error: authentication-failed"
			humanText = fmt.Sprintf("Signature verification failed: %s", res.SignatureVerify.Error)
		}
	}
	res.Disposition = disposition

	if res.MDNRequested || req.LoopbackMode {
		mdnCT, mdnBody, err := BuildMDN(MDNOptions{
			AS2From:            as2From,
			AS2To:              as2To,
			OriginalMessageID:  msgID,
			ReceivedContentMIC: res.DualMIC.RawMIC,
			Disposition:        disposition,
			HumanText:          humanText,
			Sign:               res.MDNSignedRequested && req.StationCert != nil && req.StationKey != nil,
			MicAlg:             res.DualMIC.Algorithm,
			Cert:               req.StationCert,
			PrivateKey:         req.StationKey,
		})
		if err != nil {
			return nil, fmt.Errorf("build MDN: %w", err)
		}
		res.MDNContentType = mdnCT
		res.MDNBody = mdnBody
	}

	return res, nil
}

func isPKCS7EnvelopedHeader(ct string) bool {
	l := strings.ToLower(ct)
	if !strings.Contains(l, "pkcs7-mime") {
		return false
	}
	return strings.Contains(l, "enveloped-data") || !strings.Contains(l, "compressed-data")
}

func isPKCS7CompressedHeader(ct string) bool {
	l := strings.ToLower(ct)
	return strings.Contains(l, "pkcs7-mime") && strings.Contains(l, "compressed-data")
}

func unwrapBinaryOrBase64(raw []byte, cte string) []byte {
	if len(raw) > 0 && raw[0] == 0x30 {
		return raw
	}
	out, err := decodeTransferBytes(raw, strings.ToLower(strings.TrimSpace(cte)))
	if err == nil && len(out) > 0 {
		return out
	}
	return raw
}

func parseMicAlgFromOptions(dno string) string {
	for _, seg := range strings.Split(dno, ";") {
		seg = strings.TrimSpace(seg)
		if strings.HasPrefix(seg, "signed-receipt-micalg=") {
			rhs := strings.TrimPrefix(seg, "signed-receipt-micalg=")
			for _, tok := range strings.Split(rhs, ",") {
				tok = strings.TrimSpace(tok)
				if tok == "optional" || tok == "required" || tok == "" {
					continue
				}
				if alg, err := NormalizeMICAlg(tok); err == nil {
					return alg
				}
			}
		}
	}
	return "sha-256"
}

func extractFilename(rawHeaders []byte, contentType string) string {
	if cd := ExtractRawHeader(rawHeaders, "Content-Disposition"); cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil && params["filename"] != "" {
			return params["filename"]
		}
	}
	if _, params, err := mime.ParseMediaType(contentType); err == nil && params["name"] != "" {
		return params["name"]
	}
	return ""
}
