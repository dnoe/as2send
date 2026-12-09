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
	Headers          http.Header
	RawBody          []byte
	StationCert      *x509.Certificate
	StationKey       crypto.PrivateKey
	PartnerCert      *x509.Certificate // Optional in loopback mode
	ExpectedAS2To    string            // Enforced outside LoopbackMode when set
	RequireSigned    bool              // Enforced outside LoopbackMode
	RequireEncrypted bool              // Enforced outside LoopbackMode
	LoopbackMode     bool
	MaxDecompSize    int64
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
	MDNMessageID       string           `json:"mdn_message_id,omitempty"`
	MDNContentType     string           `json:"mdn_content_type"`
	MDNBody            []byte           `json:"-"`
	DiagnosticWarnings []string         `json:"diagnostic_warnings,omitempty"`
	Error              string           `json:"error,omitempty"`
}

// ProcessInbound executes the RFC 4130 unwrap pipeline:
// Decrypt -> Decompress -> Extract Verbatim Signed Part 1 & Verify/Dual-MIC -> Unwrap & CTE-Decode Payload -> Build MDN.
// When AS2-From, AS2-To, and Message-ID are present, protocol/crypto errors produce an InboundResult
// with an RFC 4130 negative MDN disposition and non-empty MDNBody (when requested or in LoopbackMode)
// rather than failing without an MDN.
func ProcessInbound(req InboundRequest) (*InboundResult, error) {
	as2From := UnquoteAS2Name(req.Headers.Get("AS2-From"))
	as2To := UnquoteAS2Name(req.Headers.Get("AS2-To"))
	msgID := sanitizeAS2HeaderValue(req.Headers.Get("Message-ID"))
	if as2From == "" || as2To == "" || msgID == "" {
		return nil, errors.New("missing required RFC 4130 header (AS2-From, AS2-To, or Message-ID)")
	}

	dno := strings.ToLower(req.Headers.Get("Disposition-Notification-Options"))
	dnoSignedReq, requestedMicAlg, dnoErrDisp, dnoErrDetail := parseDispositionNotificationOptions(dno)

	res := &InboundResult{
		AS2From:            as2From,
		AS2To:              as2To,
		MessageID:          msgID,
		MDNRequested:       strings.TrimSpace(req.Headers.Get("Disposition-Notification-To")) != "",
		MDNSignedRequested: dnoSignedReq,
		AsyncMDNURL:        sanitizeAS2HeaderValue(req.Headers.Get("Receipt-Delivery-Option")),
	}

	if !req.LoopbackMode && req.ExpectedAS2To != "" && !strings.EqualFold(as2To, UnquoteAS2Name(req.ExpectedAS2To)) {
		return finishInboundFailure(res, req,
			"processed/Error: authentication-failed",
			"AS2-To header does not match receiver station.",
			fmt.Sprintf("AS2-To %q does not match station %q", as2To, req.ExpectedAS2To),
			requestedMicAlg,
		)
	}
	if dnoErrDisp != "" {
		return finishInboundFailure(res, req,
			dnoErrDisp,
			"Unsupported Disposition-Notification-Options parameter.",
			dnoErrDetail,
			"sha-256",
		)
	}

	currentCT := strings.TrimSpace(req.Headers.Get("Content-Type"))
	currentCTE := strings.ToLower(strings.TrimSpace(req.Headers.Get("Content-Transfer-Encoding")))
	currentCD := strings.TrimSpace(req.Headers.Get("Content-Disposition"))
	currentBytes := req.RawBody
	var lastHeaders []byte
	var lastUnwrappedMIME []byte

	// Step 1: Decrypt EnvelopedData if present.
	if isPKCS7EnvelopedHeader(currentCT) || (currentCT == "" && IsEnvelopedCMS(currentBytes)) {
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		plain, cipherName, err := DecryptCMS(der, req.StationCert, req.StationKey)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: decryption-failed",
				"AS2 payload decryption failed.",
				fmt.Sprintf("decrypt inbound AS2: %v", err),
				requestedMicAlg,
			)
		}
		res.Encrypted = true
		res.EncryptionCipher = cipherName
		lastUnwrappedMIME = plain

		hdr, body, bare, err := SplitRawMIMEEntity(plain)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed MIME entity inside decrypted AS2 payload.",
				fmt.Sprintf("split decrypted MIME entity: %v", err),
				requestedMicAlg,
			)
		}
		if bare {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings, "Decrypted inner MIME entity uses bare LF instead of CRLF")
		}
		lastHeaders = hdr
		currentCT = ExtractRawHeader(hdr, "Content-Type")
		currentCTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(hdr, "Content-Transfer-Encoding")))
		currentCD = ExtractRawHeader(hdr, "Content-Disposition")
		currentBytes = body
	}

	// Step 2: Decompress RFC 3274 CompressedData if outer compressed-then-signed or compressed-only.
	if isPKCS7CompressedHeader(currentCT) || IsCompressedCMS(currentBytes) {
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		decomp, stats, err := DecompressCMS(der, 0, req.MaxDecompSize)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: decompression-failed",
				"AS2 payload decompression failed.",
				fmt.Sprintf("decompress inbound AS2: %v", err),
				requestedMicAlg,
			)
		}
		res.Compressed = true
		res.CompressionStats = stats
		lastUnwrappedMIME = decomp

		hdr, body, _, err := SplitRawMIMEEntity(decomp)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed MIME entity inside decompressed AS2 payload.",
				fmt.Sprintf("split decompressed MIME entity: %v", err),
				requestedMicAlg,
			)
		}
		lastHeaders = hdr
		currentCT = ExtractRawHeader(hdr, "Content-Type")
		currentCTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(hdr, "Content-Transfer-Encoding")))
		currentCD = ExtractRawHeader(hdr, "Content-Disposition")
		currentBytes = body
	}

	// Step 3: Verify multipart/signed (or opaque pkcs7-mime signed-data) without re-serializing Part 1 bytes.
	mediaType, _, _ := mime.ParseMediaType(currentCT)
	switch {
	case strings.EqualFold(mediaType, "multipart/signed"):
		res.Signed = true
		sp, err := ExtractSignedParts(currentCT, currentBytes)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed multipart/signed AS2 body.",
				fmt.Sprintf("extract signed parts: %v", err),
				requestedMicAlg,
			)
		}

		ctMicAlg := ""
		if sp.MicAlg != "" {
			if norm, normErr := NormalizeMICAlg(sp.MicAlg); normErr == nil {
				ctMicAlg = norm
				requestedMicAlg = norm
			}
		}

		vr := VerifyDetachedCMS(sp.SignatureDER, sp.Part1Raw, req.PartnerCert)
		micAlg := requestedMicAlg
		if vr.DigestAlgorithm != "" {
			if ctMicAlg != "" && ctMicAlg != vr.DigestAlgorithm {
				res.DiagnosticWarnings = append(res.DiagnosticWarnings,
					fmt.Sprintf("multipart/signed micalg=%s differs from SignerInfo digest OID %s; using %s for Received-Content-MIC.", ctMicAlg, vr.DigestAlgorithm, vr.DigestAlgorithm))
			}
			micAlg = vr.DigestAlgorithm
		}

		dual, err := ComputeDualMIC(sp.Part1Raw, micAlg)
		if err != nil {
			dual, _ = ComputeDualMIC(sp.Part1Raw, "sha-256")
		}
		res.DualMIC = dual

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
		if len(vr.Warnings) > 0 {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings, vr.Warnings...)
		}
		res.SignatureVerify = vr

		// Unwrap Part 1 MIME entity (which may itself be compressed-data in sign-then-compress mode).
		p1Hdr, p1Body, _, err := SplitRawMIMEEntity(sp.Part1Raw)
		if err != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed signed Part 1 MIME entity.",
				fmt.Sprintf("split signed part1 MIME entity: %v", err),
				dual.Algorithm,
			)
		}
		p1CT := ExtractRawHeader(p1Hdr, "Content-Type")
		p1CTE := strings.ToLower(strings.TrimSpace(ExtractRawHeader(p1Hdr, "Content-Transfer-Encoding")))
		isBinaryPart1 := p1CTE == "binary" || isPKCS7CompressedHeader(p1CT) || IsCompressedCMS(p1Body)
		if vr.Verified && isBinaryPart1 {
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
			der := unwrapBinaryOrBase64(p1Body, p1CTE)
			decomp, stats, err := DecompressCMS(der, 0, req.MaxDecompSize)
			if err != nil {
				return finishInboundFailure(res, req,
					"processed/Error: decompression-failed",
					"Decompression of signed AS2 payload failed.",
					fmt.Sprintf("decompress signed Part 1: %v", err),
					dual.Algorithm,
				)
			}
			res.Compressed = true
			res.CompressionStats = stats
			dHdr, dBody, _, err := SplitRawMIMEEntity(decomp)
			if err != nil {
				return finishInboundFailure(res, req,
					"processed/Error: unexpected-processing-error",
					"Malformed MIME entity inside compressed signed payload.",
					fmt.Sprintf("split decompressed inner MIME entity: %v", err),
					dual.Algorithm,
				)
			}
			p1Hdr = dHdr
			p1CT = ExtractRawHeader(dHdr, "Content-Type")
			p1CTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(dHdr, "Content-Transfer-Encoding")))
			p1Body = dBody
		}
		decodedBody, cteErr := decodePayloadTransferEncoding(p1Body, p1CTE)
		if cteErr != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Unsupported or malformed Content-Transfer-Encoding in signed payload.",
				cteErr.Error(),
				dual.Algorithm,
			)
		}
		res.PayloadContentType = p1CT
		res.PayloadFilename = extractFilename(p1Hdr, p1CT, "")
		res.DecryptedPayload = decodedBody

	case isPKCS7OpaqueSignedHeader(currentCT):
		res.Signed = true
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		content, vr := VerifyOpaqueCMS(der, req.PartnerCert)
		micAlg := requestedMicAlg
		if vr.DigestAlgorithm != "" {
			micAlg = vr.DigestAlgorithm
		}
		if len(vr.Warnings) > 0 {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings, vr.Warnings...)
		}
		res.SignatureVerify = vr
		dual, _ := ComputeDualMIC(content, micAlg)
		res.DualMIC = dual

		innerHdr, innerBody, _, splitErr := SplitRawMIMEEntity(content)
		if splitErr == nil && (ExtractRawHeader(innerHdr, "Content-Type") != "" || ExtractRawHeader(innerHdr, "Content-Disposition") != "") {
			innerCT := ExtractRawHeader(innerHdr, "Content-Type")
			innerCTE := ExtractRawHeader(innerHdr, "Content-Transfer-Encoding")
			decodedBody, cteErr := decodePayloadTransferEncoding(innerBody, innerCTE)
			if cteErr != nil {
				return finishInboundFailure(res, req,
					"processed/Error: unexpected-processing-error",
					"Malformed Content-Transfer-Encoding inside opaque signed-data.",
					cteErr.Error(),
					dual.Algorithm,
				)
			}
			res.PayloadContentType = innerCT
			res.PayloadFilename = extractFilename(innerHdr, innerCT, "")
			res.DecryptedPayload = decodedBody
		} else {
			res.PayloadContentType = "application/edi-x12"
			res.DecryptedPayload = content
		}

	default:
		// RFC 4130 §7.3.1 / RFC 5402: on encrypted-unsigned or compressed-unsigned messages,
		// MIC covers the decrypted/uncompressed MIME entity (headers + CRLFCRLF + body).
		micSourceBytes := req.RawBody
		if len(lastUnwrappedMIME) > 0 {
			micSourceBytes = lastUnwrappedMIME
		}
		dual, err := ComputeDualMIC(micSourceBytes, requestedMicAlg)
		if err != nil {
			dual, _ = ComputeDualMIC(micSourceBytes, "sha-256")
		}
		res.DualMIC = dual

		decodedBody, cteErr := decodePayloadTransferEncoding(currentBytes, currentCTE)
		if cteErr != nil {
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed Content-Transfer-Encoding on inbound payload.",
				cteErr.Error(),
				dual.Algorithm,
			)
		}
		res.PayloadContentType = currentCT
		if res.PayloadContentType == "" {
			res.PayloadContentType = "application/edi-x12"
		}
		res.PayloadFilename = extractFilename(lastHeaders, res.PayloadContentType, currentCD)
		res.DecryptedPayload = decodedBody
	}

	// Step 4: Policy & signature enforcement, then MDN construction.
	disposition := "processed"
	humanText := fmt.Sprintf("AS2 message %s processed successfully.", msgID)

	if !req.LoopbackMode && ((req.RequireEncrypted && !res.Encrypted) || (req.RequireSigned && !res.Signed)) {
		disposition = "processed/Error: insufficient-message-security"
		humanText = "Inbound AS2 message failed partner encryption/signing security policy."
		if !res.Encrypted && req.RequireEncrypted {
			res.Error = "partner policy requires encryption"
		} else {
			res.Error = "partner policy requires digital signature"
		}
	} else if res.Signed {
		sigOK := res.SignatureVerify.Verified
		if !req.LoopbackMode {
			sigOK = sigOK && res.SignatureVerify.TrustedByPartner
		}
		if !sigOK {
			res.Error = res.SignatureVerify.Error
			if req.LoopbackMode {
				disposition = "processed/Error: integrity-check-failed"
				humanText = fmt.Sprintf("Loopback Diagnostic: signature verification failed (%s).", res.SignatureVerify.Error)
			} else {
				disposition = "processed/Error: authentication-failed"
				humanText = "AS2 signature authentication failed."
			}
		}
	}
	res.Disposition = disposition

	if res.MDNRequested || req.LoopbackMode {
		mdnMsgID := NewMessageID("")
		res.MDNMessageID = mdnMsgID
		mdnCT, mdnBody, err := BuildMDN(MDNOptions{
			AS2From:            as2From,
			AS2To:              as2To,
			MessageID:          mdnMsgID,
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

func finishInboundFailure(res *InboundResult, req InboundRequest, disposition, wireText, internalErr, micAlg string) (*InboundResult, error) {
	res.Disposition = disposition
	res.Error = internalErr
	if req.LoopbackMode && internalErr != "" {
		wireText = internalErr
	}
	if res.MDNRequested || req.LoopbackMode {
		mdnMsgID := NewMessageID("")
		res.MDNMessageID = mdnMsgID
		alg := micAlg
		if alg == "" {
			alg = "sha-256"
		}
		mdnCT, mdnBody, err := BuildMDN(MDNOptions{
			AS2From:            res.AS2From,
			AS2To:              res.AS2To,
			MessageID:          mdnMsgID,
			OriginalMessageID:  res.MessageID,
			ReceivedContentMIC: res.DualMIC.RawMIC,
			Disposition:        disposition,
			HumanText:          wireText,
			Sign:               res.MDNSignedRequested && req.StationCert != nil && req.StationKey != nil,
			MicAlg:             alg,
			Cert:               req.StationCert,
			PrivateKey:         req.StationKey,
		})
		if err != nil {
			return nil, fmt.Errorf("%s (build negative MDN: %w)", internalErr, err)
		}
		res.MDNContentType = mdnCT
		res.MDNBody = mdnBody
	}
	return res, nil
}

func isPKCS7EnvelopedHeader(ct string) bool {
	l := strings.ToLower(ct)
	if !strings.Contains(l, "pkcs7-mime") && !strings.Contains(l, "x-pkcs7-mime") {
		return false
	}
	if strings.Contains(l, "compressed-data") || strings.Contains(l, "signed-data") {
		return false
	}
	return true
}

func isPKCS7OpaqueSignedHeader(ct string) bool {
	l := strings.ToLower(ct)
	return (strings.Contains(l, "pkcs7-mime") || strings.Contains(l, "x-pkcs7-mime")) && strings.Contains(l, "signed-data")
}

func isPKCS7CompressedHeader(ct string) bool {
	l := strings.ToLower(ct)
	return (strings.Contains(l, "pkcs7-mime") || strings.Contains(l, "x-pkcs7-mime")) && strings.Contains(l, "compressed-data")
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

func parseDispositionNotificationOptions(dno string) (signedReq bool, micAlg string, errDisp string, errDetail string) {
	micAlg = "sha-256"
	if strings.TrimSpace(dno) == "" {
		return false, micAlg, "", ""
	}
	signedReq = strings.Contains(dno, "pkcs7-signature")
	for _, seg := range strings.Split(dno, ";") {
		seg = strings.TrimSpace(seg)
		if strings.HasPrefix(seg, "signed-receipt-protocol=") {
			rhs := strings.TrimPrefix(seg, "signed-receipt-protocol=")
			crit, vals := parseDNOCriticalityAndValues(rhs)
			hasPKCS7 := false
			for _, v := range vals {
				if v == "pkcs7-signature" {
					hasPKCS7 = true
					break
				}
			}
			if crit == "required" && !hasPKCS7 {
				return signedReq, micAlg, "failed/Failure: unsupported-format", fmt.Sprintf("required signed-receipt-protocol unsupported: %q", rhs)
			}
		}
		if strings.HasPrefix(seg, "signed-receipt-micalg=") {
			rhs := strings.TrimPrefix(seg, "signed-receipt-micalg=")
			crit, vals := parseDNOCriticalityAndValues(rhs)
			found := ""
			for _, tok := range vals {
				if alg, err := NormalizeMICAlg(tok); err == nil {
					found = alg
					break
				}
			}
			if found != "" {
				micAlg = found
			} else if crit == "required" && len(vals) > 0 {
				return signedReq, micAlg, "failed/Failure: unsupported-MIC-algorithms", fmt.Sprintf("required signed-receipt-micalg unsupported: %q", rhs)
			}
		}
	}
	return signedReq, micAlg, "", ""
}

func parseDNOCriticalityAndValues(rhs string) (crit string, vals []string) {
	parts := strings.Split(rhs, ",")
	for i, p := range parts {
		tok := strings.Trim(strings.TrimSpace(strings.ToLower(p)), `"`)
		if tok == "" {
			continue
		}
		if i == 0 && (tok == "optional" || tok == "required") {
			crit = tok
			continue
		}
		vals = append(vals, tok)
	}
	return crit, vals
}

func parseMicAlgFromOptions(dno string) string {
	_, micAlg, _, _ := parseDispositionNotificationOptions(dno)
	return micAlg
}

func extractFilename(rawHeaders []byte, contentType, fallbackCD string) string {
	cd := ExtractRawHeader(rawHeaders, "Content-Disposition")
	if cd == "" {
		cd = fallbackCD
	}
	if cd != "" {
		if _, params, err := mime.ParseMediaType(cd); err == nil && params["filename"] != "" {
			return params["filename"]
		}
	}
	if _, params, err := mime.ParseMediaType(contentType); err == nil && params["name"] != "" {
		return params["name"]
	}
	return ""
}
