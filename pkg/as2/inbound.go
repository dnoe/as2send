package as2

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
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
	PartnerCert      *x509.Certificate   // Optional in loopback mode
	PartnerCerts     []*x509.Certificate // Optional additional/rollover partner certs
	ExpectedAS2To    string              // Enforced outside LoopbackMode when set
	RequireSigned    bool                // Enforced outside LoopbackMode
	RequireEncrypted bool                // Enforced outside LoopbackMode
	LoopbackMode     bool
	MaxDecompSize    int64
}

type InboundResult struct {
	AS2From                   string           `json:"as2_from"`
	AS2To                     string           `json:"as2_to"`
	MessageID                 string           `json:"message_id"`
	Encrypted                 bool             `json:"encrypted"`
	EncryptionCipher          string           `json:"encryption_cipher,omitempty"`
	Signed                    bool             `json:"signed"`
	SignatureVerify           VerifyResult     `json:"signature_verify"`
	Compressed                bool             `json:"compressed"`
	CompressionStats          CompressionStats `json:"compression_stats,omitempty"`
	DualMIC                   DualMICResult    `json:"dual_mic"`
	CanonicalSigPassed        bool             `json:"canonical_sig_passed,omitempty"`
	PayloadContentType        string           `json:"payload_content_type"`
	PayloadFilename           string           `json:"payload_filename,omitempty"`
	DecryptedPayload          []byte           `json:"-"`
	MDNRequested              bool             `json:"mdn_requested"`
	MDNSignedRequested        bool             `json:"mdn_signed_requested"`
	AsyncMDNURL               string           `json:"async_mdn_url,omitempty"`
	Disposition               string           `json:"disposition"`
	MDNMessageID              string           `json:"mdn_message_id,omitempty"`
	MDNContentType            string           `json:"mdn_content_type"`
	MDNBody                   []byte           `json:"-"`
	DecryptionAttemptedFailed bool             `json:"-"`
	DiagnosticWarnings        []string         `json:"diagnostic_warnings,omitempty"`
	Error                     string           `json:"error,omitempty"`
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

	dno := strings.ToLower(strings.Join(req.Headers.Values("Disposition-Notification-Options"), "; "))
	dnoSignedReq, requestedMicAlg, dnoHasMicAlg, dnoErrDisp, dnoErrDetail := parseDispositionNotificationOptions(dno)
	dnoSignedCritRequired := strings.Contains(dno, "signed-receipt-protocol") && strings.Contains(dno, "required")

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

	// Step 1: Decrypt EnvelopedData if present (dispatch on smime-type or outer CMS ContentInfo OID).
	if shouldAttemptDecrypt(currentCT, currentBytes, currentCTE) {
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		plain, cipherName, err := DecryptCMS(der, req.StationCert, req.StationKey)
		if err != nil {
			res.DecryptionAttemptedFailed = true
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

		if hdr, body, bare, splitErr := SplitRawMIMEEntity(plain); splitErr == nil && looksLikeMIMEHeaderBlock(hdr) {
			if bare {
				res.DiagnosticWarnings = append(res.DiagnosticWarnings, "Decrypted inner MIME entity uses bare LF instead of CRLF")
			}
			lastHeaders = hdr
			currentCT = ExtractRawHeader(hdr, "Content-Type")
			currentCTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(hdr, "Content-Transfer-Encoding")))
			currentCD = ExtractRawHeader(hdr, "Content-Disposition")
			currentBytes = body
		} else {
			lastHeaders = nil
			currentCT = ""
			currentCTE = ""
			currentCD = ""
			currentBytes = plain
		}
	}

	// Step 2: Decompress RFC 3274 CompressedData if outer compressed-then-signed or compressed-only.
	if shouldAttemptDecompress(currentCT, currentBytes, currentCTE) {
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		decomp, stats, err := DecompressCMS(der, 0, req.MaxDecompSize)
		if err != nil {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, fmt.Sprintf("decompress inbound AS2: %v", err), requestedMicAlg)
			}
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

		if hdr, body, _, splitErr := SplitRawMIMEEntity(decomp); splitErr == nil && looksLikeMIMEHeaderBlock(hdr) {
			lastHeaders = hdr
			currentCT = ExtractRawHeader(hdr, "Content-Type")
			currentCTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(hdr, "Content-Transfer-Encoding")))
			currentCD = ExtractRawHeader(hdr, "Content-Disposition")
			currentBytes = body
		} else {
			lastHeaders = nil
			currentCT = ""
			currentCTE = ""
			currentCD = ""
			currentBytes = decomp
		}
	}

	// Step 3: Verify multipart/signed (or opaque pkcs7-mime signed-data) without re-serializing Part 1 bytes.
	partnerCerts := collectPartnerCerts(req.PartnerCert, req.PartnerCerts)
	mediaType, ctParams, _ := mime.ParseMediaType(currentCT)
	switch {
	case strings.EqualFold(mediaType, "multipart/signed"):
		if proto := strings.ToLower(strings.TrimSpace(ctParams["protocol"])); proto != "" && !strings.Contains(proto, "pkcs7-signature") {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, fmt.Sprintf("unsupported multipart/signed protocol %q", proto), requestedMicAlg)
			}
			return finishInboundFailure(res, req,
				"failed/Failure: unsupported-format",
				"Unsupported multipart/signed protocol.",
				fmt.Sprintf("unsupported multipart/signed protocol %q", proto),
				requestedMicAlg,
			)
		}
		res.Signed = true
		sp, err := ExtractSignedParts(currentCT, currentBytes)
		if err != nil {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, fmt.Sprintf("extract signed parts: %v", err), requestedMicAlg)
			}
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
				if !dnoHasMicAlg {
					requestedMicAlg = norm
				}
			}
		}

		vr := VerifyDetachedCMSWithCerts(sp.SignatureDER, sp.Part1Raw, partnerCerts)
		micAlg := requestedMicAlg
		if vr.DigestAlgorithm != "" {
			if ctMicAlg != "" && ctMicAlg != vr.DigestAlgorithm {
				res.DiagnosticWarnings = append(res.DiagnosticWarnings,
					fmt.Sprintf("multipart/signed micalg=%s differs from SignerInfo digest OID %s; using %s for Received-Content-MIC.", ctMicAlg, vr.DigestAlgorithm, vr.DigestAlgorithm))
			}
			if !dnoHasMicAlg {
				micAlg = vr.DigestAlgorithm
			}
		}

		// Unwrap Part 1 MIME entity BEFORE ComputeDualMIC so compressed/binary payloads skip CRLF scanning.
		p1Hdr, p1Body, _, err := SplitRawMIMEEntity(sp.Part1Raw)
		if err != nil {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, fmt.Sprintf("split signed part1 MIME entity: %v", err), requestedMicAlg)
			}
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed signed Part 1 MIME entity.",
				fmt.Sprintf("split signed part1 MIME entity: %v", err),
				micAlg,
			)
		}
		p1CT := ExtractRawHeader(p1Hdr, "Content-Type")
		p1CTE := strings.ToLower(strings.TrimSpace(ExtractRawHeader(p1Hdr, "Content-Transfer-Encoding")))
		isBinaryPart1 := isBinaryPayload(p1CT, p1CTE, p1Body)
		p1HdrBareLF := countBareLF(p1Hdr)
		skipCanon := isBinaryPart1 && p1HdrBareLF == 0

		var dual DualMICResult
		if isBinaryPart1 && p1HdrBareLF > 0 {
			// Canonicalize ONLY MIME headers when the body is binary DER (never corrupt 0x0A -> 0x0D0A in CompressedData).
			dual = computeBinaryHeaderDualMIC(sp.Part1Raw, p1Hdr, p1Body, micAlg)
		} else {
			dual = computeInboundDualMIC(sp.Part1Raw, micAlg, skipCanon)
		}
		res.DualMIC = dual

		if !vr.Verified && dual.CRLFViolation && (req.LoopbackMode || len(sp.Part1Raw) <= 1<<20) {
			canonBytes := canonicalizeForMIC(sp.Part1Raw, p1Hdr, p1Body, isBinaryPart1)
			canonVR := VerifyDetachedCMSWithCerts(sp.SignatureDER, canonBytes, partnerCerts)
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

		if vr.Verified && dual.CRLFViolation {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings,
				fmt.Sprintf("Sender transmitted %d bare LF line endings in signed Part 1 (raw MIC=%s vs CRLF MIC=%s).",
					dual.BareLFCount, dual.RawMIC, dual.CanonicalMIC))
		}
		if isPKCS7CompressedHeader(p1CT) || IsCompressedCMS(peekUnwrappedPrefix(p1Body, p1CTE)) {
			der := unwrapBinaryOrBase64(p1Body, p1CTE)
			decomp, stats, err := DecompressCMS(der, 0, req.MaxDecompSize)
			if err != nil {
				if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(vr.Verified && vr.TrustedByPartner) {
					return finishMaskedDecryptFailure(res, req, fmt.Sprintf("decompress signed Part 1: %v", err), requestedMicAlg)
				}
				return finishInboundFailure(res, req,
					"processed/Error: decompression-failed",
					"Decompression of signed AS2 payload failed.",
					fmt.Sprintf("decompress signed Part 1: %v", err),
					dual.Algorithm,
				)
			}
			res.Compressed = true
			res.CompressionStats = stats
			if dHdr, dBody, _, splitErr := SplitRawMIMEEntity(decomp); splitErr == nil && looksLikeMIMEHeaderBlock(dHdr) {
				p1Hdr = dHdr
				p1CT = ExtractRawHeader(dHdr, "Content-Type")
				p1CTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(dHdr, "Content-Transfer-Encoding")))
				p1Body = dBody
			} else {
				p1Hdr = nil
				p1CT = ""
				p1CTE = ""
				p1Body = decomp
			}
		}
		decodedBody, cteErr := decodePayloadTransferEncoding(p1Body, p1CTE)
		if cteErr != nil {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(vr.Verified && vr.TrustedByPartner) {
				return finishMaskedDecryptFailure(res, req, cteErr.Error(), requestedMicAlg)
			}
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

	case shouldTreatAsOpaqueSigned(currentCT, currentBytes, currentCTE):
		res.Signed = true
		der := unwrapBinaryOrBase64(currentBytes, currentCTE)
		content, vr := VerifyOpaqueCMSWithCerts(der, partnerCerts)
		micAlg := requestedMicAlg
		if vr.DigestAlgorithm != "" && !dnoHasMicAlg {
			micAlg = vr.DigestAlgorithm
		}
		if len(vr.Warnings) > 0 {
			res.DiagnosticWarnings = append(res.DiagnosticWarnings, vr.Warnings...)
		}
		res.SignatureVerify = vr

		var dual DualMICResult
		var innerHdr, innerBody []byte
		var splitErr error
		var hasMIMEHeaders bool

		// Inspect binary/compressed content BEFORE ComputeDualMIC to avoid scanning binary payloads.
		if IsCompressedCMS(content) {
			dual = computeInboundDualMIC(content, micAlg, true)
			res.DualMIC = dual
			decomp, stats, dErr := DecompressCMS(content, 0, req.MaxDecompSize)
			if dErr != nil {
				if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(vr.Verified && vr.TrustedByPartner) {
					return finishMaskedDecryptFailure(res, req, fmt.Sprintf("decompress opaque signed payload: %v", dErr), requestedMicAlg)
				}
				return finishInboundFailure(res, req,
					"processed/Error: decompression-failed",
					"Decompression of opaque signed AS2 payload failed.",
					fmt.Sprintf("decompress opaque signed payload: %v", dErr),
					dual.Algorithm,
				)
			}
			res.Compressed = true
			res.CompressionStats = stats
			content = decomp
			innerHdr, innerBody, _, splitErr = SplitRawMIMEEntity(content)
			hasMIMEHeaders = splitErr == nil && looksLikeMIMEHeaderBlock(innerHdr)
		} else {
			innerHdr, innerBody, _, splitErr = SplitRawMIMEEntity(content)
			hasMIMEHeaders = splitErr == nil && looksLikeMIMEHeaderBlock(innerHdr)
			skipCanon := false
			if hasMIMEHeaders {
				innerCT := ExtractRawHeader(innerHdr, "Content-Type")
				innerCTE := strings.ToLower(strings.TrimSpace(ExtractRawHeader(innerHdr, "Content-Transfer-Encoding")))
				skipCanon = isBinaryPayload(innerCT, innerCTE, innerBody) && countBareLF(innerHdr) == 0
			}
			dual = computeInboundDualMIC(content, micAlg, skipCanon)
			res.DualMIC = dual
		}

		if hasMIMEHeaders {
			innerCT := ExtractRawHeader(innerHdr, "Content-Type")
			innerCTE := strings.ToLower(strings.TrimSpace(ExtractRawHeader(innerHdr, "Content-Transfer-Encoding")))
			if isPKCS7CompressedHeader(innerCT) || IsCompressedCMS(peekUnwrappedPrefix(innerBody, innerCTE)) {
				cDER := unwrapBinaryOrBase64(innerBody, innerCTE)
				decomp, stats, dErr := DecompressCMS(cDER, 0, req.MaxDecompSize)
				if dErr != nil {
					if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(vr.Verified && vr.TrustedByPartner) {
						return finishMaskedDecryptFailure(res, req, fmt.Sprintf("decompress opaque signed inner MIME: %v", dErr), requestedMicAlg)
					}
					return finishInboundFailure(res, req,
						"processed/Error: decompression-failed",
						"Decompression of opaque signed AS2 payload failed.",
						fmt.Sprintf("decompress opaque signed inner MIME: %v", dErr),
						dual.Algorithm,
					)
				}
				res.Compressed = true
				res.CompressionStats = stats
				if dHdr, dBody, _, sErr := SplitRawMIMEEntity(decomp); sErr == nil && looksLikeMIMEHeaderBlock(dHdr) {
					innerHdr = dHdr
					innerCT = ExtractRawHeader(dHdr, "Content-Type")
					innerCTE = strings.ToLower(strings.TrimSpace(ExtractRawHeader(dHdr, "Content-Transfer-Encoding")))
					innerBody = dBody
				} else {
					innerHdr = nil
					innerCT = ""
					innerCTE = ""
					innerBody = decomp
				}
			}
			decodedBody, cteErr := decodePayloadTransferEncoding(innerBody, innerCTE)
			if cteErr != nil {
				if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(vr.Verified && vr.TrustedByPartner) {
					return finishMaskedDecryptFailure(res, req, cteErr.Error(), requestedMicAlg)
				}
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
		if isPKCS7, _ := pkcs7HeaderSMIMEType(currentCT); isPKCS7 {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, fmt.Sprintf("unsupported inner pkcs7-mime Content-Type %q", currentCT), requestedMicAlg)
			}
			return finishInboundFailure(res, req,
				"failed/Failure: unsupported-format",
				"Unsupported PKCS#7/CMS media type or ContentInfo OID.",
				fmt.Sprintf("unsupported pkcs7-mime Content-Type %q", currentCT),
				requestedMicAlg,
			)
		}

		decodedBody, cteErr := decodePayloadTransferEncoding(currentBytes, currentCTE)
		if cteErr != nil {
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, cteErr.Error(), requestedMicAlg)
			}
			return finishInboundFailure(res, req,
				"processed/Error: unexpected-processing-error",
				"Malformed Content-Transfer-Encoding on inbound payload.",
				cteErr.Error(),
				requestedMicAlg,
			)
		}
		// RFC 4130 §7.3.1 / RFC 5402: on encrypted-unsigned or compressed-unsigned messages,
		// MIC covers the decrypted/uncompressed MIME entity (headers + CRLFCRLF + body).
		// On plain unsigned & unencrypted messages with outer CTE (base64/quoted-printable),
		// MIC covers the decoded payload bytes.
		micSourceBytes := decodedBody
		if len(lastUnwrappedMIME) > 0 {
			micSourceBytes = lastUnwrappedMIME
		}
		dual, err := ComputeDualMIC(micSourceBytes, requestedMicAlg)
		if err != nil {
			dual, _ = ComputeDualMIC(micSourceBytes, "sha-256")
		}
		res.DualMIC = dual
		res.PayloadContentType = currentCT
		if res.PayloadContentType == "" {
			res.PayloadContentType = "application/edi-x12"
		}
		res.PayloadFilename = extractFilename(lastHeaders, res.PayloadContentType, currentCD)
		res.DecryptedPayload = decodedBody
	}

	// Step 3b: Reject disposition-notification MDN MIME payloads inside inbound AS2 message processing (NIT-CVJ).
	if isDispositionNotificationPayload(res.PayloadContentType) {
		if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !(res.Signed && res.SignatureVerify.Verified && res.SignatureVerify.TrustedByPartner) {
			return finishMaskedDecryptFailure(res, req, fmt.Sprintf("rejected disposition-notification MDN MIME payload inside inbound AS2 message (%s)", res.PayloadContentType), requestedMicAlg)
		}
		return finishInboundFailure(res, req,
			"processed/Error: unexpected-processing-error",
			"Disposition-notification MDN cannot be processed as an inbound AS2 EDI payload.",
			fmt.Sprintf("rejected disposition-notification MDN MIME payload inside inbound AS2 message (%s)", res.PayloadContentType),
			res.DualMIC.Algorithm,
		)
	}

	// Step 4: Policy & signature enforcement, then MDN construction.
	disposition := "processed"
	humanText := fmt.Sprintf("AS2 message %s processed successfully.", msgID)

	if !req.LoopbackMode && req.RequireSigned && res.Encrypted && !res.Signed {
		return finishMaskedDecryptFailure(res, req, "partner policy requires digital signature inside encrypted envelope", requestedMicAlg)
	} else if !req.LoopbackMode && ((req.RequireEncrypted && !res.Encrypted) || (req.RequireSigned && !res.Signed)) {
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
			if !req.LoopbackMode && req.RequireSigned && res.Encrypted {
				return finishMaskedDecryptFailure(res, req, res.SignatureVerify.Error, requestedMicAlg)
			}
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
		if res.MDNSignedRequested && dnoSignedCritRequired && (req.StationCert == nil || req.StationKey == nil) {
			disposition = "failed/Failure: unsupported-format"
			humanText = "Receiver cannot satisfy signed-receipt-protocol=required."
			res.Error = "signed MDN requested but station signing cert/key unavailable"
			res.Disposition = disposition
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
				Sign:               false,
				MicAlg:             res.DualMIC.Algorithm,
			})
			if err != nil {
				return nil, fmt.Errorf("build MDN: %w", err)
			}
			res.MDNContentType = mdnCT
			res.MDNBody = mdnBody
			return res, nil
		}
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

// finishMaskedDecryptFailure collapses any post-decryption error prior to
// Verified && TrustedByPartner signature verification on RequireSigned encrypted
// stations into an identical decryption-failed MDN (empty MIC, constant human text,
// request-derived signing alg) to eliminate CBC padding/format oracles (NIT-DSG).
func finishMaskedDecryptFailure(res *InboundResult, req InboundRequest, internalErr, requestedMicAlg string) (*InboundResult, error) {
	res.DualMIC = DualMICResult{}
	return finishInboundFailure(res, req,
		"processed/Error: decryption-failed",
		"AS2 payload decryption failed.",
		internalErr,
		requestedMicAlg,
	)
}

func finishInboundFailure(res *InboundResult, req InboundRequest, disposition, wireText, internalErr, micAlg string) (*InboundResult, error) {
	res.Disposition = disposition
	res.Error = internalErr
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

func isPKCS7MediaType(mediaType string) bool {
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	return mt == "application/pkcs7-mime" || mt == "application/x-pkcs7-mime"
}

func isDispositionNotificationPayload(ct string) bool {
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	if mt == "message/disposition-notification" {
		return true
	}
	if mt == "multipart/report" && strings.EqualFold(strings.TrimSpace(params["report-type"]), "disposition-notification") {
		return true
	}
	return false
}

func pkcs7HeaderSMIMEType(ct string) (isPKCS7 bool, smimeType string) {
	mt, params, err := mime.ParseMediaType(ct)
	if err == nil && isPKCS7MediaType(mt) {
		return true, strings.ToLower(strings.TrimSpace(params["smime-type"]))
	}
	l := strings.ToLower(ct)
	if !strings.Contains(l, "pkcs7-mime") && !strings.Contains(l, "x-pkcs7-mime") {
		return false, ""
	}
	switch {
	case strings.Contains(l, "authenveloped-data"):
		return true, "authenveloped-data"
	case strings.Contains(l, "enveloped-data"):
		return true, "enveloped-data"
	case strings.Contains(l, "compressed-data"):
		return true, "compressed-data"
	case strings.Contains(l, "signed-data"):
		return true, "signed-data"
	default:
		return true, ""
	}
}

func shouldAttemptDecrypt(ct string, raw []byte, cte string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	if ok {
		switch st {
		case "enveloped-data", "authenveloped-data":
			return true
		case "compressed-data", "signed-data":
			return false
		case "":
			// RFC 5751 §3.2.1: smime-type is optional; sniff outer CMS ContentInfo OID.
			der := peekUnwrappedPrefix(raw, cte)
			if oid, hasOID := PeekCMSContentTypeOID(der); hasOID {
				return oid.Equal(oidCMSEnvelopedData) || oid.Equal(oidCMSAuthEnvelopedData)
			}
			return true
		default:
			return false
		}
	}
	return ct == "" && IsEnvelopedCMS(peekUnwrappedPrefix(raw, cte))
}

func shouldAttemptDecompress(ct string, raw []byte, cte string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	if ok {
		switch st {
		case "compressed-data":
			return true
		case "enveloped-data", "authenveloped-data", "signed-data":
			return false
		case "":
			return IsCompressedCMS(peekUnwrappedPrefix(raw, cte))
		default:
			return false
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), "multipart/") {
		return false
	}
	return isPKCS7CompressedHeader(ct) || IsCompressedCMS(peekUnwrappedPrefix(raw, cte))
}

func shouldTreatAsOpaqueSigned(ct string, raw []byte, cte string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	if ok {
		switch st {
		case "signed-data":
			return true
		case "enveloped-data", "authenveloped-data", "compressed-data":
			return false
		case "":
			return isSignedCMS(peekUnwrappedPrefix(raw, cte))
		default:
			return false
		}
	}
	return ct == "" && isSignedCMS(peekUnwrappedPrefix(raw, cte))
}

func peekUnwrappedPrefix(body []byte, cte string) []byte {
	if len(body) == 0 {
		return nil
	}
	if body[0] == 0x30 {
		return body
	}
	isB64 := strings.EqualFold(strings.TrimSpace(cte), "base64")
	if !isB64 {
		first, ok := firstNonWSByte(body)
		if !ok || first != 'M' {
			return body
		}
	}
	var prefixChars [96]byte
	n := 0
	for i := 0; i < len(body) && n < len(prefixChars); i++ {
		c := body[i]
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		prefixChars[n] = c
		n++
	}
	if n < 4 {
		return body
	}
	// Decode a multiple of 4 base64 characters if we truncated a larger input.
	decLen := n
	if decLen == len(prefixChars) {
		decLen -= decLen % 4
	}
	if out, err := base64.StdEncoding.DecodeString(string(prefixChars[:decLen])); err == nil && len(out) > 0 {
		return out
	}
	if out, err := base64.RawStdEncoding.DecodeString(string(prefixChars[:decLen])); err == nil && len(out) > 0 {
		return out
	}
	return body
}

func looksLikeMIMEHeaderBlock(hdr []byte) bool {
	if len(hdr) == 0 {
		return false
	}
	sawHeader := false
	hasKnownMIME := false
	pos := 0
	for pos < len(hdr) {
		end := bytes.IndexByte(hdr[pos:], '\n')
		var line []byte
		if end < 0 {
			line = hdr[pos:]
			pos = len(hdr)
		} else {
			line = hdr[pos : pos+end]
			pos += end + 1
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if !sawHeader {
				return false
			}
			continue
		}
		colon := bytes.IndexByte(line, ':')
		if colon <= 0 {
			return false
		}
		name := line[:colon]
		for i := 0; i < len(name); i++ {
			c := name[i]
			if c < 0x21 || c > 0x7e {
				return false
			}
		}
		sawHeader = true
		if bytes.EqualFold(name, []byte("content-type")) ||
			bytes.EqualFold(name, []byte("content-transfer-encoding")) ||
			bytes.EqualFold(name, []byte("content-disposition")) ||
			bytes.EqualFold(name, []byte("mime-version")) {
			hasKnownMIME = true
		}
	}
	return sawHeader && hasKnownMIME
}

func isBinaryPayload(ct, cte string, body []byte) bool {
	if isPKCS7CompressedHeader(ct) || IsCompressedCMS(peekUnwrappedPrefix(body, cte)) {
		return true
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil || mt == "" {
		return false
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	if strings.HasPrefix(mt, "text/") {
		return false
	}
	switch mt {
	case "application/edi-x12", "application/edifact", "application/edi-consent",
		"application/xml", "application/json", "application/xhtml+xml":
		return false
	default:
		return true
	}
}

func isPKCS7EnvelopedHeader(ct string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	return ok && st != "compressed-data" && st != "signed-data"
}

func isPKCS7OpaqueSignedHeader(ct string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	return ok && st == "signed-data"
}

func isPKCS7CompressedHeader(ct string) bool {
	ok, st := pkcs7HeaderSMIMEType(ct)
	return ok && st == "compressed-data"
}

func unwrapBinaryOrBase64(raw []byte, cte string) []byte {
	normCTE := strings.ToLower(strings.TrimSpace(cte))
	if normCTE == "base64" || normCTE == "quoted-printable" {
		out, err := decodeTransferBytes(raw, normCTE)
		if err == nil && len(out) > 0 {
			return out
		}
		return raw
	}
	if len(raw) > 0 && raw[0] == 0x30 {
		return raw
	}
	out, err := decodeTransferBytes(raw, normCTE)
	if err == nil && len(out) > 0 {
		return out
	}
	return raw
}

func parseDispositionNotificationOptions(dno string) (signedReq bool, micAlg string, hasMicAlg bool, errDisp string, errDetail string) {
	micAlg = "sha-256"
	if strings.TrimSpace(dno) == "" {
		return false, micAlg, false, "", ""
	}
	for _, seg := range strings.Split(dno, ";") {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		attr, rhs, ok := strings.Cut(seg, "=")
		if !ok {
			continue
		}
		attr = strings.TrimSpace(strings.ToLower(attr))
		crit, vals := parseDNOCriticalityAndValues(rhs)

		switch attr {
		case "signed-receipt-protocol":
			hasPKCS7 := false
			for _, v := range vals {
				switch v {
				case "pkcs7-signature", "x-pkcs7-signature",
					"application/pkcs7-signature", "application/x-pkcs7-signature":
					hasPKCS7 = true
				}
				if hasPKCS7 {
					break
				}
			}
			if hasPKCS7 {
				signedReq = true
			}
			if crit == "required" && !hasPKCS7 {
				return signedReq, micAlg, hasMicAlg, "failed/Failure: unsupported-format", fmt.Sprintf("required signed-receipt-protocol unsupported: %q", rhs)
			}
		case "signed-receipt-micalg":
			found := ""
			for _, tok := range vals {
				if alg, err := NormalizeMICAlg(tok); err == nil {
					found = alg
					break
				}
			}
			if found != "" {
				micAlg = found
				hasMicAlg = true
			} else if crit == "required" {
				return signedReq, micAlg, false, "failed/Failure: unsupported-MIC-algorithms", fmt.Sprintf("required signed-receipt-micalg unsupported: %q", rhs)
			}
		default:
			if crit == "required" {
				return signedReq, micAlg, hasMicAlg, "failed/Failure: unsupported-format", fmt.Sprintf("required DNO parameter %q unsupported", attr)
			}
		}
	}
	return signedReq, micAlg, hasMicAlg, "", ""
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
	_, micAlg, _, _, _ := parseDispositionNotificationOptions(dno)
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

func collectPartnerCerts(primary *x509.Certificate, extra []*x509.Certificate) []*x509.Certificate {
	if primary == nil && len(extra) == 0 {
		return nil
	}
	out := make([]*x509.Certificate, 0, 1+len(extra))
	if primary != nil {
		out = append(out, primary)
	}
	for _, c := range extra {
		if c != nil && !containsCert(out, c) {
			out = append(out, c)
		}
	}
	return out
}

func canonicalizeForMIC(part1Raw, p1Hdr, p1Body []byte, isBinaryPart1 bool) []byte {
	if !isBinaryPart1 {
		canon, _ := CanonicalizeCRLF(part1Raw)
		return canon
	}
	canonHdr, _ := CanonicalizeCRLF(p1Hdr)
	out := make([]byte, 0, len(canonHdr)+4+len(p1Body))
	out = append(out, canonHdr...)
	out = append(out, '\r', '\n', '\r', '\n')
	out = append(out, p1Body...)
	return out
}

func computeBinaryHeaderDualMIC(part1Raw, p1Hdr, p1Body []byte, micAlg string) DualMICResult {
	canonAlg, err := NormalizeMICAlg(micAlg)
	if err != nil {
		canonAlg = "sha-256"
	}
	rawMIC, _ := ComputeMIC(part1Raw, canonAlg)
	canonHdr, bareLFs := CanonicalizeCRLF(p1Hdr)
	var sepBareLF int
	if bytes.Contains(part1Raw[len(p1Hdr):len(part1Raw)-len(p1Body)], []byte("\n")) && !bytes.Contains(part1Raw[len(p1Hdr):len(part1Raw)-len(p1Body)], []byte("\r\n\r\n")) {
		sepBareLF = countBareLF(part1Raw[len(p1Hdr) : len(part1Raw)-len(p1Body)])
	}
	totalBare := bareLFs + sepBareLF
	canonBytes := make([]byte, 0, len(canonHdr)+4+len(p1Body))
	canonBytes = append(canonBytes, canonHdr...)
	canonBytes = append(canonBytes, '\r', '\n', '\r', '\n')
	canonBytes = append(canonBytes, p1Body...)
	canonMIC, _ := ComputeMIC(canonBytes, canonAlg)
	return DualMICResult{
		Algorithm:     canonAlg,
		RawMIC:        rawMIC,
		CanonicalMIC:  canonMIC,
		BareLFCount:   totalBare,
		CRLFViolation: totalBare > 0,
	}
}

func computeInboundDualMIC(raw []byte, micAlg string, skipCanon bool) DualMICResult {
	if skipCanon {
		canonAlg, err := NormalizeMICAlg(micAlg)
		if err != nil {
			canonAlg = "sha-256"
		}
		rawMIC, err := ComputeMIC(raw, canonAlg)
		if err != nil {
			canonAlg = "sha-256"
			rawMIC, _ = ComputeMIC(raw, canonAlg)
		}
		return DualMICResult{
			Algorithm:     canonAlg,
			RawMIC:        rawMIC,
			CanonicalMIC:  rawMIC,
			BareLFCount:   0,
			CRLFViolation: false,
		}
	}
	dual, err := ComputeDualMIC(raw, micAlg)
	if err != nil {
		dual, _ = ComputeDualMIC(raw, "sha-256")
	}
	return dual
}
