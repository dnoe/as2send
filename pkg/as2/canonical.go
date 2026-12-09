package as2

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"strings"
)

var (
	ErrInvalidMultipart = errors.New("as2: invalid multipart/signed or multipart entity")
	ErrUnsupportedMIC   = errors.New("as2: unsupported micalg")
)

// SignedParts contains the verbatim byte slices extracted from a multipart/signed entity
// without passing through net/mail or mime/multipart re-serialization.
type SignedParts struct {
	Boundary      string
	MicAlg        string
	Part1Raw      []byte // Exact verbatim bytes of Part 1 (headers + CRLFCRLF + body)
	Part2Headers  []byte
	Part2BodyRaw  []byte // Raw signature body bytes (may be base64-encoded or binary DER)
	Part2Encoding string
	SignatureDER  []byte
	UsedBareLF    bool
}

// DualMICResult holds both the exact wire MIC and a CRLF-canonicalized MIC for loopback diagnostics.
type DualMICResult struct {
	Algorithm     string `json:"algorithm"`
	RawMIC        string `json:"raw_mic"`
	CanonicalMIC  string `json:"canonical_mic"`
	BareLFCount   int    `json:"bare_lf_count"`
	CRLFViolation bool   `json:"crlf_violation"`
}

// NormalizeMICAlg maps RFC 4130/5751 micalg aliases to canonical RFC 4130 names ("sha-256" or "sha-1").
func NormalizeMICAlg(alg string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(alg))
	a = strings.Trim(a, `"`)
	switch a {
	case "", "sha-256", "sha256":
		return "sha-256", nil
	case "sha-1", "sha1":
		return "sha-1", nil
	default:
		return "", fmt.Errorf("%w: %q", ErrUnsupportedMIC, alg)
	}
}

// ComputeMIC computes the RFC 4130 §7.3.1 Message Integrity Check over raw verbatim bytes
// and returns "<base64-digest>, <alg>" (e.g. "7v8A...=, sha-256").
func ComputeMIC(raw []byte, alg string) (string, error) {
	canonAlg, err := NormalizeMICAlg(alg)
	if err != nil {
		return "", err
	}
	var sum []byte
	switch canonAlg {
	case "sha-256":
		d := sha256.Sum256(raw)
		sum = d[:]
	case "sha-1":
		d := sha1.Sum(raw)
		sum = d[:]
	}
	return base64.StdEncoding.EncodeToString(sum) + ", " + canonAlg, nil
}

// CanonicalizeCRLF converts bare '\n' bytes (not preceded by '\r') into '\r\n'
// and returns the canonicalized slice along with the count of bare LFs found.
func CanonicalizeCRLF(raw []byte) ([]byte, int) {
	bareLFs := 0
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' && (i == 0 || raw[i-1] != '\r') {
			bareLFs++
		}
	}
	if bareLFs == 0 {
		return raw, 0
	}
	out := make([]byte, 0, len(raw)+bareLFs)
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' && (i == 0 || raw[i-1] != '\r') {
			out = append(out, '\r', '\n')
			continue
		}
		out = append(out, raw[i])
	}
	return out, bareLFs
}

// ComputeDualMIC computes both the wire MIC and a CRLF-canonicalized MIC so diagnostics
// can pinpoint broken senders transmitting bare LF instead of CRLF.
func ComputeDualMIC(raw []byte, alg string) (DualMICResult, error) {
	canonAlg, err := NormalizeMICAlg(alg)
	if err != nil {
		return DualMICResult{}, err
	}
	rawMIC, err := ComputeMIC(raw, canonAlg)
	if err != nil {
		return DualMICResult{}, err
	}
	canonBytes, bareLFs := CanonicalizeCRLF(raw)
	canonMIC := rawMIC
	if bareLFs > 0 {
		canonMIC, err = ComputeMIC(canonBytes, canonAlg)
		if err != nil {
			return DualMICResult{}, err
		}
	}
	return DualMICResult{
		Algorithm:     canonAlg,
		RawMIC:        rawMIC,
		CanonicalMIC:  canonMIC,
		BareLFCount:   bareLFs,
		CRLFViolation: bareLFs > 0 && rawMIC != canonMIC,
	}, nil
}

// ExtractMultipartParts performs zero-reformatting raw byte-slice boundary scanning on any multipart entity.
// It never passes the payload through net/mail or mime/multipart.
func ExtractMultipartParts(contentType string, rawBody []byte) (boundary string, params map[string]string, parts [][]byte, usedBareLF bool, err error) {
	_, params, err = mime.ParseMediaType(contentType)
	if err != nil {
		return "", nil, nil, false, fmt.Errorf("%w: parse Content-Type: %v", ErrInvalidMultipart, err)
	}
	boundary = params["boundary"]
	if boundary == "" {
		return "", nil, nil, false, fmt.Errorf("%w: missing boundary parameter", ErrInvalidMultipart)
	}

	dashBoundary := []byte("--" + boundary)
	firstIdx := -1
	if bytes.HasPrefix(rawBody, dashBoundary) {
		firstIdx = 0
	} else if idx := bytes.Index(rawBody, append([]byte("\r\n"), dashBoundary...)); idx >= 0 {
		firstIdx = idx + 2
	} else if idx := bytes.Index(rawBody, append([]byte("\n"), dashBoundary...)); idx >= 0 {
		firstIdx = idx + 1
		usedBareLF = true
	}
	if firstIdx < 0 {
		return "", nil, nil, false, fmt.Errorf("%w: opening boundary not found", ErrInvalidMultipart)
	}

	pos := firstIdx + len(dashBoundary)
	if pos+2 <= len(rawBody) && rawBody[pos] == '\r' && rawBody[pos+1] == '\n' {
		pos += 2
	} else if pos < len(rawBody) && rawBody[pos] == '\n' {
		pos++
		usedBareLF = true
	} else {
		return "", nil, nil, false, fmt.Errorf("%w: malformed opening boundary terminator", ErrInvalidMultipart)
	}

	for pos < len(rawBody) {
		nextIdx, delimLen, endMarker, bare, found := findNextBoundary(rawBody, pos, dashBoundary)
		if !found {
			return "", nil, nil, false, fmt.Errorf("%w: closing boundary not found", ErrInvalidMultipart)
		}
		if bare {
			usedBareLF = true
		}
		parts = append(parts, rawBody[pos:nextIdx])
		pos = nextIdx + delimLen
		if endMarker {
			break
		}
	}
	if len(parts) == 0 {
		return "", nil, nil, false, fmt.Errorf("%w: zero parts found", ErrInvalidMultipart)
	}
	return boundary, params, parts, usedBareLF, nil
}

// findNextBoundary searches from `start` for `\r\n--boundary` or `\n--boundary` followed by
// `\r\n`, `\n`, or `--`. It returns the start index of the preceding line break (so the caller
// can exclude the boundary-preceding CRLF/LF from Part N per RFC 2046 §5.1.1).
func findNextBoundary(raw []byte, start int, dashBoundary []byte) (partEnd int, consumeLen int, isClose bool, bareLF bool, found bool) {
	crlfDelim := make([]byte, 2+len(dashBoundary))
	crlfDelim[0] = '\r'
	crlfDelim[1] = '\n'
	copy(crlfDelim[2:], dashBoundary)

	lfDelim := make([]byte, 1+len(dashBoundary))
	lfDelim[0] = '\n'
	copy(lfDelim[1:], dashBoundary)

	idx := start
	for idx < len(raw) {
		cIdx := bytes.Index(raw[idx:], crlfDelim)
		lIdx := bytes.Index(raw[idx:], lfDelim)

		cand := -1
		prefixLen := 0
		candBare := false
		if cIdx >= 0 && (lIdx < 0 || cIdx <= lIdx) {
			cand = idx + cIdx
			prefixLen = 2
		} else if lIdx >= 0 {
			cand = idx + lIdx
			prefixLen = 1
			if cand == 0 || raw[cand-1] != '\r' {
				candBare = true
			} else {
				idx = cand + 1
				continue
			}
		} else {
			return 0, 0, false, false, false
		}

		after := cand + prefixLen + len(dashBoundary)
		if after+2 <= len(raw) && raw[after] == '-' && raw[after+1] == '-' {
			return cand, (after + 2) - cand, true, candBare, true
		}
		if after+2 <= len(raw) && raw[after] == '\r' && raw[after+1] == '\n' {
			return cand, (after + 2) - cand, false, candBare, true
		}
		if after < len(raw) && raw[after] == '\n' {
			return cand, (after + 1) - cand, false, true, true
		}
		idx = cand + 1
	}
	return 0, 0, false, false, false
}

// ExtractSignedParts extracts the exact verbatim bytes of Part 1 and the detached PKCS#7 signature
// from Part 2 of an RFC 4130 multipart/signed entity.
func ExtractSignedParts(contentType string, rawBody []byte) (SignedParts, error) {
	boundary, params, parts, usedBareLF, err := ExtractMultipartParts(contentType, rawBody)
	if err != nil {
		return SignedParts{}, err
	}
	if len(parts) != 2 {
		return SignedParts{}, fmt.Errorf("%w: expected 2 parts in multipart/signed, got %d", ErrInvalidMultipart, len(parts))
	}
	part1 := parts[0]
	part2 := parts[1]

	p2Hdr, p2Body, bare2, err := SplitRawMIMEEntity(part2)
	if err != nil {
		return SignedParts{}, fmt.Errorf("%w: split signature part: %v", ErrInvalidMultipart, err)
	}
	if bare2 {
		usedBareLF = true
	}
	cte := strings.ToLower(strings.TrimSpace(ExtractRawHeader(p2Hdr, "Content-Transfer-Encoding")))
	sigDER, err := decodeTransferBytes(p2Body, cte)
	if err != nil {
		return SignedParts{}, fmt.Errorf("%w: decode signature part: %v", ErrInvalidMultipart, err)
	}
	return SignedParts{
		Boundary:      boundary,
		MicAlg:        params["micalg"],
		Part1Raw:      part1,
		Part2Headers:  p2Hdr,
		Part2BodyRaw:  p2Body,
		Part2Encoding: cte,
		SignatureDER:  sigDER,
		UsedBareLF:    usedBareLF,
	}, nil
}

// SplitRawMIMEEntity splits a raw MIME entity into header bytes and body bytes at the first
// `\r\n\r\n` (or `\n\n`) without parsing or reformatting any header lines.
func SplitRawMIMEEntity(raw []byte) (headers []byte, body []byte, usedBareLF bool, err error) {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		if lfIdx := bytes.Index(raw[:idx], []byte("\n\n")); lfIdx >= 0 {
			return raw[:lfIdx], raw[lfIdx+2:], true, nil
		}
		return raw[:idx], raw[idx+4:], false, nil
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return raw[:idx], raw[idx+2:], true, nil
	}
	return nil, nil, false, fmt.Errorf("%w: missing MIME header/body separator", ErrInvalidMultipart)
}

// ExtractRawHeader performs a lightweight case-insensitive header lookup (with simple folded-line unfolding)
// directly on raw header bytes without modifying or re-serializing the original slice.
func ExtractRawHeader(rawHeaders []byte, name string) string {
	target := strings.ToLower(name)
	lines := strings.Split(string(bytes.ReplaceAll(rawHeaders, []byte("\r\n"), []byte("\n"))), "\n")
	var val string
	capturing := false
	for _, line := range lines {
		if line == "" {
			continue
		}
		if (line[0] == ' ' || line[0] == '\t') && capturing {
			val += " " + strings.TrimSpace(line)
			continue
		}
		capturing = false
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), target) {
			val = strings.TrimSpace(v)
			capturing = true
		}
	}
	return val
}

func decodeTransferBytes(body []byte, cte string) ([]byte, error) {
	switch cte {
	case "base64":
		cleaned := stripWhitespace(body)
		out, err := base64.StdEncoding.DecodeString(string(cleaned))
		if err != nil {
			out, err = base64.RawStdEncoding.DecodeString(string(cleaned))
		}
		return out, err
	case "", "binary", "7bit", "8bit":
		if len(body) > 0 && body[0] == 0x30 {
			return body, nil
		}
		cleaned := stripWhitespace(body)
		if out, err := base64.StdEncoding.DecodeString(string(cleaned)); err == nil && len(out) > 0 && out[0] == 0x30 {
			return out, nil
		}
		return body, nil
	default:
		return body, nil
	}
}

func stripWhitespace(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		out = append(out, c)
	}
	return out
}
