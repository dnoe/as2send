package as2

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"io"
	"mime"
	"mime/quotedprintable"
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

// UnquoteAS2Name unquotes an RFC 4130 §6.2 AS2-From / AS2-To quoted-string if wrapped in quotes,
// preserving significant leading/trailing spaces inside quotes or unquoted padded identifiers.
func UnquoteAS2Name(s string) string {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
		bs := 0
		for j := len(trimmed) - 2; j > 0 && trimmed[j] == '\\'; j-- {
			bs++
		}
		if bs%2 == 0 {
			inner := trimmed[1 : len(trimmed)-1]
			var b strings.Builder
			b.Grow(len(inner))
			for i := 0; i < len(inner); i++ {
				if inner[i] == '\\' && i+1 < len(inner) {
					i++
					b.WriteByte(inner[i])
					continue
				}
				b.WriteByte(inner[i])
			}
			res := b.String()
			if strings.TrimSpace(res) == "" {
				return ""
			}
			return res
		}
	}
	return trimmed
}

// QuoteAS2Name formats an AS2-From / AS2-To name per RFC 4130 §6.2, quoting names that
// contain spaces or RFC 4130 specials and stripping control/non-ASCII chars.
func QuoteAS2Name(s string) string {
	s = sanitizeAS2Name(s)
	if strings.TrimSpace(s) == "" {
		return ""
	}
	needsQuote := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c >= 0x7f || strings.ContainsRune(`()<>@,;:\"/[]?=`, rune(c)) {
			needsQuote = true
			break
		}
	}
	if !needsQuote {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 4)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String()
}

func sanitizeAS2Name(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func containsControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c == 0x7f {
			return true
		}
	}
	return false
}

func escapeMIMEQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' || s[i] == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func sanitizeAS2HeaderValue(s string) string {
	s = strings.TrimSpace(s)
	needsClean := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			needsClean = true
			break
		}
	}
	if !needsClean {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 0x20 && c != '\t') || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return strings.TrimSpace(b.String())
}

// NormalizeMICAlg maps RFC 4130/5751 micalg aliases to canonical RFC names
// ("sha-256", "sha-384", "sha-512", or "sha-1").
func NormalizeMICAlg(alg string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(alg))
	a = strings.Trim(a, `"`)
	switch a {
	case "", "sha-256", "sha256":
		return "sha-256", nil
	case "sha-384", "sha384":
		return "sha-384", nil
	case "sha-512", "sha512":
		return "sha-512", nil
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
	case "sha-384":
		d := sha512.Sum384(raw)
		sum = d[:]
	case "sha-512":
		d := sha512.Sum512(raw)
		sum = d[:]
	case "sha-1":
		d := sha1.Sum(raw)
		sum = d[:]
	}
	return base64.StdEncoding.EncodeToString(sum) + ", " + canonAlg, nil
}

// ParseMICHeader splits a Received-Content-MIC value into raw decoded digest bytes and canonical alg.
func ParseMICHeader(mic string) (digest []byte, canonAlg string, ok bool) {
	mic = strings.TrimSpace(mic)
	if mic == "" {
		return nil, "", false
	}
	b64Part, algPart, hasComma := strings.Cut(mic, ",")
	if !hasComma {
		return nil, "", false
	}
	if strings.TrimSpace(algPart) == "" {
		return nil, "", false
	}
	b64Part = string(stripWhitespace([]byte(b64Part)))
	alg, err := NormalizeMICAlg(algPart)
	if err != nil || b64Part == "" {
		return nil, "", false
	}
	raw, err := base64.StdEncoding.DecodeString(b64Part)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(b64Part)
		if err != nil {
			return nil, "", false
		}
	}
	return raw, alg, true
}

// MICsEqual compares two RFC 4130 MIC strings regardless of whitespace after comma or micalg alias
// (e.g. "sha256" vs "sha-256"), using constant-time digest byte comparison.
func MICsEqual(a, b string) bool {
	da, algA, okA := ParseMICHeader(a)
	db, algB, okB := ParseMICHeader(b)
	if !okA || !okB || algA != algB || len(da) == 0 || len(da) != len(db) {
		return false
	}
	return subtle.ConstantTimeCompare(da, db) == 1
}

// countBareLF counts '\n' bytes not preceded by '\r' with 0 allocations.
func countBareLF(b []byte) int {
	bareLFs := 0
	pos := 0
	for pos < len(b) {
		rel := bytes.IndexByte(b[pos:], '\n')
		if rel < 0 {
			break
		}
		idx := pos + rel
		if idx == 0 || b[idx-1] != '\r' {
			bareLFs++
		}
		pos = idx + 1
	}
	return bareLFs
}

// CanonicalizeCRLF converts bare '\n' bytes (not preceded by '\r') into '\r\n'
// and returns the canonicalized slice along with the count of bare LFs found.
func CanonicalizeCRLF(raw []byte) ([]byte, int) {
	bareLFs := countBareLF(raw)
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

func newMICHash(canonAlg string) hash.Hash {
	switch canonAlg {
	case "sha-256":
		return sha256.New()
	case "sha-384":
		return sha512.New384()
	case "sha-512":
		return sha512.New()
	case "sha-1":
		return sha1.New()
	default:
		return sha256.New()
	}
}

// ComputeDualMIC computes both the wire MIC and a CRLF-canonicalized MIC so loopback diagnostics
// can pinpoint broken senders transmitting bare LF instead of CRLF, streaming canonicalized bytes
// directly into the hash without allocating a full payload copy.
func ComputeDualMIC(raw []byte, alg string) (DualMICResult, error) {
	canonAlg, err := NormalizeMICAlg(alg)
	if err != nil {
		return DualMICResult{}, err
	}
	rawMIC, err := ComputeMIC(raw, canonAlg)
	if err != nil {
		return DualMICResult{}, err
	}
	bareLFs := countBareLF(raw)
	canonMIC := rawMIC
	if bareLFs > 0 {
		h := newMICHash(canonAlg)
		var crlf = [2]byte{'\r', '\n'}
		pos := 0
		for pos < len(raw) {
			rel := bytes.IndexByte(raw[pos:], '\n')
			if rel < 0 {
				_, _ = h.Write(raw[pos:])
				break
			}
			idx := pos + rel
			if idx == 0 || raw[idx-1] != '\r' {
				if idx > pos {
					_, _ = h.Write(raw[pos:idx])
				}
				_, _ = h.Write(crlf[:])
			} else {
				_, _ = h.Write(raw[pos : idx+1])
			}
			pos = idx + 1
		}
		var sumBuf [sha512.Size]byte
		sum := h.Sum(sumBuf[:0])
		canonMIC = base64.StdEncoding.EncodeToString(sum) + ", " + canonAlg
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
	pos, bareOpen, ok := findOpeningBoundary(rawBody, dashBoundary)
	if !ok {
		return "", nil, nil, false, fmt.Errorf("%w: opening boundary not found", ErrInvalidMultipart)
	}
	if bareOpen {
		usedBareLF = true
	}

	const maxMultipartParts = 64
	closed := false
	for pos < len(rawBody) {
		if len(parts) >= maxMultipartParts {
			return "", nil, nil, false, fmt.Errorf("%w: exceeds maximum of %d parts", ErrInvalidMultipart, maxMultipartParts)
		}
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
			closed = true
			break
		}
	}
	if !closed {
		return "", nil, nil, false, fmt.Errorf("%w: missing closing boundary delimiter", ErrInvalidMultipart)
	}
	if len(parts) == 0 {
		return "", nil, nil, false, fmt.Errorf("%w: zero parts found", ErrInvalidMultipart)
	}
	return boundary, params, parts, usedBareLF, nil
}

func skipTransportPadding(raw []byte, pos int) int {
	for pos < len(raw) && (raw[pos] == ' ' || raw[pos] == '\t') {
		pos++
	}
	return pos
}

// findOpeningBoundary locates the first opening `--boundary[LWSP]CRLF` (or LF),
// ignoring prefix collisions in preamble text such as `--boundary_extra`.
func findOpeningBoundary(raw []byte, dashBoundary []byte) (bodyStart int, bareLF bool, found bool) {
	searchFrom := 0
	for searchFrom < len(raw) {
		rel := bytes.Index(raw[searchFrom:], dashBoundary)
		if rel < 0 {
			return 0, false, false
		}
		cand := searchFrom + rel
		lineStartOK := cand == 0 ||
			(cand >= 2 && raw[cand-2] == '\r' && raw[cand-1] == '\n') ||
			(cand >= 1 && raw[cand-1] == '\n')
		if lineStartOK {
			after := skipTransportPadding(raw, cand+len(dashBoundary))
			if after+2 <= len(raw) && raw[after] == '\r' && raw[after+1] == '\n' {
				bare := cand >= 1 && raw[cand-1] == '\n' && !(cand >= 2 && raw[cand-2] == '\r')
				return after + 2, bare, true
			}
			if after < len(raw) && raw[after] == '\n' {
				return after + 1, true, true
			}
		}
		searchFrom = cand + 1
	}
	return 0, false, false
}

// findNextBoundary searches from `start` for `\r\n--boundary` or `\n--boundary` followed by
// optional transport padding `[ \t]*` and `\r\n`, `\n`, or closing `--` (`\r\n`, `\n`, or EOF).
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
			closeEnd := skipTransportPadding(raw, after+2)
			if closeEnd == len(raw) {
				return cand, closeEnd - cand, true, candBare, true
			}
			if closeEnd+2 <= len(raw) && raw[closeEnd] == '\r' && raw[closeEnd+1] == '\n' {
				return cand, (closeEnd + 2) - cand, true, candBare, true
			}
			if closeEnd < len(raw) && raw[closeEnd] == '\n' {
				return cand, (closeEnd + 1) - cand, true, candBare, true
			}
		}
		padEnd := skipTransportPadding(raw, after)
		if padEnd+2 <= len(raw) && raw[padEnd] == '\r' && raw[padEnd+1] == '\n' {
			return cand, (padEnd + 2) - cand, false, candBare, true
		}
		if padEnd < len(raw) && raw[padEnd] == '\n' {
			return cand, (padEnd + 1) - cand, false, true, true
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
// empty line (`\r\n`, `\n`, including mixed `\r\n\n` or `\n\r\n` transitions),
// without parsing or reformatting any header lines.
func SplitRawMIMEEntity(raw []byte) (headers []byte, body []byte, usedBareLF bool, err error) {
	pos := 0
	prevLineEnd := 0
	for pos < len(raw) {
		if pos+1 < len(raw) && raw[pos] == '\r' && raw[pos+1] == '\n' {
			return raw[:prevLineEnd], raw[pos+2:], usedBareLF, nil
		}
		if raw[pos] == '\n' {
			usedBareLF = true
			return raw[:prevLineEnd], raw[pos+1:], true, nil
		}
		nlRel := bytes.IndexByte(raw[pos:], '\n')
		if nlRel < 0 {
			break
		}
		nlIdx := pos + nlRel
		if nlIdx > pos && raw[nlIdx-1] == '\r' {
			prevLineEnd = nlIdx - 1
		} else {
			prevLineEnd = nlIdx
			usedBareLF = true
		}
		pos = nlIdx + 1
	}
	return nil, nil, false, fmt.Errorf("%w: missing MIME header/body separator", ErrInvalidMultipart)
}

// ExtractRawHeaderAll extracts all header values matching name (case-insensitive) in order,
// unfolding RFC 5322 LWSP continuation lines strictly on their own parent header.
func ExtractRawHeaderAll(rawHeaders []byte, name string) []string {
	target := []byte(name)
	var vals []string
	capturing := false
	pos := 0
	for pos < len(rawHeaders) {
		end := bytes.IndexByte(rawHeaders[pos:], '\n')
		var line []byte
		if end < 0 {
			line = rawHeaders[pos:]
			pos = len(rawHeaders)
		} else {
			line = rawHeaders[pos : pos+end]
			pos += end + 1
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			capturing = false
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if capturing && len(vals) > 0 {
				trimmed := bytes.TrimSpace(line)
				if len(trimmed) > 0 {
					if vals[len(vals)-1] == "" {
						vals[len(vals)-1] = string(trimmed)
					} else {
						vals[len(vals)-1] += " " + string(trimmed)
					}
				}
			}
			continue
		}
		capturing = false
		colon := bytes.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		k := bytes.TrimSpace(line[:colon])
		if bytes.EqualFold(k, target) {
			vals = append(vals, string(bytes.TrimSpace(line[colon+1:])))
			capturing = true
		}
	}
	return vals
}

// ExtractRawHeader performs a lightweight case-insensitive header lookup (with RFC 5322 unfolding)
// directly on raw header bytes without modifying or re-serializing the original slice,
// returning the first matching header field (matching net/textproto.Header.Get).
func ExtractRawHeader(rawHeaders []byte, name string) string {
	vals := ExtractRawHeaderAll(rawHeaders, name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

func decodeBase64Fast(body []byte) ([]byte, error) {
	// Go's base64.StdEncoding.Decode skips '\r' and '\n' in-place without an intermediate string copy.
	src := body
	if bytes.ContainsAny(body, " \t") {
		src = stripWhitespace(body)
	}
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(src)))
	n, err := base64.StdEncoding.Decode(dst, src)
	if err == nil {
		return dst[:n], nil
	}
	// Only retry with RawStdEncoding when the input is potentially unpadded/incorrectly padded.
	if bytes.ContainsRune(src, '=') || len(bytes.TrimRight(src, "\r\n"))%4 != 0 {
		rawSrc := bytes.TrimRight(src, "=\r\n")
		rawDst := make([]byte, base64.RawStdEncoding.DecodedLen(len(rawSrc)))
		n, rawErr := base64.RawStdEncoding.Decode(rawDst, rawSrc)
		if rawErr == nil {
			return rawDst[:n], nil
		}
	}
	return nil, err
}

func decodeTransferBytes(body []byte, cte string) ([]byte, error) {
	switch cte {
	case "base64":
		return decodeBase64Fast(body)
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
	case "", "binary", "7bit", "8bit":
		if len(body) > 0 && body[0] == 0x30 {
			return body, nil
		}
		if first, ok := firstNonWSByte(body); !ok || first != 'M' {
			return body, nil
		}
		if out, err := decodeBase64Fast(body); err == nil && len(out) > 0 && out[0] == 0x30 {
			return out, nil
		}
		return body, nil
	default:
		return body, nil
	}
}

// decodePayloadTransferEncoding decodes inner EDI/XML MIME bodies after MIC computation.
func decodePayloadTransferEncoding(body []byte, cte string) ([]byte, error) {
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "", "binary", "7bit", "8bit":
		return body, nil
	case "base64":
		out, err := decodeBase64Fast(body)
		if err != nil {
			return nil, fmt.Errorf("decode base64 inner payload: %w", err)
		}
		return out, nil
	case "quoted-printable":
		out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body)))
		if err != nil {
			return nil, fmt.Errorf("decode quoted-printable inner payload: %w", err)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported Content-Transfer-Encoding %q", cte)
	}
}

func firstNonWSByte(b []byte) (byte, bool) {
	for _, c := range b {
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		return c, true
	}
	return 0, false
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
