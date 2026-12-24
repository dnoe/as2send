package as2

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

const (
	maxBERDepth = 32
	maxBERNodes = 65536
	maxBERBytes = 128 << 20 // 128 MiB bounded output cap against malformed BER DoS
)

var ErrInvalidBER = errors.New("as2: malformed or oversized ASN.1 BER encoding")

// Pre-encoded DER OID value bytes (content octets after 0x06 <len>) for 0-alloc CMS/cipher scanning.
var (
	rawOIDCMSSignedData        = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}             // 1.2.840.113549.1.7.2
	rawOIDCMSEnvelopedData     = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03}             // 1.2.840.113549.1.7.3
	rawOIDCMSCompressedData    = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x09} // 1.2.840.113549.1.9.16.1.9
	rawOIDCMSAuthEnvelopedData = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17} // 1.2.840.113549.1.9.16.1.23

	rawOIDAES256CBC = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a} // 2.16.840.1.101.3.4.1.42
	rawOIDAES192CBC = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16} // 2.16.840.1.101.3.4.1.22
	rawOIDAES128CBC = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02} // 2.16.840.1.101.3.4.1.2
	rawOID3DESCBC   = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07}       // 1.2.840.113549.3.7
	rawOIDDESCBC    = []byte{0x2b, 0x0e, 0x03, 0x02, 0x07}                         // 1.3.14.3.2.7
	rawOIDAES256GCM = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2e} // 2.16.840.1.101.3.4.1.46
	rawOIDAES192GCM = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x1a} // 2.16.840.1.101.3.4.1.26
	rawOIDAES128GCM = []byte{0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x06} // 2.16.840.1.101.3.4.1.6
)

type berNode struct {
	tagStart      int
	tagEnd        int
	payloadStart  int
	payloadEnd    int
	derContentLen int
	emitHeader    bool
	emitOctetTag  bool
}

// isStrictDER verifies with 0 allocations that in begins with a strict, depth-bounded DER element:
// valid tag encoding, definite minimal DER lengths (no 0x80 indefinite lengths), no constructed
// universal OCTET STRING (0x24), and total size <= maxBERBytes.
func isStrictDER(in []byte) (int, bool) {
	if len(in) == 0 || len(in) > maxBERBytes {
		return 0, false
	}
	return isStrictDERNode(in, 0)
}

func isStrictDERNode(data []byte, depth int) (int, bool) {
	if depth > maxBERDepth || len(data) < 2 {
		return 0, false
	}
	b0 := data[0]
	constructed := (b0 & 0x20) != 0
	class := int(b0 >> 6)
	low := int(b0 & 0x1f)
	pos := 1
	tagNum := low
	if low == 0x1f {
		tagNum = 0
		foundEnd := false
		for pos < len(data) && pos < 6 {
			b := data[pos]
			if pos == 1 && (b&0x7f) == 0 {
				return 0, false
			}
			pos++
			tagNum = (tagNum << 7) | int(b&0x7f)
			if (b & 0x80) == 0 {
				foundEnd = true
				break
			}
		}
		if !foundEnd || tagNum < 31 {
			return 0, false
		}
	}
	if class == asn1.ClassUniversal && tagNum == asn1.TagOctetString && constructed {
		return 0, false
	}
	if pos >= len(data) {
		return 0, false
	}
	lenByte := data[pos]
	pos++
	if lenByte == 0x80 {
		return 0, false
	}
	var contentLen int
	if lenByte < 0x80 {
		contentLen = int(lenByte)
	} else {
		numOctets := int(lenByte & 0x7f)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > len(data) || data[pos] == 0 {
			return 0, false
		}
		var v uint64
		for i := 0; i < numOctets; i++ {
			v = (v << 8) | uint64(data[pos+i])
		}
		pos += numOctets
		if v < 0x80 || v > uint64(len(data)-pos) || v > maxBERBytes {
			return 0, false
		}
		contentLen = int(v)
	}
	if contentLen > len(data)-pos {
		return 0, false
	}
	total := pos + contentLen
	if total > maxBERBytes {
		return 0, false
	}
	if constructed {
		inner := data[pos:total]
		innerPos := 0
		for innerPos < len(inner) {
			cLen, ok := isStrictDERNode(inner[innerPos:], depth+1)
			if !ok || cLen <= 0 {
				return 0, false
			}
			innerPos += cLen
		}
	}
	return total, true
}

// berToDER converts ASN.1 BER (including indefinite-length constructed elements and
// constructed OCTET STRING chunks common in BouncyCastle / JavaMail CMS streams)
// into strict single-element DER suitable for encoding/asn1.
// Strict DER inputs are returned zero-copy without allocations.
func berToDER(in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidBER)
	}
	if len(in) > maxBERBytes {
		return nil, fmt.Errorf("%w: input exceeds %d bytes", ErrInvalidBER, maxBERBytes)
	}
	if consumed, ok := isStrictDER(in); ok {
		if consumed != len(in) {
			return nil, fmt.Errorf("%w: %d trailing bytes after DER element", ErrInvalidBER, len(in)-consumed)
		}
		return in[:consumed], nil
	}

	var stackNodes [64]berNode
	nodes := stackNodes[:0]
	visited := 0
	consumed, totalDERLen, _, err := planBERElement(in, 0, len(in), 0, 0, false, &visited, &nodes)
	if err != nil {
		return nil, err
	}
	if consumed != len(in) {
		return nil, fmt.Errorf("%w: %d trailing bytes after BER element", ErrInvalidBER, len(in)-consumed)
	}
	if totalDERLen > maxBERBytes {
		return nil, fmt.Errorf("%w: output exceeds cap", ErrInvalidBER)
	}

	out := make([]byte, 0, totalDERLen)
	for _, n := range nodes {
		if n.emitHeader {
			if n.emitOctetTag {
				out = append(out, 0x04)
			} else {
				out = append(out, in[n.tagStart:n.tagEnd]...)
			}
			out = appendDERLength(out, n.derContentLen)
		}
		if n.payloadEnd > n.payloadStart {
			out = append(out, in[n.payloadStart:n.payloadEnd]...)
		}
	}
	return out, nil
}

func planBERElement(in []byte, offset, limit, depth, accBytes int, inOctetFlatten bool, visited *int, nodes *[]berNode) (consumed int, derLen int, newAcc int, err error) {
	if depth > maxBERDepth {
		return 0, 0, 0, fmt.Errorf("%w: nesting depth exceeds %d", ErrInvalidBER, maxBERDepth)
	}
	*visited++
	if *visited > maxBERNodes {
		return 0, 0, 0, fmt.Errorf("%w: element count exceeds maxBERNodes (%d)", ErrInvalidBER, maxBERNodes)
	}
	if limit-offset < 2 {
		return 0, 0, 0, fmt.Errorf("%w: truncated TLV", ErrInvalidBER)
	}

	tagLen, constructed, class, tagNum, err := parseBERTagAt(in, offset, limit)
	if err != nil {
		return 0, 0, 0, err
	}
	if inOctetFlatten && (class != asn1.ClassUniversal || tagNum != asn1.TagOctetString) {
		return 0, 0, 0, fmt.Errorf("%w: constructed OCTET STRING child class=%d tag=%d", ErrInvalidBER, class, tagNum)
	}

	pos := offset + tagLen
	if pos >= limit {
		return 0, 0, 0, fmt.Errorf("%w: missing length octet", ErrInvalidBER)
	}
	lenByte := in[pos]
	pos++

	if lenByte == 0x80 {
		// Indefinite length (allowed only for constructed encodings per X.690 §8.1.3.6).
		if !constructed {
			return 0, 0, 0, fmt.Errorf("%w: indefinite length on primitive tag", ErrInvalidBER)
		}
		isConstructedOctet := class == asn1.ClassUniversal && tagNum == asn1.TagOctetString
		nodeIdx := -1
		if !inOctetFlatten {
			nodeIdx = len(*nodes)
			*nodes = append(*nodes, berNode{
				tagStart:     offset,
				tagEnd:       offset + tagLen,
				emitHeader:   true,
				emitOctetTag: isConstructedOctet,
			})
		}

		contentDERLen := 0
		foundEOC := false
		for pos < limit {
			if pos+1 < limit && in[pos] == 0x00 && in[pos+1] == 0x00 {
				pos += 2
				foundEOC = true
				break
			}
			cConsumed, cDERLen, nextAcc, err := planBERElement(in, pos, limit, depth+1, accBytes, isConstructedOctet || inOctetFlatten, visited, nodes)
			if err != nil {
				return 0, 0, 0, err
			}
			accBytes = nextAcc
			contentDERLen += cDERLen
			if accBytes > maxBERBytes {
				return 0, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
			}
			pos += cConsumed
		}
		if !foundEOC {
			return 0, 0, 0, fmt.Errorf("%w: missing EOC terminator for indefinite-length TLV", ErrInvalidBER)
		}
		if inOctetFlatten {
			return pos - offset, contentDERLen, accBytes, nil
		}
		outTagLen := tagLen
		if isConstructedOctet {
			outTagLen = 1
		}
		hdrLen := outTagLen + derLengthSize(contentDERLen)
		if accBytes+hdrLen > maxBERBytes {
			return 0, 0, 0, fmt.Errorf("%w: total output exceeds cap", ErrInvalidBER)
		}
		(*nodes)[nodeIdx].derContentLen = contentDERLen
		return pos - offset, hdrLen + contentDERLen, accBytes + hdrLen, nil
	}

	var contentLen int
	if lenByte < 0x80 {
		contentLen = int(lenByte)
		if contentLen > limit-pos {
			return 0, 0, 0, fmt.Errorf("%w: definite length exceeds remaining input", ErrInvalidBER)
		}
	} else {
		numOctets := int(lenByte & 0x7f)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > limit {
			return 0, 0, 0, fmt.Errorf("%w: invalid long-form length", ErrInvalidBER)
		}
		var v uint64
		for i := 0; i < numOctets; i++ {
			v = (v << 8) | uint64(in[pos+i])
		}
		pos += numOctets
		if v > uint64(limit-pos) || v > maxBERBytes {
			return 0, 0, 0, fmt.Errorf("%w: definite length exceeds remaining input", ErrInvalidBER)
		}
		contentLen = int(v)
	}

	contentEnd := pos + contentLen
	if constructed {
		isConstructedOctet := class == asn1.ClassUniversal && tagNum == asn1.TagOctetString
		nodeIdx := -1
		if !inOctetFlatten {
			nodeIdx = len(*nodes)
			*nodes = append(*nodes, berNode{
				tagStart:     offset,
				tagEnd:       offset + tagLen,
				emitHeader:   true,
				emitOctetTag: isConstructedOctet,
			})
		}

		contentDERLen := 0
		innerPos := pos
		for innerPos < contentEnd {
			cConsumed, cDERLen, nextAcc, err := planBERElement(in, innerPos, contentEnd, depth+1, accBytes, isConstructedOctet || inOctetFlatten, visited, nodes)
			if err != nil {
				return 0, 0, 0, err
			}
			accBytes = nextAcc
			contentDERLen += cDERLen
			if accBytes > maxBERBytes {
				return 0, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
			}
			innerPos += cConsumed
		}
		if inOctetFlatten {
			return contentEnd - offset, contentDERLen, accBytes, nil
		}
		outTagLen := tagLen
		if isConstructedOctet {
			outTagLen = 1
		}
		hdrLen := outTagLen + derLengthSize(contentDERLen)
		if accBytes+hdrLen > maxBERBytes {
			return 0, 0, 0, fmt.Errorf("%w: total output exceeds cap", ErrInvalidBER)
		}
		(*nodes)[nodeIdx].derContentLen = contentDERLen
		return contentEnd - offset, hdrLen + contentDERLen, accBytes + hdrLen, nil
	}

	if inOctetFlatten {
		if accBytes+contentLen > maxBERBytes {
			return 0, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
		}
		if contentLen > 0 {
			*nodes = append(*nodes, berNode{
				payloadStart: pos,
				payloadEnd:   contentEnd,
			})
		}
		return contentEnd - offset, contentLen, accBytes + contentLen, nil
	}

	hdrLen := tagLen + derLengthSize(contentLen)
	totalOut := hdrLen + contentLen
	if accBytes+totalOut > maxBERBytes {
		return 0, 0, 0, fmt.Errorf("%w: total output exceeds cap", ErrInvalidBER)
	}
	*nodes = append(*nodes, berNode{
		tagStart:      offset,
		tagEnd:        offset + tagLen,
		payloadStart:  pos,
		payloadEnd:    contentEnd,
		derContentLen: contentLen,
		emitHeader:    true,
	})
	return contentEnd - offset, totalOut, accBytes + totalOut, nil
}

func parseBERTag(data []byte) (tagBytes []byte, tagLen int, constructed bool, class int, tagNum int, err error) {
	if len(data) == 0 {
		return nil, 0, false, 0, 0, fmt.Errorf("%w: empty tag", ErrInvalidBER)
	}
	tagLen, constructed, class, tagNum, err = parseBERTagAt(data, 0, len(data))
	if err != nil {
		return nil, 0, false, 0, 0, err
	}
	return data[:tagLen], tagLen, constructed, class, tagNum, nil
}

func parseBERTagAt(in []byte, offset, limit int) (tagLen int, constructed bool, class int, tagNum int, err error) {
	b0 := in[offset]
	class = int(b0 >> 6)
	constructed = (b0 & 0x20) != 0
	low := int(b0 & 0x1f)
	if low < 0x1f {
		return 1, constructed, class, low, nil
	}
	pos := offset + 1
	end := offset + 6
	if limit < end {
		end = limit
	}
	tagNum = 0
	for pos < end {
		b := in[pos]
		if pos == offset+1 && (b&0x7f) == 0 {
			return 0, false, 0, 0, fmt.Errorf("%w: non-minimal high-tag identifier", ErrInvalidBER)
		}
		pos++
		tagNum = (tagNum << 7) | int(b&0x7f)
		if (b & 0x80) == 0 {
			if tagNum < 31 {
				return 0, false, 0, 0, fmt.Errorf("%w: high-tag identifier %d < 31", ErrInvalidBER, tagNum)
			}
			return pos - offset, constructed, class, tagNum, nil
		}
	}
	return 0, false, 0, 0, fmt.Errorf("%w: malformed high-tag identifier", ErrInvalidBER)
}

func derLengthSize(n int) int {
	if n < 0x80 {
		return 1
	}
	size := 1
	for v := n; v > 0; v >>= 8 {
		size++
	}
	return size
}

func appendDERLength(dst []byte, n int) []byte {
	if n < 0x80 {
		return append(dst, byte(n))
	}
	var buf [8]byte
	i := len(buf)
	for v := n; v > 0; v >>= 8 {
		i--
		buf[i] = byte(v)
	}
	octets := len(buf) - i
	dst = append(dst, byte(0x80|octets))
	return append(dst, buf[i:]...)
}

func encodeDERLength(n int) []byte {
	return appendDERLength(make([]byte, 0, derLengthSize(n)), n)
}

func peekCMSContentTypeOIDTLV(raw []byte) (tlv []byte, val []byte, ok bool) {
	if len(raw) < 6 || raw[0] != 0x30 {
		return nil, nil, false
	}
	pos := 1
	l := raw[pos]
	pos++
	if l == 0x80 {
		// Indefinite outer SEQUENCE length: next TLV starts immediately at pos.
	} else if l < 0x80 {
		// Short definite length: outer container may be a 72-byte base64-decoded prefix;
		// validate OID TLV bounds below rather than requiring the full outer payload.
	} else {
		numOctets := int(l & 0x7f)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > len(raw) {
			return nil, nil, false
		}
		var v uint64
		for i := 0; i < numOctets; i++ {
			v = (v << 8) | uint64(raw[pos+i])
		}
		pos += numOctets
		if v > maxBERBytes {
			return nil, nil, false
		}
	}
	if pos+2 >= len(raw) || raw[pos] != 0x06 {
		return nil, nil, false
	}
	oidLenByte := raw[pos+1]
	if oidLenByte == 0 || oidLenByte >= 0x80 {
		return nil, nil, false
	}
	oidTotal := 2 + int(oidLenByte)
	if pos+oidTotal > len(raw) {
		return nil, nil, false
	}
	return raw[pos : pos+oidTotal], raw[pos+2 : pos+oidTotal], true
}

// peekCMSContentTypeRawOID reads the raw DER OID value octets from the outer CMS ContentInfo
// SEQUENCE without allocating or decoding the full CMS payload.
func peekCMSContentTypeRawOID(raw []byte) ([]byte, bool) {
	_, val, ok := peekCMSContentTypeOIDTLV(raw)
	return val, ok
}

// PeekCMSContentTypeOID reads only the outer CMS ContentInfo SEQUENCE + contentType OID header
// without decoding or copying the full CMS payload.
func PeekCMSContentTypeOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	tlv, _, ok := peekCMSContentTypeOIDTLV(raw)
	if !ok {
		return nil, false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(tlv, &oid)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	return oid, true
}
