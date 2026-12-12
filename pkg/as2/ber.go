package as2

import (
	"bytes"
	"encoding/asn1"
	"errors"
	"fmt"
)

const (
	maxBERDepth = 32
	maxBERBytes = 128 << 20 // 128 MiB bounded output cap against malformed BER DoS
)

var ErrInvalidBER = errors.New("as2: malformed or oversized ASN.1 BER encoding")

// berToDER converts ASN.1 BER (including indefinite-length constructed elements and
// constructed OCTET STRING chunks common in BouncyCastle / JavaMail CMS streams)
// into strict single-element DER suitable for encoding/asn1.
func berToDER(in []byte) ([]byte, error) {
	if len(in) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrInvalidBER)
	}
	if len(in) > maxBERBytes {
		return nil, fmt.Errorf("%w: input exceeds %d bytes", ErrInvalidBER, maxBERBytes)
	}
	out, _, totalBytes, err := readBERElement(in, 0, 0)
	if err != nil {
		return nil, err
	}
	if totalBytes > maxBERBytes {
		return nil, fmt.Errorf("%w: output exceeds cap", ErrInvalidBER)
	}
	return out, nil
}

func readBERElement(data []byte, depth int, accBytes int) (der []byte, consumed int, newAcc int, err error) {
	if depth > maxBERDepth {
		return nil, 0, 0, fmt.Errorf("%w: nesting depth exceeds %d", ErrInvalidBER, maxBERDepth)
	}
	if len(data) < 2 {
		return nil, 0, 0, fmt.Errorf("%w: truncated TLV", ErrInvalidBER)
	}

	tagBytes, tagLen, constructed, class, tagNum, err := parseBERTag(data)
	if err != nil {
		return nil, 0, 0, err
	}
	pos := tagLen
	if pos >= len(data) {
		return nil, 0, 0, fmt.Errorf("%w: missing length octet", ErrInvalidBER)
	}

	lenByte := data[pos]
	pos++

	var contentDER []byte
	if lenByte == 0x80 {
		// Indefinite length (allowed only for constructed encodings per X.690 §8.1.3.6).
		if !constructed {
			return nil, 0, 0, fmt.Errorf("%w: indefinite length on primitive tag", ErrInvalidBER)
		}
		var body bytes.Buffer
		foundEOC := false
		for pos < len(data) {
			if pos+1 < len(data) && data[pos] == 0x00 && data[pos+1] == 0x00 {
				pos += 2
				foundEOC = true
				break
			}
			child, cLen, nextAcc, err := readBERElement(data[pos:], depth+1, accBytes+body.Len())
			if err != nil {
				return nil, 0, 0, err
			}
			accBytes = nextAcc
			if class == asn1.ClassUniversal && tagNum == asn1.TagOctetString {
				childBytes, err := unwrapPrimitiveOctetString(child)
				if err != nil {
					return nil, 0, 0, err
				}
				body.Write(childBytes)
			} else {
				body.Write(child)
			}
			if accBytes+body.Len() > maxBERBytes {
				return nil, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
			}
			pos += cLen
		}
		if !foundEOC {
			return nil, 0, 0, fmt.Errorf("%w: missing EOC terminator for indefinite-length TLV", ErrInvalidBER)
		}
		contentDER = body.Bytes()
	} else {
		var contentLen int
		if lenByte < 0x80 {
			contentLen = int(lenByte)
			if contentLen > len(data)-pos {
				return nil, 0, 0, fmt.Errorf("%w: definite length exceeds remaining input", ErrInvalidBER)
			}
		} else {
			numOctets := int(lenByte & 0x7f)
			if numOctets == 0 || numOctets > 4 || pos+numOctets > len(data) {
				return nil, 0, 0, fmt.Errorf("%w: invalid long-form length", ErrInvalidBER)
			}
			var v uint64
			for i := 0; i < numOctets; i++ {
				v = (v << 8) | uint64(data[pos+i])
			}
			pos += numOctets
			if v > uint64(len(data)-pos) || v > maxBERBytes {
				return nil, 0, 0, fmt.Errorf("%w: definite length exceeds remaining input", ErrInvalidBER)
			}
			contentLen = int(v)
		}

		rawContent := data[pos : pos+contentLen]
		pos += contentLen

		if constructed {
			var body bytes.Buffer
			innerPos := 0
			for innerPos < len(rawContent) {
				child, cLen, nextAcc, err := readBERElement(rawContent[innerPos:], depth+1, accBytes+body.Len())
				if err != nil {
					return nil, 0, 0, err
				}
				accBytes = nextAcc
				if class == asn1.ClassUniversal && tagNum == asn1.TagOctetString {
					childBytes, err := unwrapPrimitiveOctetString(child)
					if err != nil {
						return nil, 0, 0, err
					}
					body.Write(childBytes)
				} else {
					body.Write(child)
				}
				if accBytes+body.Len() > maxBERBytes {
					return nil, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
				}
				innerPos += cLen
			}
			contentDER = body.Bytes()
		} else {
			if accBytes+len(rawContent) > maxBERBytes {
				return nil, 0, 0, fmt.Errorf("%w: output exceeds %d bytes", ErrInvalidBER, maxBERBytes)
			}
			contentDER = rawContent
		}
	}

	outTag := append([]byte(nil), tagBytes...)
	if class == asn1.ClassUniversal && tagNum == asn1.TagOctetString && constructed {
		// Constructed OCTET STRING chunks have been flattened into a primitive OCTET STRING.
		outTag = []byte{0x04}
	}
	derLen := encodeDERLength(len(contentDER))
	totalOut := len(outTag) + len(derLen) + len(contentDER)
	if accBytes+totalOut > maxBERBytes {
		return nil, 0, 0, fmt.Errorf("%w: total output exceeds cap", ErrInvalidBER)
	}
	out := make([]byte, 0, totalOut)
	out = append(out, outTag...)
	out = append(out, derLen...)
	out = append(out, contentDER...)
	return out, pos, accBytes + len(outTag) + len(derLen), nil
}

func parseBERTag(data []byte) (tagBytes []byte, tagLen int, constructed bool, class int, tagNum int, err error) {
	b0 := data[0]
	class = int(b0 >> 6)
	constructed = (b0 & 0x20) != 0
	low := int(b0 & 0x1f)
	if low < 0x1f {
		return data[:1], 1, constructed, class, low, nil
	}
	pos := 1
	tagNum = 0
	for pos < len(data) && pos < 6 {
		b := data[pos]
		pos++
		tagNum = (tagNum << 7) | int(b&0x7f)
		if (b & 0x80) == 0 {
			return data[:pos], pos, constructed, class, tagNum, nil
		}
	}
	return nil, 0, false, 0, 0, fmt.Errorf("%w: malformed high-tag identifier", ErrInvalidBER)
}

func unwrapPrimitiveOctetString(derObj []byte) ([]byte, error) {
	if len(derObj) < 2 || derObj[0] != 0x04 {
		return nil, fmt.Errorf("%w: constructed OCTET STRING child tag=0x%02x", ErrInvalidBER, derObj[0])
	}
	var b []byte
	rest, err := asn1.Unmarshal(derObj, &b)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: invalid OCTET STRING chunk", ErrInvalidBER)
	}
	return b, nil
}

func encodeDERLength(n int) []byte {
	if n < 0x80 {
		return []byte{byte(n)}
	}
	var buf [8]byte
	i := len(buf)
	for v := n; v > 0; v >>= 8 {
		i--
		buf[i] = byte(v)
	}
	octets := len(buf) - i
	out := make([]byte, 1+octets)
	out[0] = byte(0x80 | octets)
	copy(out[1:], buf[i:])
	return out
}

// PeekCMSContentTypeOID reads only the outer CMS ContentInfo SEQUENCE + contentType OID header
// without decoding or copying the full CMS payload.
func PeekCMSContentTypeOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	if len(raw) < 6 || raw[0] != 0x30 {
		return nil, false
	}
	pos := 1
	l := raw[pos]
	pos++
	if l == 0x80 {
		// Indefinite outer SEQUENCE length: next TLV starts immediately at pos.
	} else if l < 0x80 {
		if int(l) > len(raw)-pos {
			return nil, false
		}
	} else {
		numOctets := int(l & 0x7f)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > len(raw) {
			return nil, false
		}
		var v uint64
		for i := 0; i < numOctets; i++ {
			v = (v << 8) | uint64(raw[pos+i])
		}
		pos += numOctets
		if v > uint64(len(raw)-pos) {
			return nil, false
		}
	}
	if pos+2 >= len(raw) || raw[pos] != 0x06 {
		return nil, false
	}
	oidLenByte := raw[pos+1]
	if oidLenByte >= 0x80 {
		return nil, false
	}
	oidTotal := 2 + int(oidLenByte)
	if pos+oidTotal > len(raw) {
		return nil, false
	}
	var oid asn1.ObjectIdentifier
	rest, err := asn1.Unmarshal(raw[pos:pos+oidTotal], &oid)
	if err != nil || len(rest) != 0 {
		return nil, false
	}
	return oid, true
}
