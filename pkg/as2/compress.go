package as2

import (
	"bytes"
	"compress/zlib"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
)

var (
	OIDCMSData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDCMSCompressedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 9}
	OIDZlibCompress      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 3, 8}

	ErrNotCompressedCMS = errors.New("as2: payload is not RFC 3274 CMS CompressedData")
	ErrCompressionBomb  = errors.New("as2: decompressed payload exceeds compression bomb limit")
)

const (
	DefaultMaxCompressRatio   = 100
	DefaultMinRatioFloorBytes = 8 * 1024 * 1024  // 8 MiB floor before ratio caps trigger
	DefaultMaxDecompBytes     = 64 * 1024 * 1024 // 64 MiB
)

type CompressionStats struct {
	CompressedBytes   int64   `json:"compressed_bytes"`
	DecompressedBytes int64   `json:"decompressed_bytes"`
	Ratio             float64 `json:"ratio"`
}

type cmsContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

type cmsAlgorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

type cmsCompressedData struct {
	Version              int
	CompressionAlgorithm cmsAlgorithmIdentifier
	EncapContentInfo     cmsEncapsulatedContentInfo
}

type cmsEncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     asn1.RawValue `asn1:"explicit,optional,tag:0"`
}

// IsCompressedCMS inspects the outer ASN.1 ContentInfo OID without decompressing,
// accepting both DER and BER indefinite-length inputs.
func IsCompressedCMS(der []byte) bool {
	rawOID, ok := peekCMSContentTypeRawOID(der)
	return ok && bytes.Equal(rawOID, rawOIDCMSCompressedData)
}

// CompressCMS wraps plaintext inside an RFC 3274 CMS CompressedData ContentInfo using zlib.
func CompressCMS(plaintext []byte) ([]byte, error) {
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	if _, err := zw.Write(plaintext); err != nil {
		_ = zw.Close()
		return nil, fmt.Errorf("zlib compress: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zlib close: %w", err)
	}

	octetBytes, err := asn1.Marshal(zbuf.Bytes())
	if err != nil {
		return nil, err
	}
	compData := cmsCompressedData{
		Version: 0,
		CompressionAlgorithm: cmsAlgorithmIdentifier{
			Algorithm: OIDZlibCompress,
		},
		EncapContentInfo: cmsEncapsulatedContentInfo{
			EContentType: OIDCMSData,
			EContent: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: true,
				Bytes:      octetBytes,
			},
		},
	}
	compDER, err := asn1.Marshal(compData)
	if err != nil {
		return nil, fmt.Errorf("marshal compressedData: %w", err)
	}
	ci := cmsContentInfo{
		ContentType: OIDCMSCompressedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      compDER,
		},
	}
	return asn1.Marshal(ci)
}

// DecompressCMS parses an RFC 3274 CMS CompressedData DER/BER blob and inflates its zlib stream,
// enforcing both a maximum output byte limit and a compression ratio bomb cap.
// When maxRatio <= 0, the default policy applies an 8 MiB floor and 100x ratio cap bounded by maxBytes
// so highly compressible X12 856 / EPCIS XML files succeed cleanly.
func DecompressCMS(der []byte, maxRatio int, maxBytes int64) ([]byte, CompressionStats, error) {
	explicitRatio := maxRatio > 0
	if !explicitRatio {
		maxRatio = DefaultMaxCompressRatio
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDecompBytes
	}

	norm, err := berToDER(der)
	if err != nil {
		return nil, CompressionStats{}, fmt.Errorf("%w: %v", ErrNotCompressedCMS, err)
	}

	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(norm, &ci); err != nil {
		return nil, CompressionStats{}, fmt.Errorf("%w: %v", ErrNotCompressedCMS, err)
	} else if len(rest) != 0 {
		return nil, CompressionStats{}, fmt.Errorf("%w: %d trailing bytes after ContentInfo", ErrNotCompressedCMS, len(rest))
	}
	if !ci.ContentType.Equal(OIDCMSCompressedData) {
		return nil, CompressionStats{}, fmt.Errorf("%w: OID %v", ErrNotCompressedCMS, ci.ContentType)
	}

	var cd cmsCompressedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &cd); err != nil {
		return nil, CompressionStats{}, fmt.Errorf("parse compressedData: %w", err)
	} else if len(rest) != 0 {
		return nil, CompressionStats{}, fmt.Errorf("parse compressedData: %d trailing bytes", len(rest))
	}
	if !cd.CompressionAlgorithm.Algorithm.Equal(OIDZlibCompress) {
		return nil, CompressionStats{}, fmt.Errorf("unsupported CMS compression OID %v", cd.CompressionAlgorithm.Algorithm)
	}

	zBytes, err := extractOctetString(cd.EncapContentInfo.EContent.Bytes)
	if err != nil {
		return nil, CompressionStats{}, fmt.Errorf("extract compressed eContent: %w", err)
	}

	zr, err := zlib.NewReader(bytes.NewReader(zBytes))
	if err != nil {
		return nil, CompressionStats{}, fmt.Errorf("zlib open: %w", err)
	}
	defer zr.Close()

	compLen := int64(len(zBytes))
	if compLen < 1 {
		compLen = 1
	}
	ratioCap := compLen * int64(maxRatio)
	if !explicitRatio && ratioCap < DefaultMinRatioFloorBytes {
		ratioCap = DefaultMinRatioFloorBytes
	}
	effectiveLimit := maxBytes
	if ratioCap > 0 && ratioCap < effectiveLimit {
		effectiveLimit = ratioCap
	}

	var outBuf bytes.Buffer
	initCap := compLen + compLen/4 + 4096
	if initCap < 4096 {
		initCap = 4096
	}
	if initCap > effectiveLimit+1 {
		initCap = effectiveLimit + 1
	}
	outBuf.Grow(int(initCap))

	limited := io.LimitReader(zr, effectiveLimit+1)
	if _, err := outBuf.ReadFrom(limited); err != nil {
		return nil, CompressionStats{}, fmt.Errorf("zlib read: %w", err)
	}
	out := outBuf.Bytes()
	if int64(len(out)) > effectiveLimit {
		return nil, CompressionStats{
			CompressedBytes:   compLen,
			DecompressedBytes: int64(len(out)),
			Ratio:             float64(len(out)) / float64(compLen),
		}, fmt.Errorf("%w: exceeded %dx ratio / %d bytes limit (compressed=%d)", ErrCompressionBomb, maxRatio, effectiveLimit, compLen)
	}

	return out, CompressionStats{
		CompressedBytes:   compLen,
		DecompressedBytes: int64(len(out)),
		Ratio:             float64(len(out)) / float64(compLen),
	}, nil
}

// extractOctetString handles both primitive OCTET STRING and BER/DER constructed OCTET STRING chunks.
func extractOctetString(raw []byte) ([]byte, error) {
	norm, err := berToDER(raw)
	if err != nil {
		return nil, err
	}
	if len(norm) < 2 || norm[0] != 0x04 {
		return nil, fmt.Errorf("expected OCTET STRING, got tag=0x%02x", norm[0])
	}
	pos := 1
	l := norm[pos]
	pos++
	var contentLen int
	if l < 0x80 {
		contentLen = int(l)
	} else {
		numOctets := int(l & 0x7f)
		if numOctets == 0 || numOctets > 4 || pos+numOctets > len(norm) {
			return nil, fmt.Errorf("%w: invalid OCTET STRING length", ErrInvalidBER)
		}
		var v uint64
		for i := 0; i < numOctets; i++ {
			v = (v << 8) | uint64(norm[pos+i])
		}
		pos += numOctets
		if v > uint64(len(norm)-pos) {
			return nil, fmt.Errorf("%w: OCTET STRING length exceeds buffer", ErrInvalidBER)
		}
		contentLen = int(v)
	}
	if pos+contentLen > len(norm) {
		return nil, fmt.Errorf("%w: OCTET STRING truncated", ErrInvalidBER)
	}
	if pos+contentLen != len(norm) {
		return nil, fmt.Errorf("%w: %d trailing bytes after OCTET STRING", ErrInvalidBER, len(norm)-(pos+contentLen))
	}
	return norm[pos : pos+contentLen], nil
}
