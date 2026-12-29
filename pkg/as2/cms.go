package as2

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sort"
	"strings"
	"time"
)

type CipherAlg string

const (
	CipherAES256CBC CipherAlg = "aes256-cbc"
	CipherAES128CBC CipherAlg = "aes128-cbc"
	Cipher3DES      CipherAlg = "3des-cbc"
	CipherAES256GCM CipherAlg = "aes256-gcm"
	CipherAES128GCM CipherAlg = "aes128-gcm"
)

var (
	ErrSignatureVerification = errors.New("as2: PKCS#7 signature verification failed")

	oidCMSSignedData        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCMSEnvelopedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidCMSAuthEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 23}

	oidEncryptionAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
	oidAES192CBC            = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidEncryptionAES128CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	oidEncryptionAES256GCM  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 46}
	oidEncryptionAES192GCM  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 26}
	oidEncryptionAES128GCM  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 6}
	oidEncryptionDESEDE3CBC = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	oidEncryptionDESCBC     = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 7}

	oidRSAEncryption      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAESOAEP          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}
	oidRSAPSS             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSigSHA1WithRSA     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSigSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSigSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidPubKeyECDSA        = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSigECDSAWithSHA1   = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidSigECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSigECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSigECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}

	oidDigestSHA1   = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidDigestSHA224 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	oidDigestSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidDigestSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidDigestSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	oidAttrContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
)

type VerifyResult struct {
	Verified          bool     `json:"verified"`
	TrustedByPartner  bool     `json:"trusted_by_partner"`
	SignerCN          string   `json:"signer_cn,omitempty"`
	SignerFingerprint string   `json:"signer_fingerprint,omitempty"`
	DigestAlgorithm   string   `json:"digest_algorithm,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
	Error             string   `json:"error,omitempty"`
}

func ParseCipherAlg(s string) (CipherAlg, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "aes256", "aes-256", "aes256-cbc", "aes-256-cbc":
		return CipherAES256CBC, nil
	case "aes128", "aes-128", "aes128-cbc", "aes-128-cbc":
		return CipherAES128CBC, nil
	case "3des", "3des-cbc", "des-ede3-cbc", "des3":
		return Cipher3DES, nil
	case "aes256-gcm", "aes-256-gcm":
		return CipherAES256GCM, nil
	case "aes128-gcm", "aes-128-gcm":
		return CipherAES128GCM, nil
	default:
		return "", fmt.Errorf("unsupported cipher algorithm %q", s)
	}
}

// EncryptCMS encrypts plaintext into a PKCS#7 EnvelopedData (or RFC 5083 AuthEnvelopedData for AES-GCM)
// DER blob for recipientCert.
func EncryptCMS(plaintext []byte, recipientCert *x509.Certificate, alg CipherAlg) ([]byte, error) {
	if recipientCert == nil {
		return nil, errors.New("recipient certificate is nil")
	}
	parsedAlg, err := ParseCipherAlg(string(alg))
	if err != nil {
		return nil, err
	}
	if parsedAlg == CipherAES256GCM || parsedAlg == CipherAES128GCM {
		return encryptAuthEnvelopedGCM(plaintext, recipientCert, parsedAlg)
	}
	return encryptCBCCMS(plaintext, recipientCert, parsedAlg)
}

type cmsEnvelopedData struct {
	Version              int
	RecipientInfos       []cmsKeyTransRecipientInfo `asn1:"set"`
	EncryptedContentInfo cmsEncryptedContentInfo
}

type cmsKeyTransRecipientInfo struct {
	Version                int
	IssuerAndSerialNumber  cmsIssuerAndSerial
	KeyEncryptionAlgorithm cmsAlgorithmIdentifier
	EncryptedKey           []byte
}

type cmsIssuerAndSerial struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

type cmsEncryptedContentInfo struct {
	ContentType                asn1.ObjectIdentifier
	ContentEncryptionAlgorithm cmsAlgorithmIdentifier
	EncryptedContent           asn1.RawValue `asn1:"tag:0,optional"`
}

func encryptCBCCMS(plaintext []byte, recipientCert *x509.Certificate, alg CipherAlg) ([]byte, error) {
	rsaPub, ok := recipientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s encryption requires RSA recipient certificate", alg)
	}

	var keyLen int
	var algOID asn1.ObjectIdentifier
	switch alg {
	case CipherAES256CBC:
		keyLen = 32
		algOID = oidEncryptionAES256CBC
	case CipherAES128CBC:
		keyLen = 16
		algOID = oidEncryptionAES128CBC
	case Cipher3DES:
		keyLen = 24
		algOID = oidEncryptionDESEDE3CBC
	default:
		return nil, fmt.Errorf("unsupported cipher algorithm %q", alg)
	}

	cek := make([]byte, keyLen)
	defer clear(cek)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, err
	}

	var blk cipher.Block
	var err error
	if alg == Cipher3DES {
		blk, err = des.NewTripleDESCipher(cek)
	} else {
		blk, err = aes.NewCipher(cek)
	}
	if err != nil {
		return nil, err
	}

	bs := blk.BlockSize()
	iv := make([]byte, bs)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}

	padLen := bs - (len(plaintext) % bs)
	ciphertext := make([]byte, len(plaintext)+padLen)
	copy(ciphertext, plaintext)
	for i := len(plaintext); i < len(ciphertext); i++ {
		ciphertext[i] = byte(padLen)
	}
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ciphertext, ciphertext)

	encKey, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, cek)
	if err != nil {
		return nil, fmt.Errorf("encrypt CEK with RSA: %w", err)
	}
	ivParam, err := asn1.Marshal(iv)
	if err != nil {
		return nil, err
	}

	env := cmsEnvelopedData{
		Version: 0,
		RecipientInfos: []cmsKeyTransRecipientInfo{
			{
				Version: 0,
				IssuerAndSerialNumber: cmsIssuerAndSerial{
					Issuer:       asn1.RawValue{FullBytes: recipientCert.RawIssuer},
					SerialNumber: recipientCert.SerialNumber,
				},
				KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{
					Algorithm:  oidRSAEncryption,
					Parameters: asn1.NullRawValue,
				},
				EncryptedKey: encKey,
			},
		},
		EncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType: OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{
				Algorithm:  algOID,
				Parameters: asn1.RawValue{FullBytes: ivParam},
			},
			EncryptedContent: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: false,
				Bytes:      ciphertext,
			},
		},
	}
	envDER, err := asn1.Marshal(env)
	if err != nil {
		return nil, fmt.Errorf("marshal %s envelopedData: %w", alg, err)
	}
	ci := cmsContentInfo{
		ContentType: oidCMSEnvelopedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      envDER,
		},
	}
	return asn1.Marshal(ci)
}

func encryptAuthEnvelopedGCM(plaintext []byte, recipientCert *x509.Certificate, alg CipherAlg) ([]byte, error) {
	rsaPub, ok := recipientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s encryption requires RSA recipient certificate", alg)
	}

	var keyLen int
	var algOID asn1.ObjectIdentifier
	switch alg {
	case CipherAES256GCM:
		keyLen = 32
		algOID = oidEncryptionAES256GCM
	case CipherAES128GCM:
		keyLen = 16
		algOID = oidEncryptionAES128GCM
	default:
		return nil, fmt.Errorf("unsupported GCM cipher algorithm %q", alg)
	}

	cek := make([]byte, keyLen)
	defer clear(cek)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	const gcmTagLen = 16
	gcm, err := cipher.NewGCMWithTagSize(blk, gcmTagLen)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	ctOnly := sealed[:len(sealed)-gcmTagLen]
	tagOnly := sealed[len(sealed)-gcmTagLen:]

	encKey, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, cek)
	if err != nil {
		return nil, fmt.Errorf("encrypt CEK with RSA: %w", err)
	}
	gcmParamDER, err := asn1.Marshal(cmsGCMParameters{
		Nonce:  nonce,
		ICVLen: gcmTagLen,
	})
	if err != nil {
		return nil, err
	}
	ktDER, err := asn1.Marshal(cmsKeyTransRecipientInfoFull{
		Version: 0,
		RID: func() asn1.RawValue {
			b, _ := asn1.Marshal(cmsIssuerAndSerial{
				Issuer:       asn1.RawValue{FullBytes: recipientCert.RawIssuer},
				SerialNumber: recipientCert.SerialNumber,
			})
			return asn1.RawValue{FullBytes: b}
		}(),
		KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{
			Algorithm:  oidRSAEncryption,
			Parameters: asn1.NullRawValue,
		},
		EncryptedKey: encKey,
	})
	if err != nil {
		return nil, err
	}

	authEnv := cmsAuthEnvelopedData{
		Version:        0,
		RecipientInfos: []asn1.RawValue{{FullBytes: ktDER}},
		AuthEncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType: OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{
				Algorithm:  algOID,
				Parameters: asn1.RawValue{FullBytes: gcmParamDER},
			},
			EncryptedContent: asn1.RawValue{
				Class:      asn1.ClassContextSpecific,
				Tag:        0,
				IsCompound: false,
				Bytes:      ctOnly,
			},
		},
		MAC: tagOnly,
	}
	authEnvDER, err := asn1.Marshal(authEnv)
	if err != nil {
		return nil, fmt.Errorf("marshal %s authEnvelopedData: %w", alg, err)
	}
	ci := cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      authEnvDER,
		},
	}
	return asn1.Marshal(ci)
}

type cmsEnvelopedPeek struct {
	ContentType asn1.ObjectIdentifier
	Content     struct {
		Version              int
		RecipientInfos       asn1.RawValue `asn1:"set"`
		EncryptedContentInfo struct {
			ContentType                asn1.ObjectIdentifier
			ContentEncryptionAlgorithm struct {
				Algorithm asn1.ObjectIdentifier
			}
		}
	} `asn1:"explicit,tag:0"`
}

// IsEnvelopedCMS returns true if der looks like a PKCS#7 EnvelopedData or RFC 5083 AuthEnvelopedData ContentInfo.
func IsEnvelopedCMS(der []byte) bool {
	rawOID, ok := peekCMSContentTypeRawOID(der)
	return ok && (bytes.Equal(rawOID, rawOIDCMSEnvelopedData) || bytes.Equal(rawOID, rawOIDCMSAuthEnvelopedData))
}

func isSignedCMS(der []byte) bool {
	rawOID, ok := peekCMSContentTypeRawOID(der)
	return ok && bytes.Equal(rawOID, rawOIDCMSSignedData)
}

// PeekOpaqueSignedContent extracts the encapsulated content bytes of a CMS SignedData
// ContentInfo without performing signature verification. Used for cheap protocol sniffing
// (e.g. detecting async MDN callbacks before full verification).
func PeekOpaqueSignedContent(der []byte) ([]byte, bool) {
	norm, err := berToDER(der)
	if err != nil {
		return nil, false
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(norm, &ci); err != nil || !ci.ContentType.Equal(oidCMSSignedData) {
		return nil, false
	}
	var sd struct {
		Version          int
		DigestAlgorithms asn1.RawValue
		EncapContentInfo struct {
			ContentType asn1.ObjectIdentifier
			Content     asn1.RawValue `asn1:"explicit,optional,tag:0"`
		}
	}
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, false
	}
	if len(sd.EncapContentInfo.Content.Bytes) == 0 {
		return nil, false
	}
	raw := sd.EncapContentInfo.Content.Bytes
	var inner []byte
	if rest, err := asn1.Unmarshal(raw, &inner); err == nil && len(rest) == 0 {
		return inner, true
	}
	return raw, true
}

func cipherNameFromRawOID(rawOID []byte) (string, bool) {
	switch {
	case bytes.Equal(rawOID, rawOIDAES256CBC):
		return "aes256-cbc", true
	case bytes.Equal(rawOID, rawOIDAES192CBC):
		return "aes192-cbc", true
	case bytes.Equal(rawOID, rawOIDAES128CBC):
		return "aes128-cbc", true
	case bytes.Equal(rawOID, rawOID3DESCBC):
		return "3des-cbc", true
	case bytes.Equal(rawOID, rawOIDDESCBC):
		return "des-cbc", true
	case bytes.Equal(rawOID, rawOIDAES256GCM):
		return "aes256-gcm", true
	case bytes.Equal(rawOID, rawOIDAES192GCM):
		return "aes192-gcm", true
	case bytes.Equal(rawOID, rawOIDAES128GCM):
		return "aes128-gcm", true
	default:
		return "", false
	}
}

func cipherNameFromOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidEncryptionAES256CBC):
		return "aes256-cbc"
	case oid.Equal(oidAES192CBC):
		return "aes192-cbc"
	case oid.Equal(oidEncryptionAES128CBC):
		return "aes128-cbc"
	case oid.Equal(oidEncryptionDESEDE3CBC):
		return "3des-cbc"
	case oid.Equal(oidEncryptionDESCBC):
		return "des-cbc"
	case oid.Equal(oidEncryptionAES256GCM):
		return "aes256-gcm"
	case oid.Equal(oidEncryptionAES192GCM):
		return "aes192-gcm"
	case oid.Equal(oidEncryptionAES128GCM):
		return "aes128-gcm"
	default:
		return oid.String()
	}
}

func peekTLVHeader(data []byte) (tag byte, constructed bool, hdrLen int, contentLen int, isIndef bool, ok bool) {
	if len(data) < 2 {
		return 0, false, 0, 0, false, false
	}
	tag = data[0]
	constructed = (tag & 0x20) != 0
	pos := 1
	if (tag & 0x1f) == 0x1f {
		foundEnd := false
		for pos < len(data) && pos < 6 {
			b := data[pos]
			pos++
			if (b & 0x80) == 0 {
				foundEnd = true
				break
			}
		}
		if !foundEnd {
			return 0, false, 0, 0, false, false
		}
	}
	if pos >= len(data) {
		return 0, false, 0, 0, false, false
	}
	lenByte := data[pos]
	pos++
	if lenByte == 0x80 {
		if !constructed {
			return 0, false, 0, 0, false, false
		}
		return tag, true, pos, 0, true, true
	}
	if lenByte < 0x80 {
		cl := int(lenByte)
		if cl > len(data)-pos {
			return 0, false, 0, 0, false, false
		}
		return tag, constructed, pos, cl, false, true
	}
	numOctets := int(lenByte & 0x7f)
	if numOctets == 0 || numOctets > 4 || pos+numOctets > len(data) {
		return 0, false, 0, 0, false, false
	}
	var v uint64
	for i := 0; i < numOctets; i++ {
		v = (v << 8) | uint64(data[pos+i])
	}
	pos += numOctets
	if v > uint64(len(data)-pos) {
		return 0, false, 0, 0, false, false
	}
	return tag, constructed, pos, int(v), false, true
}

func enterBERContainer(data []byte) ([]byte, bool) {
	_, constructed, hdrLen, contentLen, isIndef, ok := peekTLVHeader(data)
	if !ok || !constructed {
		return nil, false
	}
	if isIndef {
		return data[hdrLen:], true
	}
	return data[hdrLen : hdrLen+contentLen], true
}

func skipBERElement(data []byte, depth int) ([]byte, bool) {
	if depth > maxBERDepth {
		return nil, false
	}
	_, _, hdrLen, contentLen, isIndef, ok := peekTLVHeader(data)
	if !ok {
		return nil, false
	}
	if !isIndef {
		return data[hdrLen+contentLen:], true
	}
	rem := data[hdrLen:]
	for len(rem) > 0 {
		if len(rem) >= 2 && rem[0] == 0x00 && rem[1] == 0x00 {
			return rem[2:], true
		}
		var nextOK bool
		rem, nextOK = skipBERElement(rem, depth+1)
		if !nextOK {
			return nil, false
		}
	}
	return nil, false
}

func peekCipherName(der []byte) string {
	if len(der) < 2 || der[0] != 0x30 {
		return "unknown"
	}
	ciBody, ok := enterBERContainer(der)
	if !ok || len(ciBody) < 2 || ciBody[0] != 0x06 {
		return "unknown"
	}
	rem, ok := skipBERElement(ciBody, 0)
	if !ok || len(rem) < 2 || rem[0] != 0xA0 {
		return "unknown"
	}
	contentBody, ok := enterBERContainer(rem)
	if !ok || len(contentBody) < 2 || contentBody[0] != 0x30 {
		return "unknown"
	}
	envBody, ok := enterBERContainer(contentBody)
	if !ok || len(envBody) < 2 || envBody[0] != 0x02 {
		return "unknown"
	}
	rem, ok = skipBERElement(envBody, 0)
	if !ok || len(rem) < 2 {
		return "unknown"
	}
	// Optional originatorInfo [0]
	if rem[0] == 0xA0 || rem[0] == 0x80 {
		rem, ok = skipBERElement(rem, 0)
		if !ok || len(rem) < 2 {
			return "unknown"
		}
	}
	// recipientInfos: SET (0x31) or empty tag-0x00 stub (cmsEnvelopedPeek in tests).
	if rem[0] == 0x31 {
		rem, ok = skipBERElement(rem, 0)
		if !ok || len(rem) < 2 {
			return "unknown"
		}
	} else if rem[0] == 0x00 && rem[1] == 0x00 {
		rem = rem[2:]
	} else {
		return "unknown"
	}
	if len(rem) < 2 || rem[0] != 0x30 {
		return "unknown"
	}
	eciBody, ok := enterBERContainer(rem)
	if !ok || len(eciBody) < 2 || eciBody[0] != 0x06 {
		return "unknown"
	}
	rem, ok = skipBERElement(eciBody, 0)
	if !ok || len(rem) < 2 || rem[0] != 0x30 {
		return "unknown"
	}
	algBody, ok := enterBERContainer(rem)
	if !ok || len(algBody) < 2 || algBody[0] != 0x06 {
		return "unknown"
	}
	_, _, hdrLen, contentLen, isIndef, ok := peekTLVHeader(algBody)
	if !ok || isIndef || contentLen <= 0 || hdrLen+contentLen > len(algBody) {
		return "unknown"
	}
	rawOID := algBody[hdrLen : hdrLen+contentLen]
	if name, matched := cipherNameFromRawOID(rawOID); matched {
		return name
	}
	var oid asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(algBody[:hdrLen+contentLen], &oid); err == nil && len(oid) > 0 {
		return oid.String()
	}
	return "unknown"
}

type cmsEnvelopedDataFull struct {
	Version              int
	OriginatorInfo       asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos       []asn1.RawValue `asn1:"set"`
	EncryptedContentInfo cmsEncryptedContentInfo
	UnprotectedAttrs     asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsKeyTransRecipientInfoFull struct {
	Version                int
	RID                    asn1.RawValue
	KeyEncryptionAlgorithm cmsAlgorithmIdentifier
	EncryptedKey           []byte
}

type cmsRSAOAEPParams struct {
	HashFunc    cmsAlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	MaskGenFunc cmsAlgorithmIdentifier `asn1:"optional,explicit,tag:1"`
	PSourceFunc cmsAlgorithmIdentifier `asn1:"optional,explicit,tag:2"`
}

type cmsGCMParameters struct {
	Nonce  []byte
	ICVLen int `asn1:"optional,default:12"`
}

type cmsAuthEnvelopedData struct {
	Version                  int
	OriginatorInfo           asn1.RawValue   `asn1:"optional,tag:0"`
	RecipientInfos           []asn1.RawValue `asn1:"set"`
	AuthEncryptedContentInfo cmsEncryptedContentInfo
	AuthAttrs                asn1.RawValue `asn1:"optional,tag:1"`
	MAC                      []byte
	UnauthAttrs              asn1.RawValue `asn1:"optional,tag:2"`
}

func expectedKeyLenForCipherOID(oid asn1.ObjectIdentifier) (int, error) {
	switch {
	case oid.Equal(oidEncryptionDESCBC):
		return 8, nil
	case oid.Equal(oidEncryptionDESEDE3CBC):
		return 24, nil
	case oid.Equal(oidEncryptionAES128CBC), oid.Equal(oidEncryptionAES128GCM):
		return 16, nil
	case oid.Equal(oidAES192CBC), oid.Equal(oidEncryptionAES192GCM):
		return 24, nil
	case oid.Equal(oidEncryptionAES256CBC), oid.Equal(oidEncryptionAES256GCM):
		return 32, nil
	default:
		return 0, fmt.Errorf("unsupported content encryption algorithm %v", oid)
	}
}

func isGCMCipherOID(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(oidEncryptionAES128GCM) || oid.Equal(oidEncryptionAES192GCM) || oid.Equal(oidEncryptionAES256GCM)
}

const (
	maxCMSSignerInfos  = 8
	maxCMSCertificates = 16
	maxCMSRecipients   = 16
	maxRSAModulusBits  = 8192
)

// DecryptCMS decrypts a PKCS#7/CMS EnvelopedData or RFC 5083 AuthEnvelopedData DER/BER payload
// with the station's cert and key.
func DecryptCMS(der []byte, cert *x509.Certificate, privKey crypto.PrivateKey) ([]byte, string, error) {
	if cert == nil || privKey == nil {
		return nil, "", errors.New("station certificate/key missing for decryption")
	}
	decrypter, ok := privKey.(crypto.Decrypter)
	if !ok {
		return nil, "", errors.New("station private key does not implement crypto.Decrypter")
	}

	norm, err := berToDER(der)
	if err != nil {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: %w", err)
	}
	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(norm, &ci); err != nil {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: %w", err)
	} else if len(rest) != 0 {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: %d trailing bytes", len(rest))
	}

	switch {
	case ci.ContentType.Equal(oidCMSEnvelopedData):
		var env cmsEnvelopedDataFull
		if rest, err := asn1.Unmarshal(ci.Content.Bytes, &env); err != nil {
			return nil, "", fmt.Errorf("parse envelopedData: %w", err)
		} else if len(rest) != 0 {
			return nil, "", fmt.Errorf("parse envelopedData: %d trailing bytes", len(rest))
		}
		if len(env.RecipientInfos) > maxCMSRecipients {
			return nil, "", fmt.Errorf("envelopedData exceeds maxCMSRecipients (%d)", maxCMSRecipients)
		}
		cipherOID := env.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm
		cipherName := cipherNameFromOID(cipherOID)
		if isGCMCipherOID(cipherOID) {
			return nil, cipherName, fmt.Errorf("AES-GCM cipher %s is only valid in RFC 5083 AuthEnvelopedData, not EnvelopedData", cipherName)
		}
		expectedKeyLen, err := expectedKeyLenForCipherOID(cipherOID)
		if err != nil {
			return nil, cipherName, err
		}
		recp, found := selectKeyTransRecipient(env.RecipientInfos, cert)
		if !found {
			return nil, cipherName, errors.New("no enveloped recipient for provided certificate")
		}
		decOpts, err := decryptOptsForKeyAlg(recp.KeyEncryptionAlgorithm, expectedKeyLen)
		if err != nil {
			return nil, cipherName, err
		}
		cek, err := decrypter.Decrypt(rand.Reader, recp.EncryptedKey, decOpts)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
		}
		defer clear(cek)

		ciphertext, err := extractEncryptedContentBytes(env.EncryptedContentInfo.EncryptedContent)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
		}
		plain, err := decryptCMSSymmetric(cipherOID, expectedKeyLen, env.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters, cek, ciphertext, nil, nil)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
		}
		return plain, cipherName, nil

	case ci.ContentType.Equal(oidCMSAuthEnvelopedData):
		var env cmsAuthEnvelopedData
		if rest, err := asn1.Unmarshal(ci.Content.Bytes, &env); err != nil {
			return nil, "", fmt.Errorf("parse authEnvelopedData: %w", err)
		} else if len(rest) != 0 {
			return nil, "", fmt.Errorf("parse authEnvelopedData: %d trailing bytes", len(rest))
		}
		if len(env.RecipientInfos) > maxCMSRecipients {
			return nil, "", fmt.Errorf("authEnvelopedData exceeds maxCMSRecipients (%d)", maxCMSRecipients)
		}
		cipherOID := env.AuthEncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm
		cipherName := cipherNameFromOID(cipherOID)
		if !isGCMCipherOID(cipherOID) {
			return nil, cipherName, fmt.Errorf("unsupported authEnvelopedData content encryption algorithm %v", cipherOID)
		}
		expectedKeyLen, err := expectedKeyLenForCipherOID(cipherOID)
		if err != nil {
			return nil, cipherName, err
		}
		recp, found := selectKeyTransRecipient(env.RecipientInfos, cert)
		if !found {
			return nil, cipherName, errors.New("no authEnveloped recipient for provided certificate")
		}
		decOpts, err := decryptOptsForKeyAlg(recp.KeyEncryptionAlgorithm, expectedKeyLen)
		if err != nil {
			return nil, cipherName, err
		}
		cek, err := decrypter.Decrypt(rand.Reader, recp.EncryptedKey, decOpts)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt cms (%s): %w", cipherName, err)
		}
		defer clear(cek)

		ciphertext, err := extractEncryptedContentBytes(env.AuthEncryptedContentInfo.EncryptedContent)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt cms (%s): %w", cipherName, err)
		}
		var aad []byte
		if len(env.AuthAttrs.FullBytes) > 0 {
			aad = wrapTagSet(env.AuthAttrs.Bytes)
		}
		if len(env.MAC) == 0 {
			return nil, cipherName, errors.New("missing AuthEnvelopedData MAC")
		}
		plain, err := decryptCMSSymmetric(cipherOID, expectedKeyLen, env.AuthEncryptedContentInfo.ContentEncryptionAlgorithm.Parameters, cek, ciphertext, env.MAC, aad)
		if err != nil {
			return nil, cipherName, fmt.Errorf("decrypt cms (%s): %w", cipherName, err)
		}
		return plain, cipherName, nil

	default:
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: unexpected ContentType %v", ci.ContentType)
	}
}

func selectKeyTransRecipient(rawRecipients []asn1.RawValue, cert *x509.Certificate) (cmsKeyTransRecipientInfoFull, bool) {
	for _, raw := range rawRecipients {
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			continue
		}
		var kt cmsKeyTransRecipientInfoFull
		if rest, err := asn1.Unmarshal(raw.FullBytes, &kt); err != nil || len(rest) != 0 {
			continue
		}
		if matchCMSIdentifier(kt.RID, cert) {
			return kt, true
		}
	}
	return cmsKeyTransRecipientInfoFull{}, false
}

func matchCMSIdentifier(id asn1.RawValue, cert *x509.Certificate) bool {
	if cert == nil {
		return false
	}
	if id.Class == asn1.ClassUniversal && id.Tag == asn1.TagSequence {
		var ias cmsIssuerAndSerial
		if rest, err := asn1.Unmarshal(id.FullBytes, &ias); err != nil || len(rest) != 0 {
			return false
		}
		return bytes.Equal(ias.Issuer.FullBytes, cert.RawIssuer) &&
			ias.SerialNumber != nil && cert.SerialNumber != nil &&
			ias.SerialNumber.Cmp(cert.SerialNumber) == 0
	}
	if id.Class == asn1.ClassContextSpecific && id.Tag == 0 {
		ski := id.Bytes
		if id.IsCompound {
			if flat, err := flattenConstructedOctetBytes(id.Bytes); err == nil {
				ski = flat
			}
		}
		if len(ski) == 0 {
			return false
		}
		return bytes.Equal(ski, effectiveCertSKI(cert))
	}
	return false
}

func effectiveCertSKI(cert *x509.Certificate) []byte {
	if len(cert.SubjectKeyId) > 0 {
		return cert.SubjectKeyId
	}
	var spki struct {
		Algorithm cmsAlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil && len(spki.PublicKey.Bytes) > 0 {
		sum := sha1.Sum(spki.PublicKey.Bytes)
		return sum[:]
	}
	return nil
}

func flattenConstructedOctetBytes(rem []byte) ([]byte, error) {
	var buf bytes.Buffer
	for len(rem) > 0 {
		var chunk asn1.RawValue
		next, err := asn1.Unmarshal(rem, &chunk)
		if err != nil {
			return nil, err
		}
		if len(next) >= len(rem) {
			return nil, errors.New("constructed octet string made no forward progress")
		}
		if chunk.Class != asn1.ClassUniversal || chunk.Tag != asn1.TagOctetString {
			return nil, fmt.Errorf("unexpected chunk tag=%d", chunk.Tag)
		}
		if chunk.IsCompound {
			sub, err := flattenConstructedOctetBytes(chunk.Bytes)
			if err != nil {
				return nil, err
			}
			buf.Write(sub)
		} else {
			buf.Write(chunk.Bytes)
		}
		rem = next
	}
	return buf.Bytes(), nil
}

func decryptOptsForKeyAlg(alg cmsAlgorithmIdentifier, expectedKeyLen int) (crypto.DecrypterOpts, error) {
	switch {
	case alg.Algorithm.Equal(oidRSAEncryption):
		return &rsa.PKCS1v15DecryptOptions{SessionKeyLen: expectedKeyLen}, nil
	case alg.Algorithm.Equal(oidRSAESOAEP):
		hashFunc := crypto.SHA1
		mgfHash := crypto.SHA1
		var label []byte

		fb := alg.Parameters.FullBytes
		// RFC 4055: omitted parameters or ASN.1 NULL defaults to SHA-1 / MGF1-SHA1 / empty label.
		if len(fb) > 0 && !bytes.Equal(fb, asn1.NullBytes) {
			var params cmsRSAOAEPParams
			rest, err := asn1.Unmarshal(fb, &params)
			if err != nil {
				return nil, fmt.Errorf("invalid RSA-OAEP parameters: %w", err)
			}
			if len(rest) != 0 {
				return nil, errors.New("trailing data in RSA-OAEP parameters")
			}
			if len(params.HashFunc.Algorithm) > 0 {
				h, ok := cryptoHashFromOID(params.HashFunc.Algorithm)
				if !ok {
					return nil, fmt.Errorf("unsupported RSA-OAEP hash OID %v", params.HashFunc.Algorithm)
				}
				hashFunc = h
			}
			if len(params.MaskGenFunc.Algorithm) > 0 {
				if !params.MaskGenFunc.Algorithm.Equal(oidMGF1) {
					return nil, fmt.Errorf("unsupported RSA-OAEP MGF OID %v", params.MaskGenFunc.Algorithm)
				}
				var mgfDigest cmsAlgorithmIdentifier
				if len(params.MaskGenFunc.Parameters.FullBytes) > 0 {
					if rest, err := asn1.Unmarshal(params.MaskGenFunc.Parameters.FullBytes, &mgfDigest); err != nil || len(rest) != 0 {
						return nil, fmt.Errorf("invalid RSA-OAEP MGF1 parameters: %w", err)
					}
					mh, ok := cryptoHashFromOID(mgfDigest.Algorithm)
					if !ok {
						return nil, fmt.Errorf("unsupported RSA-OAEP MGF1 hash OID %v", mgfDigest.Algorithm)
					}
					mgfHash = mh
				}
			}
			if len(params.PSourceFunc.Algorithm) > 0 {
				if !params.PSourceFunc.Algorithm.Equal(oidPSpecified) {
					return nil, fmt.Errorf("unsupported RSA-OAEP PSource OID %v", params.PSourceFunc.Algorithm)
				}
				if len(params.PSourceFunc.Parameters.FullBytes) > 0 {
					if rest, err := asn1.Unmarshal(params.PSourceFunc.Parameters.FullBytes, &label); err != nil || len(rest) != 0 {
						return nil, fmt.Errorf("invalid RSA-OAEP PSource label: %w", err)
					}
				}
			}
		}
		return &rsa.OAEPOptions{Hash: hashFunc, MGFHash: mgfHash, Label: label}, nil
	default:
		return nil, fmt.Errorf("unsupported key encryption algorithm %v", alg.Algorithm)
	}
}

func cryptoHashFromOID(oid asn1.ObjectIdentifier) (crypto.Hash, bool) {
	switch {
	case oid.Equal(oidDigestSHA1):
		return crypto.SHA1, true
	case oid.Equal(oidDigestSHA224):
		return crypto.SHA224, true
	case oid.Equal(oidDigestSHA256):
		return crypto.SHA256, true
	case oid.Equal(oidDigestSHA384):
		return crypto.SHA384, true
	case oid.Equal(oidDigestSHA512):
		return crypto.SHA512, true
	default:
		return 0, false
	}
}

func extractEncryptedContentBytes(eci asn1.RawValue) ([]byte, error) {
	if len(eci.FullBytes) == 0 {
		return nil, errors.New("missing encryptedContent")
	}
	if !eci.IsCompound {
		return eci.Bytes, nil
	}
	return flattenConstructedOctetBytes(eci.Bytes)
}

func decryptCMSSymmetric(alg asn1.ObjectIdentifier, expectedKeyLen int, params asn1.RawValue, key, ciphertext, mac, aad []byte) ([]byte, error) {
	if len(key) != expectedKeyLen {
		return nil, fmt.Errorf("invalid CEK length %d for %s (want %d)", len(key), cipherNameFromOID(alg), expectedKeyLen)
	}
	var block cipher.Block
	var err error
	isGCM := false

	switch {
	case alg.Equal(oidEncryptionDESCBC):
		return nil, errors.New("unsupported weak content encryption algorithm des-cbc (56-bit DES)")
	case alg.Equal(oidEncryptionDESEDE3CBC):
		block, err = des.NewTripleDESCipher(key)
	case alg.Equal(oidEncryptionAES128CBC),
		alg.Equal(oidAES192CBC),
		alg.Equal(oidEncryptionAES256CBC):
		block, err = aes.NewCipher(key)
	case alg.Equal(oidEncryptionAES128GCM),
		alg.Equal(oidEncryptionAES192GCM),
		alg.Equal(oidEncryptionAES256GCM):
		block, err = aes.NewCipher(key)
		isGCM = true
	default:
		return nil, fmt.Errorf("unsupported content encryption algorithm %v", alg)
	}
	if err != nil {
		return nil, err
	}

	if isGCM {
		var rawGCM struct {
			Nonce  []byte
			ICVLen asn1.RawValue `asn1:"optional"`
		}
		if rest, err := asn1.Unmarshal(params.FullBytes, &rawGCM); err != nil || len(rest) != 0 {
			return nil, fmt.Errorf("invalid AES-GCM parameters")
		}
		tagLen := 12
		if len(rawGCM.ICVLen.FullBytes) > 0 {
			if rest, err := asn1.Unmarshal(rawGCM.ICVLen.FullBytes, &tagLen); err != nil || len(rest) != 0 {
				return nil, fmt.Errorf("invalid AES-GCM icvLen")
			}
			if tagLen < 12 || tagLen > 16 {
				return nil, fmt.Errorf("invalid AES-GCM icvLen %d (must be 12..16)", tagLen)
			}
		}
		gcm, err := cipher.NewGCMWithTagSize(block, tagLen)
		if err != nil {
			return nil, err
		}
		if len(rawGCM.Nonce) != gcm.NonceSize() {
			return nil, errors.New("invalid AES-GCM nonce length")
		}
		ctWithTag := ciphertext
		if len(mac) > 0 {
			if len(mac) != tagLen {
				return nil, fmt.Errorf("invalid AuthEnvelopedData MAC length %d (want %d)", len(mac), tagLen)
			}
			ctWithTag = make([]byte, len(ciphertext)+len(mac))
			copy(ctWithTag, ciphertext)
			copy(ctWithTag[len(ciphertext):], mac)
		}
		return gcm.Open(nil, rawGCM.Nonce, ctWithTag, aad)
	}

	var iv []byte
	if len(params.FullBytes) > 0 {
		if _, err := asn1.Unmarshal(params.FullBytes, &iv); err != nil {
			iv = params.Bytes
		}
	} else {
		iv = params.Bytes
	}
	bs := block.BlockSize()
	if len(iv) != bs {
		return nil, fmt.Errorf("invalid CBC IV length %d (want %d)", len(iv), bs)
	}
	if len(ciphertext) == 0 || len(ciphertext)%bs != 0 {
		return nil, fmt.Errorf("invalid CBC ciphertext length %d", len(ciphertext))
	}
	plain := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plain, ciphertext)
	return pkcs7Unpad(plain, bs)
}

func pkcs7Unpad(data []byte, blockLen int) ([]byte, error) {
	if blockLen < 1 || len(data) == 0 || len(data)%blockLen != 0 {
		return nil, errors.New("pkcs7: invalid padded block length")
	}
	padLen := int(data[len(data)-1])
	validLen := subtle.ConstantTimeLessOrEq(1, padLen) & subtle.ConstantTimeLessOrEq(padLen, blockLen) & subtle.ConstantTimeLessOrEq(padLen, len(data))
	var bad int
	n := len(data)
	scan := blockLen
	if scan > n {
		scan = n
	}
	for i := 0; i < scan; i++ {
		idx := n - 1 - i
		inPad := subtle.ConstantTimeLessOrEq(i, padLen-1)
		mismatch := 1 - subtle.ConstantTimeByteEq(data[idx], byte(padLen))
		bad |= inPad & mismatch
	}
	if validLen == 0 || bad != 0 {
		return nil, errors.New("pkcs7: invalid padding")
	}
	return data[:n-padLen], nil
}

// SignDetachedCMS creates a detached PKCS#7 SignedData DER signature over exact raw Part 1 bytes
// without copying or marshaling Part 1 into an ASN.1 wrapper.
func SignDetachedCMS(part1Raw []byte, cert *x509.Certificate, privKey crypto.PrivateKey, hashAlg string) ([]byte, error) {
	return signCMS(part1Raw, cert, privKey, hashAlg, true)
}

// SignOpaqueCMS creates an encapsulated (opaque) PKCS#7 SignedData DER container over content.
func SignOpaqueCMS(content []byte, cert *x509.Certificate, privKey crypto.PrivateKey, hashAlg string) ([]byte, error) {
	return signCMS(content, cert, privKey, hashAlg, false)
}

func signCMS(content []byte, cert *x509.Certificate, privKey crypto.PrivateKey, hashAlg string, detached bool, extraAttrs ...cmsAttribute) ([]byte, error) {
	if cert == nil || privKey == nil {
		return nil, errors.New("signing certificate/key missing")
	}
	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("signing private key does not implement crypto.Signer")
	}
	canonHash, err := NormalizeMICAlg(hashAlg)
	if err != nil {
		return nil, err
	}

	var digestOID asn1.ObjectIdentifier
	var hashFunc crypto.Hash
	switch canonHash {
	case "sha-256":
		digestOID, hashFunc = oidDigestSHA256, crypto.SHA256
	case "sha-384":
		digestOID, hashFunc = oidDigestSHA384, crypto.SHA384
	case "sha-512":
		digestOID, hashFunc = oidDigestSHA512, crypto.SHA512
	case "sha-1":
		digestOID, hashFunc = oidDigestSHA1, crypto.SHA1
	default:
		return nil, fmt.Errorf("unsupported hash algorithm %q", hashAlg)
	}

	var sigAlgOID asn1.ObjectIdentifier
	isECDSA := false
	switch cert.PublicKey.(type) {
	case *rsa.PublicKey:
		switch hashFunc {
		case crypto.SHA1:
			sigAlgOID = oidSigSHA1WithRSA
		case crypto.SHA256:
			sigAlgOID = oidSigSHA256WithRSA
		case crypto.SHA384:
			sigAlgOID = oidSigSHA384WithRSA
		case crypto.SHA512:
			sigAlgOID = oidSigSHA512WithRSA
		}
	case *ecdsa.PublicKey:
		isECDSA = true
		switch hashFunc {
		case crypto.SHA1:
			sigAlgOID = oidSigECDSAWithSHA1
		case crypto.SHA256:
			sigAlgOID = oidSigECDSAWithSHA256
		case crypto.SHA384:
			sigAlgOID = oidSigECDSAWithSHA384
		case crypto.SHA512:
			sigAlgOID = oidSigECDSAWithSHA512
		}
	default:
		return nil, fmt.Errorf("unsupported signing public key type %T", cert.PublicKey)
	}

	// Hash content directly in-place without allocating a full-payload ASN.1 wrapper.
	h := hashFunc.New()
	_, _ = h.Write(content)
	contentDigest := h.Sum(nil)

	ctDER, err := asn1.Marshal(OIDCMSData)
	if err != nil {
		return nil, err
	}
	mdDER, err := asn1.Marshal(contentDigest)
	if err != nil {
		return nil, err
	}

	hasCustomSigningTime := false
	for _, ea := range extraAttrs {
		if ea.Type.Equal(oidAttrSigningTime) {
			hasCustomSigningTime = true
			break
		}
	}

	attrs := make([]cmsAttribute, 0, 3+len(extraAttrs))
	attrs = append(attrs,
		cmsAttribute{
			Type:   oidAttrContentType,
			Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctDER},
		},
		cmsAttribute{
			Type:   oidAttrMessageDigest,
			Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: mdDER},
		},
	)
	if !hasCustomSigningTime {
		stDER, stErr := asn1.Marshal(time.Now().UTC().Truncate(time.Second))
		if stErr != nil {
			return nil, stErr
		}
		attrs = append(attrs, cmsAttribute{
			Type:   oidAttrSigningTime,
			Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: stDER},
		})
	}
	for _, ea := range extraAttrs {
		if ea.Values.Class == 0 && ea.Values.Tag == 0 && !ea.Values.IsCompound && len(ea.Values.FullBytes) == 0 {
			ea.Values = asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ea.Values.Bytes}
		}
		attrs = append(attrs, ea)
	}

	// DER SET OF ordering per X.690 §11.6.
	encodedAttrs := make([][]byte, 0, len(attrs))
	for _, a := range attrs {
		der, err := asn1.Marshal(a)
		if err != nil {
			return nil, fmt.Errorf("marshal signed attribute %v: %w", a.Type, err)
		}
		encodedAttrs = append(encodedAttrs, der)
	}
	sort.Slice(encodedAttrs, func(i, j int) bool {
		return bytes.Compare(encodedAttrs[i], encodedAttrs[j]) < 0
	})
	var sortedInner bytes.Buffer
	for _, b := range encodedAttrs {
		sortedInner.Write(b)
	}
	attrBytes := sortedInner.Bytes()

	ah := hashFunc.New()
	_, _ = ah.Write(wrapTagSet(attrBytes))
	attrDigest := ah.Sum(nil)

	sig, err := signer.Sign(rand.Reader, attrDigest, hashFunc)
	if err != nil {
		return nil, fmt.Errorf("sign CMS attributes: %w", err)
	}

	sidDER, err := asn1.Marshal(cmsIssuerAndSerial{
		Issuer:       asn1.RawValue{FullBytes: cert.RawIssuer},
		SerialNumber: cert.SerialNumber,
	})
	if err != nil {
		return nil, err
	}

	encap := cmsEncapsulatedContentInfo{
		EContentType: OIDCMSData,
	}
	if !detached {
		octetDER, oErr := asn1.Marshal(content)
		if oErr != nil {
			return nil, oErr
		}
		encap.EContent = asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      octetDER,
		}
	}

	sd := cmsSignedData{
		Version: 1,
		DigestAlgorithms: []cmsAlgorithmIdentifier{
			{Algorithm: digestOID, Parameters: asn1.NullRawValue},
		},
		EncapContentInfo: encap,
		Certificates: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      cert.Raw,
		},
		SignerInfos: []cmsSignerInfo{
			{
				Version:         1,
				SID:             asn1.RawValue{FullBytes: sidDER},
				DigestAlgorithm: cmsAlgorithmIdentifier{Algorithm: digestOID, Parameters: asn1.NullRawValue},
				SignedAttrs: asn1.RawValue{
					Class:      asn1.ClassContextSpecific,
					Tag:        0,
					IsCompound: true,
					Bytes:      attrBytes,
				},
				// RFC 5758 §3.2: ecdsa-with-SHA* AlgorithmIdentifier MUST omit parameters.
				SignatureAlgorithm: func() cmsAlgorithmIdentifier {
					if isECDSA {
						return cmsAlgorithmIdentifier{Algorithm: sigAlgOID}
					}
					return cmsAlgorithmIdentifier{Algorithm: sigAlgOID, Parameters: asn1.NullRawValue}
				}(),
				Signature: sig,
			},
		},
	}
	sdDER, err := asn1.Marshal(sd)
	if err != nil {
		return nil, fmt.Errorf("marshal signedData: %w", err)
	}
	ci := cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content: asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      sdDER,
		},
	}
	return asn1.Marshal(ci)
}

func digestAlgFromOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(oidDigestSHA256):
		return "sha-256"
	case oid.Equal(oidDigestSHA384):
		return "sha-384"
	case oid.Equal(oidDigestSHA512):
		return "sha-512"
	case oid.Equal(oidDigestSHA1):
		return "sha-1"
	default:
		return ""
	}
}

func hasAlgorithmOID(algs []cmsAlgorithmIdentifier, target asn1.ObjectIdentifier) bool {
	for _, a := range algs {
		if a.Algorithm.Equal(target) {
			return true
		}
	}
	return false
}

func containsCert(certs []*x509.Certificate, target *x509.Certificate) bool {
	for _, c := range certs {
		if c != nil && c.Equal(target) {
			return true
		}
	}
	return false
}

type cmsSignedData struct {
	Version          int
	DigestAlgorithms []cmsAlgorithmIdentifier `asn1:"set"`
	EncapContentInfo cmsEncapsulatedContentInfo
	Certificates     asn1.RawValue   `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue   `asn1:"optional,tag:1"`
	SignerInfos      []cmsSignerInfo `asn1:"set"`
}

type cmsSignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    cmsAlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm cmsAlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

type cmsAttribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue `asn1:"set"`
}

type cmsRSAPSSParams struct {
	HashAlgorithm    cmsAlgorithmIdentifier `asn1:"optional,explicit,tag:0"`
	MaskGenAlgorithm cmsAlgorithmIdentifier `asn1:"optional,explicit,tag:1"`
	SaltLength       asn1.RawValue          `asn1:"optional,explicit,tag:2"`
	TrailerField     asn1.RawValue          `asn1:"optional,explicit,tag:3"`
}

// VerifyDetachedCMS verifies a detached PKCS#7 signature against exact Part 1 bytes.
// If partnerCert is provided, it injects partnerCert for certless SignedData stacks and verifies
// that the signer matches partnerCert (or chains to it).
// If partnerCert is nil (e.g. loopback diagnostic mode), it verifies cryptographic self-consistency
// using the embedded certificate with TrustedByPartner=false.
func VerifyDetachedCMS(sigDER, part1Raw []byte, partnerCert *x509.Certificate) VerifyResult {
	var certs []*x509.Certificate
	if partnerCert != nil {
		certs = []*x509.Certificate{partnerCert}
	}
	_, res := verifyCMS(sigDER, part1Raw, false, certs)
	return res
}

// VerifyDetachedCMSWithCerts verifies a detached PKCS#7 signature once and tests trust
// against all candidate partner certificates.
func VerifyDetachedCMSWithCerts(sigDER, part1Raw []byte, partnerCerts []*x509.Certificate) VerifyResult {
	_, res := verifyCMS(sigDER, part1Raw, false, partnerCerts)
	return res
}

// VerifyOpaqueCMS parses and verifies an opaque application/pkcs7-mime (smime-type=signed-data)
// container, returning the encapsulated content bytes alongside VerifyResult.
func VerifyOpaqueCMS(sigDER []byte, partnerCert *x509.Certificate) ([]byte, VerifyResult) {
	var certs []*x509.Certificate
	if partnerCert != nil {
		certs = []*x509.Certificate{partnerCert}
	}
	return verifyCMS(sigDER, nil, true, certs)
}

// VerifyOpaqueCMSWithCerts parses and verifies an opaque signed-data container once and
// tests trust against all candidate partner certificates.
func VerifyOpaqueCMSWithCerts(sigDER []byte, partnerCerts []*x509.Certificate) ([]byte, VerifyResult) {
	return verifyCMS(sigDER, nil, true, partnerCerts)
}

func verifyCMS(sigDER, detachedContent []byte, opaque bool, partnerCerts []*x509.Certificate) ([]byte, VerifyResult) {
	norm, err := berToDER(sigDER)
	if err != nil {
		kind := "detached"
		if opaque {
			kind = "opaque"
		}
		return nil, VerifyResult{Error: fmt.Sprintf("parse %s pkcs7 signedData: %v", kind, err)}
	}
	var ci cmsContentInfo
	if rest, err := asn1.Unmarshal(norm, &ci); err != nil {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %v", err)}
	} else if len(rest) != 0 {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %d trailing bytes", len(rest))}
	}
	if !ci.ContentType.Equal(oidCMSSignedData) {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: unexpected ContentType %v", ci.ContentType)}
	}
	var sd cmsSignedData
	if rest, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %v", err)}
	} else if len(rest) != 0 {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %d trailing bytes in signedData", len(rest))}
	}

	content := detachedContent
	if opaque {
		if len(sd.EncapContentInfo.EContent.FullBytes) == 0 {
			return nil, VerifyResult{Error: "opaque pkcs7 signedData missing encapsulated content"}
		}
		extracted, err := extractOctetString(sd.EncapContentInfo.EContent.Bytes)
		if err != nil {
			return nil, VerifyResult{Error: fmt.Sprintf("extract opaque signedData content: %v", err)}
		}
		content = extracted
	} else if len(sd.EncapContentInfo.EContent.FullBytes) > 0 {
		return nil, VerifyResult{Error: "detached pkcs7 signedData must not carry encapsulated eContent"}
	}

	if len(sd.SignerInfos) == 0 {
		return content, VerifyResult{Error: "signedData contains no signerInfos"}
	}
	if len(sd.SignerInfos) > maxCMSSignerInfos {
		return content, VerifyResult{Error: fmt.Sprintf("signedData exceeds maxCMSSignerInfos (%d)", maxCMSSignerInfos)}
	}

	var candidates []*x509.Certificate
	for _, pc := range partnerCerts {
		if pc != nil && !containsCert(candidates, pc) {
			candidates = append(candidates, pc)
		}
	}

	certs, certErr := parseEmbeddedCMSCerts(sd.Certificates.Bytes)
	if certErr != nil {
		return content, VerifyResult{Error: certErr.Error()}
	}
	interPool := x509.NewCertPool()
	for _, c := range certs {
		interPool.AddCert(c)
	}
	for _, pc := range candidates {
		if !containsCert(certs, pc) {
			certs = append(certs, pc)
		}
	}

	digestCache := make(map[crypto.Hash][]byte, 2)
	now := time.Now().UTC()
	var fallbackRes *VerifyResult

	for _, si := range sd.SignerInfos {
		cand := verifySingleSignerInfo(si, &sd, certs, interPool, content, digestCache, candidates, now)
		if len(candidates) > 0 {
			if cand.Verified && cand.TrustedByPartner {
				return content, cand
			}
		} else if cand.Verified {
			return content, cand
		}
		if fallbackRes == nil || (cand.Verified && !fallbackRes.Verified) || (cand.SignerFingerprint != "" && fallbackRes.SignerFingerprint == "") {
			cCopy := cand
			fallbackRes = &cCopy
		}
	}
	if fallbackRes != nil {
		return content, *fallbackRes
	}
	return content, VerifyResult{Error: "detached signature mismatch: no valid signer"}
}

func parseEmbeddedCMSCerts(raw []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rem := raw
	count := 0
	for len(rem) > 0 {
		var elem asn1.RawValue
		next, err := asn1.Unmarshal(rem, &elem)
		if err != nil || len(next) >= len(rem) {
			break
		}
		count++
		if count > maxCMSCertificates {
			return nil, fmt.Errorf("signedData exceeds maxCMSCertificates (%d)", maxCMSCertificates)
		}
		if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence {
			if c, err := x509.ParseCertificate(elem.FullBytes); err == nil {
				certs = append(certs, c)
			}
		}
		rem = next
	}
	return certs, nil
}

func verifySingleSignerInfo(si cmsSignerInfo, sd *cmsSignedData, certs []*x509.Certificate, interPool *x509.CertPool, content []byte, digestCache map[crypto.Hash][]byte, partnerCerts []*x509.Certificate, now time.Time) VerifyResult {
	res := VerifyResult{
		DigestAlgorithm: digestAlgFromOID(si.DigestAlgorithm.Algorithm),
	}

	var ee *x509.Certificate
	for _, c := range certs {
		if matchCMSIdentifier(si.SID, c) {
			ee = c
			break
		}
	}
	if ee == nil {
		res.Error = "detached signature mismatch: missing signer certificate"
		return res
	}
	if rsaPub, ok := ee.PublicKey.(*rsa.PublicKey); ok && rsaPub.N != nil && rsaPub.N.BitLen() > maxRSAModulusBits {
		res.Error = fmt.Sprintf("signer RSA key modulus %d bits exceeds maxRSAModulusBits (%d)", rsaPub.N.BitLen(), maxRSAModulusBits)
		return res
	}
	res.SignerCN = ee.Subject.CommonName
	sum := sha256.Sum256(ee.Raw)
	res.SignerFingerprint = hex.EncodeToString(sum[:])

	if !hasAlgorithmOID(sd.DigestAlgorithms, si.DigestAlgorithm.Algorithm) {
		res.Error = fmt.Sprintf("detached signature mismatch: signer digest OID %v absent from SignedData.digestAlgorithms", si.DigestAlgorithm.Algorithm)
		return res
	}

	if len(si.SignedAttrs.FullBytes) > 0 {
		if err := verifySignedAttributes(si, sd.EncapContentInfo.EContentType, content, digestCache, ee); err != nil {
			res.Error = fmt.Sprintf("detached signature mismatch: %v", err)
			return res
		}
		rawSet := wrapTagSet(si.SignedAttrs.Bytes)
		if sigErr := verifyCMSSignature(ee, si.SignatureAlgorithm, si.DigestAlgorithm.Algorithm, rawSet, si.Signature); sigErr != nil {
			if sortedSet, ok := sortSignedAttrsSET(si.SignedAttrs.Bytes); ok && !bytes.Equal(sortedSet, rawSet) {
				sigErr = verifyCMSSignature(ee, si.SignatureAlgorithm, si.DigestAlgorithm.Algorithm, sortedSet, si.Signature)
			}
			if sigErr != nil {
				res.Error = fmt.Sprintf("detached signature mismatch: %v", sigErr)
				return res
			}
		}
	} else {
		// RFC 5652 §5.3: signedAttrs may only be omitted when encapsulated contentType is id-data.
		if !sd.EncapContentInfo.EContentType.Equal(OIDCMSData) {
			res.Error = fmt.Sprintf("detached signature mismatch: signedAttrs required for contentType %v", sd.EncapContentInfo.EContentType)
			return res
		}
		if sigErr := verifyCMSSignature(ee, si.SignatureAlgorithm, si.DigestAlgorithm.Algorithm, content, si.Signature); sigErr != nil {
			res.Error = fmt.Sprintf("detached signature mismatch: %v", sigErr)
			return res
		}
	}

	if now.Before(ee.NotBefore) {
		res.Error = fmt.Sprintf("signer certificate is not valid until %s", ee.NotBefore.UTC().Format(time.RFC3339))
		return res
	}
	if now.After(ee.NotAfter) {
		res.Error = fmt.Sprintf("signer certificate expired at %s", ee.NotAfter.UTC().Format(time.RFC3339))
		return res
	}
	if ee.IsCA {
		res.Error = "CA certificate cannot sign CMS messages"
		return res
	}
	if ee.KeyUsage != 0 && (ee.KeyUsage&(x509.KeyUsageDigitalSignature|x509.KeyUsageContentCommitment)) == 0 {
		res.Error = "signer certificate lacks digitalSignature or contentCommitment KeyUsage"
		return res
	}
	res.Verified = true

	if len(partnerCerts) > 0 {
		trusted := false
		trustErr := ""
		for _, partnerCert := range partnerCerts {
			if partnerCert == nil {
				continue
			}
			if now.Before(partnerCert.NotBefore) {
				if trustErr == "" {
					trustErr = fmt.Sprintf("partner certificate is not valid until %s", partnerCert.NotBefore.UTC().Format(time.RFC3339))
				}
				continue
			}
			if now.After(partnerCert.NotAfter) {
				if trustErr == "" {
					trustErr = fmt.Sprintf("partner certificate expired at %s", partnerCert.NotAfter.UTC().Format(time.RFC3339))
				}
				continue
			}
			if !ee.Equal(partnerCert) {
				if !partnerCert.IsCA {
					if trustErr == "" {
						trustErr = "signer certificate does not match configured partner leaf certificate"
					}
					continue
				}
				roots := x509.NewCertPool()
				roots.AddCert(partnerCert)
				if _, chainErr := ee.Verify(x509.VerifyOptions{
					Roots:         roots,
					Intermediates: interPool,
					CurrentTime:   now,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
				}); chainErr != nil {
					if trustErr == "" {
						trustErr = fmt.Sprintf("signer certificate does not match configured partner certificate: %v", chainErr)
					}
					continue
				}
			}
			trusted = true
			break
		}
		if !trusted {
			res.Error = trustErr
			res.Verified = false
			return res
		}
		res.TrustedByPartner = true
	}
	return res
}

func verifyCMSSignature(ee *x509.Certificate, sigAlgID cmsAlgorithmIdentifier, digestOID asn1.ObjectIdentifier, signedBytes, signature []byte) error {
	if sigAlgID.Algorithm.Equal(oidRSAPSS) {
		return verifyRSAPSSSignature(ee, sigAlgID.Parameters, digestOID, signedBytes, signature)
	}
	sigAlg, err := x509SigAlgFromCMS(sigAlgID.Algorithm, digestOID)
	if err != nil {
		return err
	}
	return ee.CheckSignature(sigAlg, signedBytes, signature)
}

func verifyRSAPSSSignature(ee *x509.Certificate, paramsRaw asn1.RawValue, digestOID asn1.ObjectIdentifier, signedBytes, signature []byte) error {
	rsaPub, ok := ee.PublicKey.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("id-RSASSA-PSS requires RSA public key, got %T", ee.PublicKey)
	}
	pssHashOID := oidDigestSHA1
	mgfHashOID := oidDigestSHA1
	saltLen := 20
	trailerField := 1

	fb := paramsRaw.FullBytes
	if len(fb) > 0 && !bytes.Equal(fb, asn1.NullBytes) {
		var params cmsRSAPSSParams
		rest, err := asn1.Unmarshal(fb, &params)
		if err != nil || len(rest) != 0 {
			return errors.New("invalid RSASSA-PSS parameters")
		}
		if len(params.HashAlgorithm.Algorithm) > 0 {
			pssHashOID = params.HashAlgorithm.Algorithm
		}
		if len(params.MaskGenAlgorithm.Algorithm) > 0 {
			if !params.MaskGenAlgorithm.Algorithm.Equal(oidMGF1) {
				return fmt.Errorf("unsupported RSASSA-PSS MGF OID %v", params.MaskGenAlgorithm.Algorithm)
			}
			if len(params.MaskGenAlgorithm.Parameters.FullBytes) > 0 && !bytes.Equal(params.MaskGenAlgorithm.Parameters.FullBytes, asn1.NullBytes) {
				var mgfDigest cmsAlgorithmIdentifier
				mRest, mErr := asn1.Unmarshal(params.MaskGenAlgorithm.Parameters.FullBytes, &mgfDigest)
				if mErr != nil || len(mRest) != 0 {
					return errors.New("invalid RSASSA-PSS MGF1 parameters")
				}
				mgfHashOID = mgfDigest.Algorithm
			}
		}
		if len(params.SaltLength.FullBytes) > 0 {
			var sl int
			sRest, sErr := asn1.Unmarshal(params.SaltLength.Bytes, &sl)
			if sErr != nil || len(sRest) != 0 {
				return errors.New("invalid RSASSA-PSS saltLength")
			}
			saltLen = sl
		}
		if len(params.TrailerField.FullBytes) > 0 {
			var tf int
			tRest, tErr := asn1.Unmarshal(params.TrailerField.Bytes, &tf)
			if tErr != nil || len(tRest) != 0 {
				return errors.New("invalid RSASSA-PSS trailerField")
			}
			trailerField = tf
		}
	}
	if trailerField != 1 {
		return fmt.Errorf("invalid RSASSA-PSS trailerField %d (want 1)", trailerField)
	}
	if saltLen <= 0 {
		return fmt.Errorf("invalid RSASSA-PSS saltLength %d (must be > 0)", saltLen)
	}
	if !pssHashOID.Equal(digestOID) {
		return fmt.Errorf("RSASSA-PSS hashAlgorithm %v disagrees with SignerInfo digestAlgorithm %v", pssHashOID, digestOID)
	}
	if !mgfHashOID.Equal(pssHashOID) {
		return fmt.Errorf("RSASSA-PSS MGF1 hash %v disagrees with hashAlgorithm %v", mgfHashOID, pssHashOID)
	}
	hashFunc, ok := cryptoHashFromOID(pssHashOID)
	if !ok || hashFunc == crypto.SHA224 {
		return fmt.Errorf("unsupported RSASSA-PSS hash OID %v", pssHashOID)
	}
	h := hashFunc.New()
	_, _ = h.Write(signedBytes)
	digest := h.Sum(nil)
	return rsa.VerifyPSS(rsaPub, hashFunc, digest, signature, &rsa.PSSOptions{
		SaltLength: saltLen,
		Hash:       hashFunc,
	})
}

func verifySignedAttributes(si cmsSignerInfo, eContentType asn1.ObjectIdentifier, content []byte, digestCache map[crypto.Hash][]byte, ee *x509.Certificate) error {
	rem := si.SignedAttrs.Bytes
	ctCount := 0
	mdCount := 0
	stCount := 0
	var ctAttrOID asn1.ObjectIdentifier
	var expectedDigest []byte
	var signingTime *time.Time

	for len(rem) > 0 {
		var attr cmsAttribute
		next, err := asn1.Unmarshal(rem, &attr)
		if err != nil {
			return fmt.Errorf("malformed signed attribute: %w", err)
		}
		if len(next) >= len(rem) {
			return errors.New("signed attributes made no forward progress")
		}
		rem = next

		if attr.Values.Class != asn1.ClassUniversal || attr.Values.Tag != asn1.TagSet || !attr.Values.IsCompound {
			return fmt.Errorf("signed attribute %v values must be universal SET", attr.Type)
		}

		switch {
		case attr.Type.Equal(oidAttrContentType):
			ctCount++
			rest, err := asn1.Unmarshal(attr.Values.Bytes, &ctAttrOID)
			if err != nil || len(rest) != 0 {
				return fmt.Errorf("invalid content-type attribute")
			}
		case attr.Type.Equal(oidAttrMessageDigest):
			mdCount++
			rest, err := asn1.Unmarshal(attr.Values.Bytes, &expectedDigest)
			if err != nil || len(rest) != 0 {
				return fmt.Errorf("invalid message-digest attribute")
			}
		case attr.Type.Equal(oidAttrSigningTime):
			stCount++
			if stCount > 1 {
				return errors.New("signed attributes must contain at most one signing-time attribute")
			}
			var ts time.Time
			rest, err := asn1.Unmarshal(attr.Values.Bytes, &ts)
			if err != nil || len(rest) != 0 {
				return fmt.Errorf("invalid signing-time attribute")
			}
			tUTC := ts.UTC()
			signingTime = &tUTC
		}
	}

	if ctCount != 1 {
		return fmt.Errorf("signed attributes must contain exactly one content-type attribute (got %d)", ctCount)
	}
	if !ctAttrOID.Equal(eContentType) {
		return fmt.Errorf("signed content-type %v does not match encapsulated contentType %v", ctAttrOID, eContentType)
	}
	if mdCount != 1 {
		return fmt.Errorf("signed attributes must contain exactly one message-digest attribute (got %d)", mdCount)
	}

	hashFunc, ok := cryptoHashFromOID(si.DigestAlgorithm.Algorithm)
	if !ok {
		return fmt.Errorf("unsupported digest OID %v", si.DigestAlgorithm.Algorithm)
	}
	actualDigest, cached := digestCache[hashFunc]
	if !cached {
		h := hashFunc.New()
		_, _ = h.Write(content)
		actualDigest = h.Sum(nil)
		if digestCache != nil {
			digestCache[hashFunc] = actualDigest
		}
	}
	if len(expectedDigest) != len(actualDigest) || subtle.ConstantTimeCompare(expectedDigest, actualDigest) != 1 {
		return errors.New("signed message-digest attribute does not match content")
	}
	if signingTime != nil && (signingTime.Before(ee.NotBefore) || signingTime.After(ee.NotAfter)) {
		return fmt.Errorf("signing time %s is outside certificate validity %s..%s",
			signingTime.Format(time.RFC3339), ee.NotBefore.UTC().Format(time.RFC3339), ee.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func wrapTagSet(inner []byte) []byte {
	lenBytes := encodeDERLength(len(inner))
	out := make([]byte, 0, 1+len(lenBytes)+len(inner))
	out = append(out, 0x31)
	out = append(out, lenBytes...)
	out = append(out, inner...)
	return out
}

func sortSignedAttrsSET(attrsBytes []byte) ([]byte, bool) {
	var elems [][]byte
	rem := attrsBytes
	for len(rem) > 0 {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rem, &raw)
		if err != nil || len(next) >= len(rem) {
			return nil, false
		}
		elems = append(elems, raw.FullBytes)
		rem = next
	}
	if len(elems) <= 1 {
		return nil, false
	}
	sort.Slice(elems, func(i, j int) bool {
		return bytes.Compare(elems[i], elems[j]) < 0
	})
	var inner bytes.Buffer
	for _, e := range elems {
		inner.Write(e)
	}
	return wrapTagSet(inner.Bytes()), true
}

func x509SigAlgFromCMS(sigOID, digestOID asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	switch {
	case sigOID.Equal(oidSigSHA1WithRSA):
		if digestOID.Equal(oidDigestSHA1) {
			return x509.SHA1WithRSA, nil
		}
	case sigOID.Equal(oidSigSHA256WithRSA):
		if digestOID.Equal(oidDigestSHA256) {
			return x509.SHA256WithRSA, nil
		}
	case sigOID.Equal(oidSigSHA384WithRSA):
		if digestOID.Equal(oidDigestSHA384) {
			return x509.SHA384WithRSA, nil
		}
	case sigOID.Equal(oidSigSHA512WithRSA):
		if digestOID.Equal(oidDigestSHA512) {
			return x509.SHA512WithRSA, nil
		}
	case sigOID.Equal(oidRSAEncryption):
		switch {
		case digestOID.Equal(oidDigestSHA1):
			return x509.SHA1WithRSA, nil
		case digestOID.Equal(oidDigestSHA256):
			return x509.SHA256WithRSA, nil
		case digestOID.Equal(oidDigestSHA384):
			return x509.SHA384WithRSA, nil
		case digestOID.Equal(oidDigestSHA512):
			return x509.SHA512WithRSA, nil
		}
	case sigOID.Equal(oidRSAPSS):
		switch {
		case digestOID.Equal(oidDigestSHA256):
			return x509.SHA256WithRSAPSS, nil
		case digestOID.Equal(oidDigestSHA384):
			return x509.SHA384WithRSAPSS, nil
		case digestOID.Equal(oidDigestSHA512):
			return x509.SHA512WithRSAPSS, nil
		}
	case sigOID.Equal(oidSigECDSAWithSHA1):
		if digestOID.Equal(oidDigestSHA1) {
			return x509.ECDSAWithSHA1, nil
		}
	case sigOID.Equal(oidSigECDSAWithSHA256):
		if digestOID.Equal(oidDigestSHA256) {
			return x509.ECDSAWithSHA256, nil
		}
	case sigOID.Equal(oidSigECDSAWithSHA384):
		if digestOID.Equal(oidDigestSHA384) {
			return x509.ECDSAWithSHA384, nil
		}
	case sigOID.Equal(oidSigECDSAWithSHA512):
		if digestOID.Equal(oidDigestSHA512) {
			return x509.ECDSAWithSHA512, nil
		}
	case sigOID.Equal(oidPubKeyECDSA):
		switch {
		case digestOID.Equal(oidDigestSHA1):
			return x509.ECDSAWithSHA1, nil
		case digestOID.Equal(oidDigestSHA256):
			return x509.ECDSAWithSHA256, nil
		case digestOID.Equal(oidDigestSHA384):
			return x509.ECDSAWithSHA384, nil
		case digestOID.Equal(oidDigestSHA512):
			return x509.ECDSAWithSHA512, nil
		}
	}
	return 0, fmt.Errorf("unsupported or mismatched CMS signature/digest OIDs (%v, %v)", sigOID, digestOID)
}
