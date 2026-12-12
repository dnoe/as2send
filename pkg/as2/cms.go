package as2

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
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
	"sync"
	"time"

	"github.com/smallstep/pkcs7"
)

type CipherAlg string

const (
	CipherAES256CBC CipherAlg = "aes256-cbc"
	CipherAES128CBC CipherAlg = "aes128-cbc"
	Cipher3DES      CipherAlg = "3des-cbc"
)

var (
	// pkcs7.ContentEncryptionAlgorithm is a package-level global in smallstep/pkcs7;
	// encryptMu serializes updates + pkcs7.Encrypt calls to prevent data races.
	encryptMu sync.Mutex

	ErrSignatureVerification = errors.New("as2: PKCS#7 signature verification failed")

	oidCMSSignedData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidCMSEnvelopedData    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidRSAEncryption       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidRSAESOAEP           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 7}
	oidMGF1                = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidPSpecified          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 9}
	oidRSAPSS              = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidSigSHA1WithRSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}
	oidSigSHA256WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSigSHA384WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	oidSigSHA512WithRSA    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	oidPubKeyECDSA         = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSigECDSAWithSHA1    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidSigECDSAWithSHA256  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidSigECDSAWithSHA384  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	oidSigECDSAWithSHA512  = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
	oidDigestSHA224        = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 4}
	oidAES192CBC           = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 22}
	oidAttrContentType     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidAttrMessageDigest   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidAttrSigningTime     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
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
	default:
		return "", fmt.Errorf("unsupported cipher algorithm %q", s)
	}
}

// EncryptCMS encrypts plaintext into a PKCS#7 EnvelopedData DER blob for recipientCert.
func EncryptCMS(plaintext []byte, recipientCert *x509.Certificate, alg CipherAlg) ([]byte, error) {
	if recipientCert == nil {
		return nil, errors.New("recipient certificate is nil")
	}
	parsedAlg, err := ParseCipherAlg(string(alg))
	if err != nil {
		return nil, err
	}
	if parsedAlg == Cipher3DES {
		return encrypt3DESCBC(plaintext, recipientCert)
	}

	encryptMu.Lock()
	defer encryptMu.Unlock()

	prev := pkcs7.ContentEncryptionAlgorithm
	switch parsedAlg {
	case CipherAES256CBC:
		pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	case CipherAES128CBC:
		pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES128CBC
	}
	defer func() { pkcs7.ContentEncryptionAlgorithm = prev }()

	return pkcs7.Encrypt(plaintext, []*x509.Certificate{recipientCert})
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

func encrypt3DESCBC(plaintext []byte, recipientCert *x509.Certificate) ([]byte, error) {
	rsaPub, ok := recipientCert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("3des-cbc encryption requires RSA recipient certificate")
	}

	cek := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, err
	}
	blk, err := des.NewTripleDESCipher(cek)
	if err != nil {
		return nil, err
	}
	iv := make([]byte, des.BlockSize)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return nil, err
	}

	padLen := des.BlockSize - (len(plaintext) % des.BlockSize)
	padded := make([]byte, len(plaintext)+padLen)
	copy(padded, plaintext)
	for i := len(plaintext); i < len(padded); i++ {
		padded[i] = byte(padLen)
	}
	ciphertext := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ciphertext, padded)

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
				Algorithm:  pkcs7.OIDEncryptionAlgorithmDESEDE3CBC,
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
		return nil, fmt.Errorf("marshal 3DES envelopedData: %w", err)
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

// IsEnvelopedCMS returns true if der looks like a PKCS#7 EnvelopedData ContentInfo.
func IsEnvelopedCMS(der []byte) bool {
	oid, ok := PeekCMSContentTypeOID(der)
	return ok && oid.Equal(oidCMSEnvelopedData)
}

func isSignedCMS(der []byte) bool {
	oid, ok := PeekCMSContentTypeOID(der)
	return ok && oid.Equal(oidCMSSignedData)
}

func cipherNameFromOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmAES256CBC):
		return "aes256-cbc"
	case oid.Equal(oidAES192CBC):
		return "aes192-cbc"
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmAES128CBC):
		return "aes128-cbc"
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmDESEDE3CBC):
		return "3des-cbc"
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmDESCBC):
		return "des-cbc"
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmAES256GCM):
		return "aes256-gcm"
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmAES128GCM):
		return "aes128-gcm"
	default:
		return oid.String()
	}
}

func peekCipherName(der []byte) string {
	norm := der
	if conv, err := berToDER(der); err == nil {
		norm = conv
	}
	var env cmsEnvelopedPeek
	if _, err := asn1.Unmarshal(norm, &env); err != nil {
		return "unknown"
	}
	return cipherNameFromOID(env.Content.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm)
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

// DecryptCMS decrypts a PKCS#7/CMS EnvelopedData DER/BER payload with the station's cert and key.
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
	if _, err := asn1.Unmarshal(norm, &ci); err != nil {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: %w", err)
	}
	if !ci.ContentType.Equal(oidCMSEnvelopedData) {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: unexpected ContentType %v", ci.ContentType)
	}

	var env cmsEnvelopedDataFull
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &env); err != nil {
		return nil, "", fmt.Errorf("parse envelopedData: %w", err)
	}

	cipherOID := env.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm
	cipherName := cipherNameFromOID(cipherOID)

	recp, found := selectKeyTransRecipient(env.RecipientInfos, cert)
	if !found {
		return nil, cipherName, errors.New("no enveloped recipient for provided certificate")
	}

	decOpts, err := decryptOptsForKeyAlg(recp.KeyEncryptionAlgorithm)
	if err != nil {
		return nil, cipherName, err
	}
	cek, err := decrypter.Decrypt(rand.Reader, recp.EncryptedKey, decOpts)
	if err != nil {
		return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
	}

	ciphertext, err := extractEncryptedContentBytes(env.EncryptedContentInfo.EncryptedContent)
	if err != nil {
		return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
	}

	plain, err := decryptCMSSymmetric(cipherOID, env.EncryptedContentInfo.ContentEncryptionAlgorithm.Parameters, cek, ciphertext)
	if err != nil {
		return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
	}
	return plain, cipherName, nil
}

func selectKeyTransRecipient(rawRecipients []asn1.RawValue, cert *x509.Certificate) (cmsKeyTransRecipientInfoFull, bool) {
	for _, raw := range rawRecipients {
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence {
			continue
		}
		var kt cmsKeyTransRecipientInfoFull
		if _, err := asn1.Unmarshal(raw.FullBytes, &kt); err != nil {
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

func decryptOptsForKeyAlg(alg cmsAlgorithmIdentifier) (crypto.DecrypterOpts, error) {
	switch {
	case alg.Algorithm.Equal(oidRSAEncryption):
		return &rsa.PKCS1v15DecryptOptions{}, nil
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
					if _, err := asn1.Unmarshal(params.MaskGenFunc.Parameters.FullBytes, &mgfDigest); err != nil {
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
					if _, err := asn1.Unmarshal(params.PSourceFunc.Parameters.FullBytes, &label); err != nil {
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
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA1):
		return crypto.SHA1, true
	case oid.Equal(oidDigestSHA224):
		return crypto.SHA224, true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA256):
		return crypto.SHA256, true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA384):
		return crypto.SHA384, true
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA512):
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

func decryptCMSSymmetric(alg asn1.ObjectIdentifier, params asn1.RawValue, key, ciphertext []byte) ([]byte, error) {
	var block cipher.Block
	var err error
	isGCM := false

	switch {
	case alg.Equal(pkcs7.OIDEncryptionAlgorithmDESCBC):
		block, err = des.NewCipher(key)
	case alg.Equal(pkcs7.OIDEncryptionAlgorithmDESEDE3CBC):
		block, err = des.NewTripleDESCipher(key)
	case alg.Equal(pkcs7.OIDEncryptionAlgorithmAES128CBC),
		alg.Equal(oidAES192CBC),
		alg.Equal(pkcs7.OIDEncryptionAlgorithmAES256CBC):
		block, err = aes.NewCipher(key)
	case alg.Equal(pkcs7.OIDEncryptionAlgorithmAES128GCM),
		alg.Equal(pkcs7.OIDEncryptionAlgorithmAES256GCM):
		block, err = aes.NewCipher(key)
		isGCM = true
	default:
		return nil, fmt.Errorf("unsupported content encryption algorithm %v", alg)
	}
	if err != nil {
		return nil, err
	}

	if isGCM {
		var gcmParams cmsGCMParameters
		if _, err := asn1.Unmarshal(params.FullBytes, &gcmParams); err != nil {
			return nil, fmt.Errorf("invalid AES-GCM parameters: %w", err)
		}
		tagLen := gcmParams.ICVLen
		if tagLen == 0 {
			tagLen = 12
		}
		gcm, err := cipher.NewGCMWithTagSize(block, tagLen)
		if err != nil {
			return nil, err
		}
		if len(gcmParams.Nonce) != gcm.NonceSize() {
			return nil, errors.New("invalid AES-GCM nonce length")
		}
		return gcm.Open(nil, gcmParams.Nonce, ciphertext, nil)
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
	if padLen < 1 || padLen > blockLen || padLen > len(data) {
		return nil, errors.New("pkcs7: invalid padding")
	}
	var bad byte
	start := len(data) - padLen
	for i := start; i < len(data); i++ {
		bad |= data[i] ^ byte(padLen)
	}
	if subtle.ConstantTimeByteEq(bad, 0) != 1 {
		return nil, errors.New("pkcs7: invalid padding")
	}
	return data[:start], nil
}

// SignDetachedCMS creates a detached PKCS#7 SignedData DER signature over exact raw Part 1 bytes.
func SignDetachedCMS(part1Raw []byte, cert *x509.Certificate, privKey crypto.PrivateKey, hashAlg string) ([]byte, error) {
	if cert == nil || privKey == nil {
		return nil, errors.New("signing certificate/key missing")
	}
	canonHash, err := NormalizeMICAlg(hashAlg)
	if err != nil {
		return nil, err
	}
	sd, err := pkcs7.NewSignedData(part1Raw)
	if err != nil {
		return nil, fmt.Errorf("new signedData: %w", err)
	}
	switch canonHash {
	case "sha-256":
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	case "sha-384":
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA384)
	case "sha-512":
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA512)
	case "sha-1":
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA1)
	}
	if err := sd.AddSigner(cert, privKey, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, fmt.Errorf("add signer: %w", err)
	}
	sd.Detach()
	return sd.Finish()
}

func digestAlgFromOID(oid asn1.ObjectIdentifier) string {
	switch {
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA256):
		return "sha-256"
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA384):
		return "sha-384"
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA512):
		return "sha-512"
	case oid.Equal(pkcs7.OIDDigestAlgorithmSHA1):
		return "sha-1"
	default:
		return ""
	}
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

// VerifyDetachedCMS verifies a detached PKCS#7 signature against exact Part 1 bytes.
// If partnerCert is provided, it injects partnerCert for certless SignedData stacks and verifies
// that the signer matches partnerCert (or chains to it).
// If partnerCert is nil (e.g. loopback diagnostic mode), it verifies cryptographic self-consistency
// using the embedded certificate with TrustedByPartner=false.
func VerifyDetachedCMS(sigDER, part1Raw []byte, partnerCert *x509.Certificate) VerifyResult {
	_, res := verifyCMS(sigDER, part1Raw, false, partnerCert)
	return res
}

// VerifyOpaqueCMS parses and verifies an opaque application/pkcs7-mime (smime-type=signed-data)
// container, returning the encapsulated content bytes alongside VerifyResult.
func VerifyOpaqueCMS(sigDER []byte, partnerCert *x509.Certificate) ([]byte, VerifyResult) {
	return verifyCMS(sigDER, nil, true, partnerCert)
}

func verifyCMS(sigDER, detachedContent []byte, opaque bool, partnerCert *x509.Certificate) ([]byte, VerifyResult) {
	norm, err := berToDER(sigDER)
	if err != nil {
		kind := "detached"
		if opaque {
			kind = "opaque"
		}
		return nil, VerifyResult{Error: fmt.Sprintf("parse %s pkcs7 signedData: %v", kind, err)}
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(norm, &ci); err != nil {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %v", err)}
	}
	if !ci.ContentType.Equal(oidCMSSignedData) {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: unexpected ContentType %v", ci.ContentType)}
	}
	var sd cmsSignedData
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sd); err != nil {
		return nil, VerifyResult{Error: fmt.Sprintf("parse pkcs7 signedData: %v", err)}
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
	}

	certs := parseEmbeddedCMSCerts(sd.Certificates.Bytes)
	if partnerCert != nil && !containsCert(certs, partnerCert) {
		certs = append(certs, partnerCert)
	}
	if len(sd.SignerInfos) == 0 {
		return content, VerifyResult{Error: "signedData contains no signerInfos"}
	}

	now := time.Now().UTC()
	var fallbackRes *VerifyResult

	for _, si := range sd.SignerInfos {
		cand := verifySingleSignerInfo(si, &sd, certs, content, partnerCert, now)
		if partnerCert != nil {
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

func parseEmbeddedCMSCerts(raw []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	rem := raw
	for len(rem) > 0 {
		var elem asn1.RawValue
		next, err := asn1.Unmarshal(rem, &elem)
		if err != nil || len(next) >= len(rem) {
			break
		}
		if elem.Class == asn1.ClassUniversal && elem.Tag == asn1.TagSequence {
			if c, err := x509.ParseCertificate(elem.FullBytes); err == nil {
				certs = append(certs, c)
			}
		}
		rem = next
	}
	return certs
}

func verifySingleSignerInfo(si cmsSignerInfo, sd *cmsSignedData, certs []*x509.Certificate, content []byte, partnerCert *x509.Certificate, now time.Time) VerifyResult {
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
	res.SignerCN = ee.Subject.CommonName
	sum := sha256.Sum256(ee.Raw)
	res.SignerFingerprint = hex.EncodeToString(sum[:])

	sigAlg, err := x509SigAlgFromCMS(si.SignatureAlgorithm.Algorithm, si.DigestAlgorithm.Algorithm)
	if err != nil {
		res.Error = fmt.Sprintf("detached signature mismatch: %v", err)
		return res
	}

	if len(si.SignedAttrs.FullBytes) > 0 {
		if err := verifySignedAttributes(si, sd.EncapContentInfo.EContentType, content, ee); err != nil {
			res.Error = fmt.Sprintf("detached signature mismatch: %v", err)
			return res
		}
		rawSet := wrapTagSet(si.SignedAttrs.Bytes)
		if sigErr := ee.CheckSignature(sigAlg, rawSet, si.Signature); sigErr != nil {
			if sortedSet, ok := sortSignedAttrsSET(si.SignedAttrs.Bytes); ok && !bytes.Equal(sortedSet, rawSet) {
				sigErr = ee.CheckSignature(sigAlg, sortedSet, si.Signature)
			}
			if sigErr != nil {
				res.Error = fmt.Sprintf("detached signature mismatch: %v", sigErr)
				return res
			}
		}
	} else {
		if sigErr := ee.CheckSignature(sigAlg, content, si.Signature); sigErr != nil {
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
	res.Verified = true

	if partnerCert != nil {
		if now.Before(partnerCert.NotBefore) {
			res.Error = fmt.Sprintf("partner certificate is not valid until %s", partnerCert.NotBefore.UTC().Format(time.RFC3339))
			res.Verified = false
			return res
		}
		if now.After(partnerCert.NotAfter) {
			res.Error = fmt.Sprintf("partner certificate expired at %s", partnerCert.NotAfter.UTC().Format(time.RFC3339))
			res.Verified = false
			return res
		}
		if !ee.Equal(partnerCert) {
			roots := x509.NewCertPool()
			roots.AddCert(partnerCert)
			inter := x509.NewCertPool()
			for _, c := range certs {
				if c != nil && !c.Equal(ee) && !c.Equal(partnerCert) {
					inter.AddCert(c)
				}
			}
			if _, chainErr := ee.Verify(x509.VerifyOptions{
				Roots:         roots,
				Intermediates: inter,
				CurrentTime:   now,
				KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			}); chainErr != nil {
				res.Error = fmt.Sprintf("signer certificate does not match configured partner certificate: %v", chainErr)
				res.Verified = false
				return res
			}
		}
		if ee.KeyUsage != 0 && (ee.KeyUsage&x509.KeyUsageDigitalSignature) == 0 {
			res.Warnings = append(res.Warnings, "partner certificate lacks digitalSignature KeyUsage")
		}
		res.TrustedByPartner = true
	}
	return res
}

func verifySignedAttributes(si cmsSignerInfo, eContentType asn1.ObjectIdentifier, content []byte, ee *x509.Certificate) error {
	rem := si.SignedAttrs.Bytes
	ctCount := 0
	mdCount := 0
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

		switch {
		case attr.Type.Equal(oidAttrContentType):
			ctCount++
			if _, err := asn1.Unmarshal(attr.Values.Bytes, &ctAttrOID); err != nil {
				return fmt.Errorf("invalid content-type attribute: %w", err)
			}
		case attr.Type.Equal(oidAttrMessageDigest):
			mdCount++
			if _, err := asn1.Unmarshal(attr.Values.Bytes, &expectedDigest); err != nil {
				return fmt.Errorf("invalid message-digest attribute: %w", err)
			}
		case attr.Type.Equal(oidAttrSigningTime):
			var ts time.Time
			if _, err := asn1.Unmarshal(attr.Values.Bytes, &ts); err == nil {
				tUTC := ts.UTC()
				signingTime = &tUTC
			}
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
	h := hashFunc.New()
	_, _ = h.Write(content)
	actualDigest := h.Sum(nil)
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
		return x509.SHA1WithRSA, nil
	case sigOID.Equal(oidSigSHA256WithRSA):
		return x509.SHA256WithRSA, nil
	case sigOID.Equal(oidSigSHA384WithRSA):
		return x509.SHA384WithRSA, nil
	case sigOID.Equal(oidSigSHA512WithRSA):
		return x509.SHA512WithRSA, nil
	case sigOID.Equal(oidRSAEncryption):
		switch {
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA1):
			return x509.SHA1WithRSA, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA256):
			return x509.SHA256WithRSA, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA384):
			return x509.SHA384WithRSA, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA512):
			return x509.SHA512WithRSA, nil
		}
	case sigOID.Equal(oidRSAPSS):
		switch {
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA256):
			return x509.SHA256WithRSAPSS, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA384):
			return x509.SHA384WithRSAPSS, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA512):
			return x509.SHA512WithRSAPSS, nil
		}
	case sigOID.Equal(oidSigECDSAWithSHA1):
		return x509.ECDSAWithSHA1, nil
	case sigOID.Equal(oidSigECDSAWithSHA256):
		return x509.ECDSAWithSHA256, nil
	case sigOID.Equal(oidSigECDSAWithSHA384):
		return x509.ECDSAWithSHA384, nil
	case sigOID.Equal(oidSigECDSAWithSHA512):
		return x509.ECDSAWithSHA512, nil
	case sigOID.Equal(oidPubKeyECDSA):
		switch {
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA1):
			return x509.ECDSAWithSHA1, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA256):
			return x509.ECDSAWithSHA256, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA384):
			return x509.ECDSAWithSHA384, nil
		case digestOID.Equal(pkcs7.OIDDigestAlgorithmSHA512):
			return x509.ECDSAWithSHA512, nil
		}
	}
	return 0, fmt.Errorf("unsupported CMS signature/digest OIDs (%v, %v)", sigOID, digestOID)
}
