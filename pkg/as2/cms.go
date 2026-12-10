package as2

import (
	"crypto"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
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

	oidCMSEnvelopedData = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}
	oidRSAEncryption    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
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
	if len(der) < 4 || der[0] != 0x30 {
		return false
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return false
	}
	return len(p7.Signers) == 0 && len(p7.Certificates) == 0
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
	oid := env.Content.EncryptedContentInfo.ContentEncryptionAlgorithm.Algorithm
	switch {
	case oid.Equal(pkcs7.OIDEncryptionAlgorithmAES256CBC):
		return "aes256-cbc"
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

// DecryptCMS decrypts a PKCS#7 EnvelopedData DER payload with the station's cert and key.
func DecryptCMS(der []byte, cert *x509.Certificate, privKey crypto.PrivateKey) ([]byte, string, error) {
	if cert == nil || privKey == nil {
		return nil, "", errors.New("station certificate/key missing for decryption")
	}
	p7, err := pkcs7.Parse(der)
	if err != nil {
		return nil, "", fmt.Errorf("parse pkcs7 envelopedData: %w", err)
	}
	cipherName := peekCipherName(der)
	plain, err := p7.Decrypt(cert, privKey)
	if err != nil {
		return nil, cipherName, fmt.Errorf("decrypt pkcs7 (%s): %w", cipherName, err)
	}
	return plain, cipherName, nil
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

// VerifyDetachedCMS verifies a detached PKCS#7 signature against exact Part 1 bytes.
// If partnerCert is provided, it injects partnerCert for certless SignedData stacks and verifies
// that the signer matches partnerCert (or chains to it).
// If partnerCert is nil (e.g. loopback diagnostic mode), it verifies cryptographic self-consistency
// using the embedded certificate with TrustedByPartner=false.
func VerifyDetachedCMS(sigDER, part1Raw []byte, partnerCert *x509.Certificate) VerifyResult {
	p7, err := pkcs7.Parse(sigDER)
	if err != nil {
		return VerifyResult{Error: fmt.Sprintf("parse pkcs7 signature: %v", err)}
	}
	p7.Content = part1Raw
	return verifyParsedCMS(p7, partnerCert)
}

// VerifyOpaqueCMS parses and verifies an opaque application/pkcs7-mime (smime-type=signed-data)
// container, returning the encapsulated content bytes alongside VerifyResult.
func VerifyOpaqueCMS(sigDER []byte, partnerCert *x509.Certificate) ([]byte, VerifyResult) {
	p7, err := pkcs7.Parse(sigDER)
	if err != nil {
		return nil, VerifyResult{Error: fmt.Sprintf("parse opaque pkcs7 signedData: %v", err)}
	}
	res := verifyParsedCMS(p7, partnerCert)
	return p7.Content, res
}

func verifyParsedCMS(p7 *pkcs7.PKCS7, partnerCert *x509.Certificate) VerifyResult {
	res := VerifyResult{}
	if len(p7.Signers) > 0 {
		res.DigestAlgorithm = digestAlgFromOID(p7.Signers[0].DigestAlgorithm.Algorithm)
	}
	if partnerCert != nil && !containsCert(p7.Certificates, partnerCert) {
		p7.Certificates = append(p7.Certificates, partnerCert)
	}

	signer := p7.GetOnlySigner()
	if signer != nil {
		res.SignerCN = signer.Subject.CommonName
		sum := sha256.Sum256(signer.Raw)
		res.SignerFingerprint = hex.EncodeToString(sum[:])
	}

	now := time.Now().UTC()
	if err := p7.VerifyWithChainAtTime(nil, now); err != nil {
		res.Error = fmt.Sprintf("detached signature mismatch: %v", err)
		return res
	}
	if signer == nil {
		res.Error = "missing signer certificate"
		return res
	}
	if now.Before(signer.NotBefore) {
		res.Error = fmt.Sprintf("signer certificate is not valid until %s", signer.NotBefore.UTC().Format(time.RFC3339))
		return res
	}
	if now.After(signer.NotAfter) {
		res.Error = fmt.Sprintf("signer certificate expired at %s", signer.NotAfter.UTC().Format(time.RFC3339))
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
		pool := x509.NewCertPool()
		pool.AddCert(partnerCert)
		if err := p7.VerifyWithChainAtTime(pool, now); err != nil {
			if !signer.Equal(partnerCert) {
				res.Error = fmt.Sprintf("signer certificate does not match configured partner certificate: %v", err)
				res.Verified = false
				return res
			}
		}
		if signer.KeyUsage != 0 && (signer.KeyUsage&x509.KeyUsageDigitalSignature) == 0 {
			res.Warnings = append(res.Warnings, "partner certificate lacks digitalSignature KeyUsage")
		}
		res.TrustedByPartner = true
	}
	return res
}
