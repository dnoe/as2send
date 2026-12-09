package as2

import (
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/smallstep/pkcs7"
)

type CipherAlg string

const (
	CipherAES256CBC CipherAlg = "aes256-cbc"
	CipherAES128CBC CipherAlg = "aes128-cbc"
	CipherDES       CipherAlg = "des-cbc"
)

var (
	// pkcs7.ContentEncryptionAlgorithm is a package-level global in smallstep/pkcs7;
	// encryptMu serializes updates + pkcs7.Encrypt calls to prevent data races.
	encryptMu sync.Mutex

	ErrSignatureVerification = errors.New("as2: PKCS#7 signature verification failed")
)

type VerifyResult struct {
	Verified          bool   `json:"verified"`
	TrustedByPartner  bool   `json:"trusted_by_partner"`
	SignerCN          string `json:"signer_cn,omitempty"`
	SignerFingerprint string `json:"signer_fingerprint,omitempty"`
	DigestAlgorithm   string `json:"digest_algorithm,omitempty"`
	Error             string `json:"error,omitempty"`
}

func ParseCipherAlg(s string) (CipherAlg, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "aes256", "aes-256", "aes256-cbc", "aes-256-cbc":
		return CipherAES256CBC, nil
	case "aes128", "aes-128", "aes128-cbc", "aes-128-cbc":
		return CipherAES128CBC, nil
	case "des", "des-cbc", "3des":
		return CipherDES, nil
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

	encryptMu.Lock()
	defer encryptMu.Unlock()

	prev := pkcs7.ContentEncryptionAlgorithm
	switch parsedAlg {
	case CipherAES256CBC:
		pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES256CBC
	case CipherAES128CBC:
		pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmAES128CBC
	case CipherDES:
		pkcs7.ContentEncryptionAlgorithm = pkcs7.EncryptionAlgorithmDESCBC
	}
	defer func() { pkcs7.ContentEncryptionAlgorithm = prev }()

	return pkcs7.Encrypt(plaintext, []*x509.Certificate{recipientCert})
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
	var env cmsEnvelopedPeek
	if _, err := asn1.Unmarshal(der, &env); err != nil {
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
	case "sha-1":
		sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA1)
	}
	if err := sd.AddSigner(cert, privKey, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, fmt.Errorf("add signer: %w", err)
	}
	sd.Detach()
	return sd.Finish()
}

// VerifyDetachedCMS verifies a detached PKCS#7 signature against exact Part 1 bytes.
// If partnerCert is provided, it verifies that the signer matches partnerCert (or chains to it).
// If partnerCert is nil (e.g. loopback diagnostic mode), it verifies cryptographic self-consistency
// using the embedded certificate.
func VerifyDetachedCMS(sigDER, part1Raw []byte, partnerCert *x509.Certificate) VerifyResult {
	p7, err := pkcs7.Parse(sigDER)
	if err != nil {
		return VerifyResult{Error: fmt.Sprintf("parse pkcs7 signature: %v", err)}
	}
	p7.Content = part1Raw

	res := VerifyResult{}
	if signer := p7.GetOnlySigner(); signer != nil {
		res.SignerCN = signer.Subject.CommonName
		sum := sha256.Sum256(signer.Raw)
		res.SignerFingerprint = hex.EncodeToString(sum[:])
	}

	if err := p7.Verify(); err != nil {
		res.Error = fmt.Sprintf("detached signature mismatch: %v", err)
		return res
	}
	res.Verified = true

	if partnerCert != nil {
		pool := x509.NewCertPool()
		pool.AddCert(partnerCert)
		if err := p7.VerifyWithChain(pool); err != nil {
			signer := p7.GetOnlySigner()
			if signer == nil || !signer.Equal(partnerCert) {
				res.Error = fmt.Sprintf("signer certificate does not match configured partner certificate: %v", err)
				res.Verified = false
				return res
			}
		}
		res.TrustedByPartner = true
	}
	return res
}
