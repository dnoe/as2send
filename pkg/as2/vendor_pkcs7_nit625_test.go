package as2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/asn1"
	"errors"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
)

func TestNativeCMSSecurityStreamingBERCorruptPadAndDeepBER(t *testing.T) {
	station, err := certs.GenerateRSACertPair("native-cms-sec", 365)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Streaming BER indefinite-length compound 0xA0 0x80 via native DecryptCMS.
	inner := []byte("HELLO-NATIVE-STREAMING-BER-PAYLOAD!")
	derEnv, err := EncryptCMS(inner, station.Cert, CipherAES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	var ci cmsContentInfo
	_, _ = asn1.Unmarshal(derEnv, &ci)
	var env cmsEnvelopedDataFull
	_, _ = asn1.Unmarshal(ci.Content.Bytes, &env)
	ctBytes := env.EncryptedContentInfo.EncryptedContent.Bytes
	c1, _ := asn1.Marshal(ctBytes[:16])
	c2, _ := asn1.Marshal(ctBytes[16:])

	var a0 bytes.Buffer
	a0.Write([]byte{0xA0, 0x80})
	a0.Write(c1)
	a0.Write(c2)
	a0.Write([]byte{0x00, 0x00})

	recpSet, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: env.RecipientInfos[0].FullBytes})
	encCTOID, _ := asn1.Marshal(env.EncryptedContentInfo.ContentType)
	encAlgDER, _ := asn1.Marshal(env.EncryptedContentInfo.ContentEncryptionAlgorithm)
	verDER, _ := asn1.Marshal(0)
	ciOID, _ := asn1.Marshal(oidCMSEnvelopedData)

	var ber bytes.Buffer
	ber.Write([]byte{0x30, 0x80})
	ber.Write(ciOID)
	ber.Write([]byte{0xA0, 0x80, 0x30, 0x80})
	ber.Write(verDER)
	ber.Write(recpSet)
	ber.Write([]byte{0x30, 0x80})
	ber.Write(encCTOID)
	ber.Write(encAlgDER)
	ber.Write(a0.Bytes())
	ber.Write([]byte{0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})

	done := make(chan struct{})
	var decOut []byte
	var decErr error
	go func() {
		decOut, _, decErr = DecryptCMS(ber.Bytes(), station.Cert, station.Key)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DecryptCMS hung on streaming BER EnvelopedData")
	}
	if decErr != nil || !bytes.Equal(decOut, inner) {
		t.Fatalf("DecryptCMS streaming BER failed: err=%v out=%q", decErr, string(decOut))
	}

	// 2. Corrupt padding (0x00, 0x11, 0xff) via DecryptCMS must return error without panicking.
	for _, padByte := range []byte{0x00, 0x11, 0xff} {
		cek := make([]byte, 32)
		iv := make([]byte, 16)
		_, _ = rand.Read(cek)
		_, _ = rand.Read(iv)
		blk, _ := aes.NewCipher(cek)
		plain16 := bytes.Repeat([]byte{'B'}, 16)
		plain16[15] = padByte
		ct16 := make([]byte, 16)
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct16, plain16)
		encKey, _ := rsa.EncryptPKCS1v15(rand.Reader, &station.Key.PublicKey, cek)
		ivDER, _ := asn1.Marshal(iv)

		badEnv := cmsEnvelopedData{
			Version: 0,
			RecipientInfos: []cmsKeyTransRecipientInfo{{
				Version: 0,
				IssuerAndSerialNumber: cmsIssuerAndSerial{
					Issuer: asn1.RawValue{FullBytes: station.Cert.RawIssuer}, SerialNumber: station.Cert.SerialNumber,
				},
				KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
				EncryptedKey:           encKey,
			}},
			EncryptedContentInfo: cmsEncryptedContentInfo{
				ContentType:                OIDCMSData,
				ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
				EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: ct16},
			},
		}
		badEnvDER, _ := asn1.Marshal(badEnv)
		ciDER, _ := asn1.Marshal(cmsContentInfo{
			ContentType: oidCMSEnvelopedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: badEnvDER},
		})
		if _, _, err := DecryptCMS(ciDER, station.Cert, station.Key); err == nil {
			t.Fatalf("expected DecryptCMS error on corrupt pad 0x%02x", padByte)
		}
	}

	// 3. Deep BER rejected by berToDER / DecryptCMS; empty indefinite container converts without crash.
	var deep []byte
	for i := 0; i < 100; i++ {
		deep = append(deep, 0x30, 0x80)
	}
	deep = append(deep, 0x04, 0x00)
	for i := 0; i < 100; i++ {
		deep = append(deep, 0x00, 0x00)
	}
	if _, err := berToDER(deep); !errors.Is(err, ErrInvalidBER) {
		t.Fatalf("expected ErrInvalidBER depth error, got %v", err)
	}
	if _, _, err := DecryptCMS(deep, station.Cert, station.Key); err == nil {
		t.Fatal("expected DecryptCMS depth error")
	}
	if emptyDER, err := berToDER([]byte{0x30, 0x80, 0x00, 0x00}); err != nil || !bytes.Equal(emptyDER, []byte{0x30, 0x00}) {
		t.Fatalf("empty indefinite BER got %x err=%v", emptyDER, err)
	}
}
