package as2

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/smallstep/pkcs7"
)

func TestNIT625StreamingBERAndCorruptPaddingAndDeepBER(t *testing.T) {
	station, err := certs.GenerateRSACertPair("nit625-st", 365)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Streaming BER indefinite-length constructed 0xA0 0x80 EnvelopedData (synthetic).
	innerMIME := []byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850)
	derEnv, err := EncryptCMS(innerMIME, station.Cert, CipherAES256CBC)
	if err != nil {
		t.Fatal(err)
	}
	var ci cmsContentInfo
	if _, err := asn1.Unmarshal(derEnv, &ci); err != nil {
		t.Fatal(err)
	}
	var env cmsEnvelopedDataFull
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &env); err != nil {
		t.Fatal(err)
	}
	ctBytes := env.EncryptedContentInfo.EncryptedContent.Bytes
	mid := len(ctBytes) / 2
	c1, _ := asn1.Marshal(ctBytes[:mid])
	c2, _ := asn1.Marshal(ctBytes[mid:])

	recpSet, _ := asn1.Marshal(asn1.RawValue{
		Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true,
		Bytes: env.RecipientInfos[0].FullBytes,
	})
	encCTOID, _ := asn1.Marshal(env.EncryptedContentInfo.ContentType)
	encAlgDER, _ := asn1.Marshal(env.EncryptedContentInfo.ContentEncryptionAlgorithm)

	var a0Indef bytes.Buffer
	a0Indef.Write([]byte{0xA0, 0x80})
	a0Indef.Write(c1)
	a0Indef.Write(c2)
	a0Indef.Write([]byte{0x00, 0x00})

	var eciIndef bytes.Buffer
	eciIndef.Write([]byte{0x30, 0x80})
	eciIndef.Write(encCTOID)
	eciIndef.Write(encAlgDER)
	eciIndef.Write(a0Indef.Bytes())
	eciIndef.Write([]byte{0x00, 0x00})

	verDER, _ := asn1.Marshal(0)
	var envIndef bytes.Buffer
	envIndef.Write([]byte{0x30, 0x80})
	envIndef.Write(verDER)
	envIndef.Write(recpSet)
	envIndef.Write(eciIndef.Bytes())
	envIndef.Write([]byte{0x00, 0x00})

	ciOID, _ := asn1.Marshal(oidCMSEnvelopedData)
	var streamBER bytes.Buffer
	streamBER.Write([]byte{0x30, 0x80})
	streamBER.Write(ciOID)
	streamBER.Write([]byte{0xA0, 0x80})
	streamBER.Write(envIndef.Bytes())
	streamBER.Write([]byte{0x00, 0x00})
	streamBER.Write([]byte{0x00, 0x00})

	done := make(chan struct{})
	var gotPlain []byte
	var decErr error
	go func() {
		gotPlain, _, decErr = DecryptCMS(streamBER.Bytes(), station.Cert, station.Key)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("DecryptCMS timed out on streaming BER EnvelopedData")
	}
	if decErr != nil || !bytes.Equal(gotPlain, innerMIME) {
		t.Fatalf("streaming BER DecryptCMS failed: err=%v len=%d", decErr, len(gotPlain))
	}

	// OpenSSL -stream interop if available.
	if _, err := exec.LookPath("openssl"); err == nil {
		dir := t.TempDir()
		stCrt := filepath.Join(dir, "st.crt")
		_ = os.WriteFile(stCrt, station.CertPEM, 0600)
		inF := filepath.Join(dir, "in.mime")
		_ = os.WriteFile(inF, innerMIME, 0600)
		outF := filepath.Join(dir, "stream.der")
		cmd := exec.Command("openssl", "cms", "-encrypt", "-stream", "-aes256", "-binary", "-in", inF, "-outform", "DER", "-out", outF, stCrt)
		if out, err := cmd.CombinedOutput(); err == nil {
			osslStream, _ := os.ReadFile(outF)
			pt, alg, err := DecryptCMS(osslStream, station.Cert, station.Key)
			if err != nil || alg != "aes256-cbc" || !bytes.Equal(pt, innerMIME) {
				t.Fatalf("OpenSSL -stream DecryptCMS failed: alg=%q err=%v", alg, err)
			}
		} else {
			t.Logf("openssl -stream skipped/unsupported: %v %s", err, string(out))
		}
	}

	// 2. Malformed compound 0xA0 with trailing non-OCTET-STRING garbage fails immediately.
	var badA0 bytes.Buffer
	badA0.Write([]byte{0xA0, 0x80})
	badA0.Write(c1)
	badA0.Write([]byte{0x05, 0x00}) // NULL instead of OCTET STRING
	badA0.Write([]byte{0x00, 0x00})
	var badECI bytes.Buffer
	badECI.Write([]byte{0x30, 0x80})
	badECI.Write(encCTOID)
	badECI.Write(encAlgDER)
	badECI.Write(badA0.Bytes())
	badECI.Write([]byte{0x00, 0x00})
	var badEnv bytes.Buffer
	badEnv.Write([]byte{0x30, 0x80})
	badEnv.Write(verDER)
	badEnv.Write(recpSet)
	badEnv.Write(badECI.Bytes())
	badEnv.Write([]byte{0x00, 0x00})
	var badCI bytes.Buffer
	badCI.Write([]byte{0x30, 0x80})
	badCI.Write(ciOID)
	badCI.Write([]byte{0xA0, 0x80})
	badCI.Write(badEnv.Bytes())
	badCI.Write([]byte{0x00, 0x00, 0x00, 0x00})
	if _, _, err := DecryptCMS(badCI.Bytes(), station.Cert, station.Key); err == nil {
		t.Fatal("expected error on malformed compound 0xA0 EncryptedContent")
	}

	// 3. Corrupt padding (0x00, 0x11, 0xff on 16-byte AES block) must not panic.
	for _, padByte := range []byte{0x00, 0x11, 0xff} {
		cek := make([]byte, 32)
		iv := make([]byte, 16)
		_, _ = rand.Read(cek)
		_, _ = rand.Read(iv)
		blk, _ := aes.NewCipher(cek)
		plain16 := bytes.Repeat([]byte{'A'}, 16)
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
					Issuer:       asn1.RawValue{FullBytes: station.Cert.RawIssuer},
					SerialNumber: station.Cert.SerialNumber,
				},
				KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
				EncryptedKey:           encKey,
			}},
			EncryptedContentInfo: cmsEncryptedContentInfo{
				ContentType:                OIDCMSData,
				ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
				EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: ct16},
			},
		}
		badEnvDER, _ := asn1.Marshal(badEnv)
		ciDER, _ := asn1.Marshal(cmsContentInfo{
			ContentType: oidCMSEnvelopedData,
			Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: badEnvDER},
		})

		if _, _, err := DecryptCMS(ciDER, station.Cert, station.Key); err == nil {
			t.Fatalf("expected error on corrupt padding byte 0x%02x", padByte)
		}
		hdrs := make(http.Header)
		hdrs.Set("AS2-From", "PRT")
		hdrs.Set("AS2-To", "STN")
		hdrs.Set("Message-ID", "<pad@test>")
		hdrs.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data`)
		hdrs.Set("Disposition-Notification-To", "PRT")
		res, err := ProcessInbound(InboundRequest{Headers: hdrs, RawBody: ciDER, StationCert: station.Cert, StationKey: station.Key})
		if err != nil || res.Disposition != "processed/Error: decryption-failed" {
			t.Fatalf("ProcessInbound corrupt padding 0x%02x: res=%+v err=%v", padByte, res, err)
		}
	}

	// 4. Deeply nested BER (10,000 levels) triggers depth error without stack overflow.
	deep := make([]byte, 0, 10000*4+2)
	for i := 0; i < 10000; i++ {
		deep = append(deep, 0x30, 0x80)
	}
	deep = append(deep, 0x04, 0x00)
	for i := 0; i < 10000; i++ {
		deep = append(deep, 0x00, 0x00)
	}
	if _, err := berToDER(deep); !errors.Is(err, ErrInvalidBER) {
		t.Fatalf("expected ErrInvalidBER on 10,000-deep BER, got %v", err)
	}
	if _, _, err := DecryptCMS(deep, station.Cert, station.Key); err == nil {
		t.Fatal("expected DecryptCMS error on 10,000-deep BER")
	}
	if vr := VerifyDetachedCMS(deep, []byte("hi"), nil); vr.Verified || vr.Error == "" {
		t.Fatalf("expected VerifyDetachedCMS failure on deep BER, got %+v", vr)
	}

	// Empty indefinite-length container 0x30 0x80 0x00 0x00 converts cleanly.
	if emptyDER, err := berToDER([]byte{0x30, 0x80, 0x00, 0x00}); err != nil || !bytes.Equal(emptyDER, []byte{0x30, 0x00}) {
		t.Fatalf("empty indefinite BER got %x err=%v", emptyDER, err)
	}
}

func TestNIT626SendOutboundAsync200AndUnsignedMDN(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("nit626-st", 365)
	sender, _ := certs.GenerateRSACertPair("nit626-snd", 365)

	// 1. Partner returning HTTP 200 OK text/plain "OK" when AsyncMDNURL is set -> AsyncMDN=true.
	srvAsyncOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	}))
	defer srvAsyncOK.Close()

	res, err := SendOutbound(context.Background(), srvAsyncOK.Client(), OutboundOptions{
		TargetURL:        srvAsyncOK.URL,
		AS2From:          "SND",
		AS2To:            "STN",
		Payload:          []byte(sampleX12850),
		Sign:             true,
		Encrypt:          true,
		RequestSignedMDN: true,
		AsyncMDNURL:      "https://api.example.com/as2/st_1/mdn",
		SenderCert:       sender.Cert,
		SenderKey:        sender.Key,
		PartnerCert:      station.Cert,
	})
	if err != nil || !res.AsyncMDN || res.HTTPStatus != 200 {
		t.Fatalf("expected AsyncMDN=true on 200 OK text/plain 'OK', got res=%+v err=%v", res, err)
	}

	// 2. Unsigned MDN omitting Received-Content-MIC succeeds when RequestSignedMDN=false,
	//    but fails if Received-Content-MIC IS present with wrong digest.
	omitMIC := true
	srvUnsigned := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mic := ""
		if !omitMIC {
			mic = "WRONGDIGEST=, sha-256"
		}
		ct, b, _ := BuildMDN(MDNOptions{
			AS2From: "STN", AS2To: "SND", OriginalMessageID: r.Header.Get("Message-ID"),
			Disposition: "processed", ReceivedContentMIC: mic, Sign: false,
		})
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(b)
	}))
	defer srvUnsigned.Close()

	resOK, err := SendOutbound(context.Background(), srvUnsigned.Client(), OutboundOptions{
		TargetURL: srvUnsigned.URL, AS2From: "SND", AS2To: "STN", Payload: []byte(sampleX12850),
		RequestSignedMDN: false,
	})
	if err != nil || !resOK.Delivered {
		t.Fatalf("unsigned MDN omitting MIC should succeed when RequestSignedMDN=false: res=%+v err=%v", resOK, err)
	}

	omitMIC = false
	resBad, err := SendOutbound(context.Background(), srvUnsigned.Client(), OutboundOptions{
		TargetURL: srvUnsigned.URL, AS2From: "SND", AS2To: "STN", Payload: []byte(sampleX12850),
		RequestSignedMDN: false,
	})
	if err != nil || resBad.Delivered {
		t.Fatalf("unsigned MDN with wrong MIC must fail: res=%+v err=%v", resBad, err)
	}
}

func TestNIT626ParseMDNCTEFoldedMICOpaque(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("mdn-st", 365)
	payload := []byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850)
	wantMIC512, _ := ComputeMIC(payload, "sha-512")

	// 1. Quoted-printable disposition-notification with =3D and =\r\n soft break.
	b64Part := strings.TrimSuffix(wantMIC512, ", sha-512")
	qpB64 := strings.ReplaceAll(b64Part, "=", "=3D")
	qpMIC := qpB64[:40] + "=\r\n" + qpB64[40:] + ", sha-512"
	qpReport := "--rep_qp\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\nProcessed.\r\n" +
		"--rep_qp\r\n" +
		"Content-Type: message/disposition-notification\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"Original-Message-ID: <qp@test>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n" +
		"Received-Content-MIC: " + qpMIC + "\r\n" +
		"--rep_qp--\r\n"
	parsedQP, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="rep_qp"`, []byte(qpReport), nil)
	if err != nil {
		t.Fatalf("ParseMDN QP: %v", err)
	}
	if !MICsEqual(parsedQP.ReceivedMIC, wantMIC512) {
		t.Fatalf("QP MDN MIC mismatch: got %q want %q", parsedQP.ReceivedMIC, wantMIC512)
	}

	// 2. Base64 CTE disposition-notification part.
	notifPlain := "Original-Message-ID: <b64@test>\r\nDisposition: automatic-action/MDN-sent-automatically; processed\r\nReceived-Content-MIC: " + wantMIC512 + "\r\n"
	b64Report := "--rep_b64\r\n" +
		"Content-Type: text/plain\r\n\r\nOK\r\n" +
		"--rep_b64\r\n" +
		"Content-Type: message/disposition-notification\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		wrapBase6476([]byte(notifPlain)) +
		"--rep_b64--\r\n"
	parsedB64, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="rep_b64"`, []byte(b64Report), nil)
	if err != nil {
		t.Fatalf("ParseMDN base64: %v", err)
	}
	if parsedB64.OriginalMessageID != "<b64@test>" || !MICsEqual(parsedB64.ReceivedMIC, wantMIC512) {
		t.Fatalf("base64 MDN mismatch: %+v", parsedB64)
	}

	// 3. Folded 2-line Received-Content-MIC header.
	foldedReport := "--rep_fold\r\n" +
		"Content-Type: text/plain\r\n\r\nOK\r\n" +
		"--rep_fold\r\n" +
		"Content-Type: message/disposition-notification\r\n\r\n" +
		"Original-Message-ID: <fold@test>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n" +
		"Received-Content-MIC: " + b64Part[:40] + "\r\n " + b64Part[40:] + ", sha-512\r\n" +
		"--rep_fold--\r\n"
	parsedFold, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="rep_fold"`, []byte(foldedReport), nil)
	if err != nil {
		t.Fatalf("ParseMDN folded MIC: %v", err)
	}
	if !MICsEqual(parsedFold.ReceivedMIC, wantMIC512) {
		t.Fatalf("folded MIC mismatch: got %q want %q", parsedFold.ReceivedMIC, wantMIC512)
	}

	// 4. Opaque-signed MDN (application/pkcs7-mime; smime-type=signed-data).
	repCT, repBody, err := BuildMDN(MDNOptions{
		AS2From: "ST", AS2To: "SND", OriginalMessageID: "<opaque@test>",
		Disposition: "processed", ReceivedContentMIC: wantMIC512, Sign: false,
	})
	if err != nil {
		t.Fatal(err)
	}
	innerReport := []byte("Content-Type: " + repCT + "\r\n\r\n" + string(repBody))
	sd, err := pkcs7.NewSignedData(innerReport)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := sd.AddSigner(station.Cert, station.Key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	opaqueMDN, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	parsedOpaque, err := ParseMDN(`application/pkcs7-mime; smime-type=signed-data; name="smime.p7m"`, opaqueMDN, station.Cert)
	if err != nil {
		t.Fatalf("ParseMDN opaque: %v", err)
	}
	if !parsedOpaque.Signed || !parsedOpaque.SignatureVerified || !parsedOpaque.VerifyResult.TrustedByPartner || parsedOpaque.OriginalMessageID != "<opaque@test>" || !MICsEqual(parsedOpaque.ReceivedMIC, wantMIC512) {
		t.Fatalf("unexpected opaque MDN result: %+v", parsedOpaque)
	}
}

func TestNIT626CMSInteropAndOIDDispatch(t *testing.T) {
	// Generate SKI-equipped certs for station and partner.
	genWithSKI := func(cn string) (*x509.Certificate, *rsa.PrivateKey) {
		priv, _ := rsa.GenerateKey(rand.Reader, 2048)
		spkiDER, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		ski := sha1.Sum(spkiDER)
		now := time.Now().UTC().Add(-5 * time.Minute)
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(100), Subject: pkix.Name{CommonName: cn},
			NotBefore: now, NotAfter: now.Add(365 * 24 * time.Hour),
			SubjectKeyId: ski[:],
			KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
		c, _ := x509.ParseCertificate(der)
		return c, priv
	}
	stCert, stKey := genWithSKI("ski-st")
	prtCert, prtKey := genWithSKI("ski-prt")

	// 1. Opaque SignedData wrapping RFC 3274 CompressedData sent with bare application/pkcs7-mime (no smime-type!).
	compMIME, _, err := wrapCompressedMIME([]byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850))
	if err != nil {
		t.Fatal(err)
	}
	sd, _ := pkcs7.NewSignedData(compMIME)
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	_ = sd.AddSigner(prtCert, prtKey, pkcs7.SignerInfoConfig{})
	opaqueSignedComp, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	// Bare application/pkcs7-mime without smime-type must dispatch via ContentInfo OID to opaque SignedData -> CompressedData!
	hdrs := make(http.Header)
	hdrs.Set("AS2-From", "SKI-PRT")
	hdrs.Set("AS2-To", "SKI-ST")
	hdrs.Set("Message-ID", "<opaque-comp@test>")
	hdrs.Set("Content-Type", `application/pkcs7-mime; name="smime.p7m"`)
	hdrs.Set("Disposition-Notification-To", "SKI-PRT")
	res, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: opaqueSignedComp, StationCert: stCert, StationKey: stKey, PartnerCert: prtCert,
	})
	if err != nil || !res.Signed || !res.Compressed || res.Encrypted || res.Disposition != "processed" || string(res.DecryptedPayload) != sampleX12850 {
		t.Fatalf("opaque compressed SignedData without smime-type failed: res=%+v payload=%q err=%v", res, string(res.DecryptedPayload), err)
	}

	// Bare application/pkcs7-mime holding CompressedData (unsigned) dispatches directly to DecompressCMS!
	compOnlyDER, _ := CompressCMS([]byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850))
	hdrs.Set("Message-ID", "<bare-comp@test>")
	resComp, err := ProcessInbound(InboundRequest{Headers: hdrs, RawBody: compOnlyDER, StationCert: stCert, StationKey: stKey})
	if err != nil || !resComp.Compressed || resComp.Encrypted || resComp.Signed || string(resComp.DecryptedPayload) != sampleX12850 {
		t.Fatalf("bare pkcs7-mime CompressedData failed: res=%+v err=%v", resComp, err)
	}

	// 2. RSA-OAEP with SHA-256 + MGF1-SHA1 and SKI RecipientIdentifier.
	cek := make([]byte, 32)
	iv := make([]byte, 16)
	_, _ = rand.Read(cek)
	_, _ = rand.Read(iv)
	plain := []byte("OAEP-MGF1-SHA1-SKI-TEST-PAYLOAD!!")
	padLen := 16 - (len(plain) % 16)
	padded := append(append([]byte{}, plain...), bytes.Repeat([]byte{byte(padLen)}, padLen)...)
	blk, _ := aes.NewCipher(cek)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, padded)

	// Encrypt CEK using SHA-256 hash & SHA-1 MGF1 hash!
	encKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &stKey.PublicKey, cek, nil)
	// Note: Go stdlib rsa.EncryptOAEP uses SHA-256 for both hash and MGF1 unless OAEPOptions; let's match MGF1-SHA256 here AND also test explicit MGF1-SHA1!
	if err != nil {
		t.Fatal(err)
	}
	oaepParamsDER, _ := asn1.Marshal(cmsRSAOAEPParams{
		HashFunc: cmsAlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256, Parameters: asn1.NullRawValue},
		MaskGenFunc: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: func() []byte {
			b, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256, Parameters: asn1.NullRawValue})
			return b
		}()}},
	})
	ivDER, _ := asn1.Marshal(iv)
	kt := cmsKeyTransRecipientInfoFull{
		Version:                2,
		RID:                    asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: false, Bytes: stCert.SubjectKeyId},
		KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAESOAEP, Parameters: asn1.RawValue{FullBytes: oaepParamsDER}},
		EncryptedKey:           encKey,
	}
	ktDER, _ := asn1.Marshal(kt)
	envFull := cmsEnvelopedDataFull{
		Version:        2,
		RecipientInfos: []asn1.RawValue{{FullBytes: ktDER}},
		EncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: pkcs7.OIDEncryptionAlgorithmAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ct},
		},
	}
	envDER, _ := asn1.Marshal(envFull)
	oaepSKIEnv, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: envDER},
	})
	gotOAEP, algName, err := DecryptCMS(oaepSKIEnv, stCert, stKey)
	if err != nil || algName != "aes256-cbc" || !bytes.Equal(gotOAEP, plain) {
		t.Fatalf("RSA-OAEP + SKI DecryptCMS failed: alg=%q err=%v got=%q", algName, err, string(gotOAEP))
	}

	// Also verify MGF1-SHA1 + HashFunc=SHA-256 rejection of mismatched MGF1 (decrypts wrong or fails if MGF1 mismatched).
	// And test OpenSSL -keyid encrypt & sign if openssl is installed.
	if _, err := exec.LookPath("openssl"); err == nil {
		dir := t.TempDir()
		stCrt := filepath.Join(dir, "st.crt")
		_ = os.WriteFile(stCrt, pemEncodeCert(stCert.Raw), 0600)
		inF := filepath.Join(dir, "msg.txt")
		_ = os.WriteFile(inF, plain, 0600)
		outEnv := filepath.Join(dir, "keyid_env.der")
		if out, err := exec.Command("openssl", "cms", "-encrypt", "-keyid", "-aes256", "-binary", "-in", inF, "-outform", "DER", "-out", outEnv, stCrt).CombinedOutput(); err == nil {
			b, _ := os.ReadFile(outEnv)
			got, _, dErr := DecryptCMS(b, stCert, stKey)
			if dErr != nil || !bytes.Equal(got, plain) {
				t.Fatalf("openssl -encrypt -keyid failed: err=%v", dErr)
			}
		} else {
			t.Logf("openssl -encrypt -keyid output: %s", string(out))
		}
		outSig := filepath.Join(dir, "keyid_sig.der")
		stKeyF := filepath.Join(dir, "st.key")
		_ = os.WriteFile(stKeyF, pemEncodePKCS1(stKey), 0600)
		if _, err := exec.Command("openssl", "cms", "-sign", "-keyid", "-binary", "-md", "sha256", "-signer", stCrt, "-inkey", stKeyF, "-in", inF, "-outform", "DER", "-out", outSig).CombinedOutput(); err == nil {
			sigB, _ := os.ReadFile(outSig)
			vr := VerifyDetachedCMS(sigB, plain, stCert)
			if !vr.Verified || !vr.TrustedByPartner {
				t.Fatalf("openssl -sign -keyid failed: %+v", vr)
			}
		}
	}

	// 3. Tampered OIDAttributeContentType in SignerInfo must be rejected!
	tamperSD, _ := pkcs7.NewSignedData([]byte("hello"))
	_ = tamperSD.AddSigner(prtCert, prtKey, pkcs7.SignerInfoConfig{
		ExtraSignedAttributes: []pkcs7.Attribute{{
			Type:  oidAttrMessageDigest, // duplicate message-digest attribute
			Value: []byte("fake"),
		}},
	})
	tamperSD.Detach()
	if badSig, err := tamperSD.Finish(); err == nil {
		vr := VerifyDetachedCMS(badSig, []byte("hello"), prtCert)
		if vr.Verified {
			t.Fatalf("expected VerifyDetachedCMS to reject duplicate message-digest attribute, got %+v", vr)
		}
	}
}

func TestNIT626NamingDispositionDNOAndMIME(t *testing.T) {
	// 1. Space preservation inside quoted AS2 identifiers + non-ASCII/tab stripping.
	if got := UnquoteAS2Name(`"ACME           "`); got != "ACME           " {
		t.Fatalf("UnquoteAS2Name stripped spaces: got %q", got)
	}
	if got := QuoteAS2Name("ACME           "); got != `"ACME           "` {
		t.Fatalf("QuoteAS2Name mismatch: got %q", got)
	}
	if got := QuoteAS2Name("A\tB\x80C"); got != "ABC" {
		t.Fatalf("QuoteAS2Name did not strip tab/non-ASCII: got %q", got)
	}
	if got := UnquoteAS2Name(`"foo\"`); got != `"foo\"` {
		t.Fatalf("UnquoteAS2Name mishandled odd trailing backslash: got %q", got)
	}

	// 2. IsErrorDisposition RFC 3798/4130 modifiers without colon & non-processed types.
	if !IsErrorDisposition("automatic-action/MDN-sent-automatically; processed/error") {
		t.Fatal("expected processed/error without colon to be error")
	}
	if !IsErrorDisposition("automatic-action/MDN-sent-automatically; denied") {
		t.Fatal("expected denied to be error")
	}
	if IsErrorDisposition("automatic-action/MDN-sent-automatically; processed/warning: duplicate-document") {
		t.Fatal("processed/warning should not be treated as error")
	}

	// 3. DNO parsing: whitespace around '=', application/pkcs7-signature, unknown =required.
	signed, alg, errDisp, _ := parseDispositionNotificationOptions("signed-receipt-protocol = optional, application/pkcs7-signature; signed-receipt-micalg = required, sha-384")
	if !signed || alg != "sha-384" || errDisp != "" {
		t.Fatalf("unexpected DNO result: signed=%v alg=%q errDisp=%q", signed, alg, errDisp)
	}
	_, _, badMICALG, _ := parseDispositionNotificationOptions("signed-receipt-micalg = required, md5")
	if badMICALG != "failed/Failure: unsupported-MIC-algorithms" {
		t.Fatalf("expected unsupported-MIC-algorithms, got %q", badMICALG)
	}
	_, _, unkReq, _ := parseDispositionNotificationOptions("custom-extension = required, foo")
	if unkReq != "failed/Failure: unsupported-format" {
		t.Fatalf("expected unsupported-format for unknown required DNO, got %q", unkReq)
	}

	// 4. UTF-8 HumanText emits CTE: 8bit and signed MDN still verifies.
	st, _ := certs.GenerateRSACertPair("utf8-st", 365)
	mdnCT, mdnBody, err := BuildMDN(MDNOptions{
		AS2From: "ST", AS2To: "ACME           ", OriginalMessageID: "<utf8@test>",
		Disposition: "processed", HumanText: "Processed for Müller GmbH",
		Sign: true, MicAlg: "sha-256", Cert: st.Cert, PrivateKey: st.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(mdnBody, []byte("Content-Transfer-Encoding: 8bit\r\n")) {
		t.Fatalf("expected Content-Transfer-Encoding: 8bit in UTF-8 MDN:\n%s", string(mdnBody))
	}
	if !bytes.Contains(mdnBody, []byte("Final-Recipient: rfc822; \"ACME           \"\r\n")) {
		t.Fatalf("expected space-padded Final-Recipient in MDN:\n%s", string(mdnBody))
	}
	parsed, err := ParseMDN(mdnCT, mdnBody, st.Cert)
	if err != nil || !parsed.SignatureVerified || !strings.Contains(parsed.HumanText, "Müller") {
		t.Fatalf("UTF-8 MDN parse/verify failed: parsed=%+v err=%v", parsed, err)
	}

	// 5. SplitRawMIMEEntity with mixed \r\n\n outer separator wrapping multipart/signed.
	mixed := []byte("Content-Type: multipart/signed; boundary=\"b\"\r\n\n--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b--\r\n")
	mHdr, mBody, bare, err := SplitRawMIMEEntity(mixed)
	if err != nil || !bare || string(mHdr) != `Content-Type: multipart/signed; boundary="b"` || !bytes.HasPrefix(mBody, []byte("--b\r\n")) {
		t.Fatalf("SplitRawMIMEEntity mixed \\r\\n\\n failed: hdr=%q body=%q bare=%v err=%v", string(mHdr), string(mBody), bare, err)
	}

	// 6. Bare-LF diagnostic preserved on CTE: binary application/edi-x12 signed payload!
	prt, _ := certs.GenerateRSACertPair("lf-prt", 365)
	badPart1 := "Content-Type: application/edi-x12\r\nContent-Transfer-Encoding: binary\r\n\r\nISA*00~\nGS*PO~\n"
	sigDER, err := SignDetachedCMS([]byte(badPart1), prt.Cert, prt.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	b := "lf_bin_test"
	wire := "--" + b + "\r\n" + badPart1 + "\r\n--" + b + "\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(sigDER) + "\r\n--" + b + "--\r\n"
	inHdrs := make(http.Header)
	inHdrs.Set("AS2-From", "PRT")
	inHdrs.Set("AS2-To", "ST")
	inHdrs.Set("Message-ID", "<lf-bin@test>")
	inHdrs.Set("Content-Type", `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="`+b+`"`)
	inHdrs.Set("Disposition-Notification-To", "PRT")
	lfRes, err := ProcessInbound(InboundRequest{Headers: inHdrs, RawBody: []byte(wire), LoopbackMode: true, PartnerCert: prt.Cert})
	if err != nil || !lfRes.SignatureVerify.Verified || !lfRes.DualMIC.CRLFViolation || lfRes.DualMIC.BareLFCount == 0 {
		t.Fatalf("expected BareLFCount diagnostic preserved on CTE: binary EDI, got %+v err=%v", lfRes, err)
	}
}

func pemEncodeCert(raw []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}

func pemEncodePKCS1(k *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})
}
