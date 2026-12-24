package as2

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/as2send/internal/certs"
)

func TestNIT754DecryptionKeyLengthAndOracleHardening(t *testing.T) {
	station, err := certs.GenerateRSACertPair("nit754-st", 365)
	if err != nil {
		t.Fatal(err)
	}

	// 1. decryptOptsForKeyAlg passes exact SessionKeyLen for RSA PKCS#1 v1.5.
	for _, tc := range []struct {
		oid     asn1.ObjectIdentifier
		wantLen int
	}{
		{oidEncryptionDESCBC, 8},
		{oidEncryptionAES128CBC, 16},
		{oidAES192CBC, 24},
		{oidEncryptionDESEDE3CBC, 24},
		{oidEncryptionAES256CBC, 32},
		{oidEncryptionAES128GCM, 16},
		{oidEncryptionAES256GCM, 32},
	} {
		expLen, err := expectedKeyLenForCipherOID(tc.oid)
		if err != nil || expLen != tc.wantLen {
			t.Fatalf("expectedKeyLenForCipherOID(%v) = (%d, %v), want %d", tc.oid, expLen, err, tc.wantLen)
		}
		opts, err := decryptOptsForKeyAlg(cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption}, expLen)
		if err != nil {
			t.Fatal(err)
		}
		pk1, ok := opts.(*rsa.PKCS1v15DecryptOptions)
		if !ok || pk1.SessionKeyLen != tc.wantLen {
			t.Fatalf("decryptOptsForKeyAlg(%v) SessionKeyLen=%+v, want %d", tc.oid, opts, tc.wantLen)
		}
	}

	// 2. Key-length downgrade attack: 16-byte CEK inside aes256-cbc EnvelopedData must fail closed.
	cek16 := make([]byte, 16)
	iv16 := make([]byte, 16)
	_, _ = rand.Read(cek16)
	_, _ = rand.Read(iv16)
	blk, _ := aes.NewCipher(cek16)
	padded := append([]byte("SECRET-DOWNGRADE"), bytes.Repeat([]byte{16}, 16)...)
	ct := make([]byte, len(padded))
	cipher.NewCBCEncrypter(blk, iv16).CryptBlocks(ct, padded)
	encKey16, _ := rsa.EncryptPKCS1v15(rand.Reader, &station.Key.PublicKey, cek16)
	ivDER, _ := asn1.Marshal(iv16)

	downgradeEnv := cmsEnvelopedData{
		Version: 0,
		RecipientInfos: []cmsKeyTransRecipientInfo{{
			Version: 0,
			IssuerAndSerialNumber: cmsIssuerAndSerial{
				Issuer:       asn1.RawValue{FullBytes: station.Cert.RawIssuer},
				SerialNumber: station.Cert.SerialNumber,
			},
			KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
			EncryptedKey:           encKey16,
		}},
		EncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256CBC, Parameters: asn1.RawValue{FullBytes: ivDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: ct},
		},
	}
	downgradeEnvDER, _ := asn1.Marshal(downgradeEnv)
	ciDowngrade, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: downgradeEnvDER},
	})
	if _, _, err := DecryptCMS(ciDowngrade, station.Cert, station.Key); err == nil {
		t.Fatal("expected AES-128 key inside AES-256-CBC EnvelopedData to be rejected")
	}

	// Same key-length downgrade inside AuthEnvelopedData aes256-gcm must fail closed.
	gcm16, _ := cipher.NewGCMWithTagSize(blk, 16)
	nonce := make([]byte, gcm16.NonceSize())
	_, _ = rand.Read(nonce)
	sealed := gcm16.Seal(nil, nonce, []byte("GCM-DOWNGRADE"), nil)
	gcmParamsDER, _ := asn1.Marshal(cmsGCMParameters{Nonce: nonce, ICVLen: 16})
	ktDER, _ := asn1.Marshal(cmsKeyTransRecipientInfoFull{
		Version: 0,
		RID: func() asn1.RawValue {
			b, _ := asn1.Marshal(cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: station.Cert.RawIssuer}, SerialNumber: station.Cert.SerialNumber})
			return asn1.RawValue{FullBytes: b}
		}(),
		KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
		EncryptedKey:           encKey16,
	})
	authDowngradeDER, _ := asn1.Marshal(cmsAuthEnvelopedData{
		Version:        0,
		RecipientInfos: []asn1.RawValue{{FullBytes: ktDER}},
		AuthEncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256GCM, Parameters: asn1.RawValue{FullBytes: gcmParamsDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sealed[:len(sealed)-16]},
		},
		MAC: sealed[len(sealed)-16:],
	})
	ciAuthDowngrade, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: authDowngradeDER},
	})
	if _, _, err := DecryptCMS(ciAuthDowngrade, station.Cert, station.Key); err == nil {
		t.Fatal("expected AES-128 key inside AES-256-GCM AuthEnvelopedData to be rejected")
	}

	// 3. When RequireSigned=true (non-loopback), valid PKCS#7 padding with unsigned inner MIME and invalid PKCS#7 padding
	//    both collapse to uniform 'processed/Error: decryption-failed'.
	badMIMEEnv, _ := EncryptCMS([]byte("not-mime-no-blank-line"), station.Cert, CipherAES256CBC)
	hdrs := make(http.Header)
	hdrs.Set("AS2-From", "PRT")
	hdrs.Set("AS2-To", "STN")
	hdrs.Set("Message-ID", "<oracle-test@example>")
	hdrs.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data`)
	hdrs.Set("Disposition-Notification-To", "PRT")
	resOracle, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: badMIMEEnv, StationCert: station.Cert, StationKey: station.Key, RequireSigned: true,
	})
	if err != nil || resOracle.Disposition != "processed/Error: decryption-failed" {
		t.Fatalf("expected uniform decryption-failed for RequireSigned encrypted unsigned inner, got %+v err=%v", resOracle, err)
	}

	// 4. LoopbackMode wire MDN must NOT leak internal Go crypto error text.
	resLB, err := ProcessInbound(InboundRequest{
		Headers: hdrs, RawBody: []byte("not-asn1"), StationCert: station.Cert, StationKey: station.Key, LoopbackMode: true,
	})
	if err != nil || resLB.Disposition != "processed/Error: decryption-failed" {
		t.Fatalf("unexpected loopback failure result: %+v err=%v", resLB, err)
	}
	if strings.Contains(string(resLB.MDNBody), "parse pkcs7") || strings.Contains(string(resLB.MDNBody), "malformed") {
		t.Fatalf("LoopbackMode wire MDN leaked internal crypto error: %s", string(resLB.MDNBody))
	}
}

func TestNIT755SignerInfoAlgConfusionPSSAndSignedAttrs(t *testing.T) {
	prt, err := certs.GenerateRSACertPair("nit755-rsa", 365)
	if err != nil {
		t.Fatal(err)
	}
	part1 := []byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850)

	// 1. Algorithm confusion: digestAlgorithm=SHA-256 with combined sha1WithRSAEncryption must fail.
	validSig, err := SignDetachedCMS(part1, prt.Cert, prt.Key, "sha-256")
	if err != nil {
		t.Fatal(err)
	}
	var ci cmsContentInfo
	_, _ = asn1.Unmarshal(validSig, &ci)
	var sd cmsSignedData
	_, _ = asn1.Unmarshal(ci.Content.Bytes, &sd)

	confusedSD := sd
	confusedSD.SignerInfos = append([]cmsSignerInfo(nil), sd.SignerInfos...)
	confusedSD.SignerInfos[0].SignatureAlgorithm.Algorithm = oidSigSHA1WithRSA
	// Resign attributes using SHA-1 while leaving DigestAlgorithm = SHA-256
	h1 := sha1.Sum(wrapTagSet(confusedSD.SignerInfos[0].SignedAttrs.Bytes))
	confusedSig, _ := rsa.SignPKCS1v15(rand.Reader, prt.Key, crypto.SHA1, h1[:])
	confusedSD.SignerInfos[0].Signature = confusedSig
	confusedSDDER, _ := asn1.Marshal(confusedSD)
	confusedCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: confusedSDDER},
	})
	if vr := VerifyDetachedCMS(confusedCI, part1, prt.Cert); vr.Verified {
		t.Fatalf("expected digest/sig OID confusion to be rejected, got %+v", vr)
	}

	// 2. SignerInfo.DigestAlgorithm absent from SignedData.DigestAlgorithms must fail.
	missingAlgSD := sd
	missingAlgSD.DigestAlgorithms = []cmsAlgorithmIdentifier{{Algorithm: oidDigestSHA512, Parameters: asn1.NullRawValue}}
	missingAlgSDDER, _ := asn1.Marshal(missingAlgSD)
	missingAlgCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: missingAlgSDDER},
	})
	if vr := VerifyDetachedCMS(missingAlgCI, part1, prt.Cert); vr.Verified {
		t.Fatalf("expected digestAlgorithm absent from DigestAlgorithms to fail")
	}

	// 3. Duplicate signing-time attribute bypass must fail.
	now := time.Now().UTC()
	outOfWindowST, _ := asn1.Marshal(prt.Cert.NotBefore.Add(-48 * time.Hour))
	inWindowST, _ := asn1.Marshal(now)
	if dupST, err := signCMS(part1, prt.Cert, prt.Key, "sha-256", true,
		cmsAttribute{Type: oidAttrSigningTime, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: outOfWindowST}},
		cmsAttribute{Type: oidAttrSigningTime, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: inWindowST}},
	); err == nil {
		if vr := VerifyDetachedCMS(dupST, part1, prt.Cert); vr.Verified {
			t.Fatalf("expected duplicate signing-time attribute to be rejected")
		}
	}

	// 4. Multi-valued SET inside message-digest attribute must fail.
	mdSum := sha256.Sum256(part1)
	md1, _ := asn1.Marshal(mdSum[:])
	md2, _ := asn1.Marshal([]byte("trailing-junk"))
	multiMD := append(md1, md2...)
	multiSD := sd
	multiSD.SignerInfos = []cmsSignerInfo{sd.SignerInfos[0]}
	ctDER, _ := asn1.Marshal(OIDCMSData)
	attrs := []cmsAttribute{
		{Type: oidAttrContentType, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctDER}},
		{Type: oidAttrMessageDigest, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: multiMD}},
	}
	var ab bytes.Buffer
	for _, a := range attrs {
		b, _ := asn1.Marshal(a)
		ab.Write(b)
	}
	multiSD.SignerInfos[0].SignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: ab.Bytes()}
	hMulti := sha256.Sum256(wrapTagSet(ab.Bytes()))
	multiSD.SignerInfos[0].Signature, _ = rsa.SignPKCS1v15(rand.Reader, prt.Key, crypto.SHA256, hMulti[:])
	multiSDDER, _ := asn1.Marshal(multiSD)
	multiCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: multiSDDER},
	})
	if vr := VerifyDetachedCMS(multiCI, part1, prt.Cert); vr.Verified {
		t.Fatalf("expected multi-valued message-digest SET to be rejected")
	}

	// 5. RSASSA-PSS with non-default saltLength=20 and mismatched trailerField!=1.
	salt20DER, _ := asn1.Marshal(20)
	mgfParam, _ := asn1.Marshal(cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue})
	pssParamsDER, err := asn1.Marshal(cmsRSAPSSParams{
		HashAlgorithm:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
		MaskGenAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfParam}},
		SaltLength:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: salt20DER},
	})
	if err != nil {
		t.Fatal(err)
	}
	pssSD := sd
	pssSD.SignerInfos = []cmsSignerInfo{sd.SignerInfos[0]}
	pssSD.SignerInfos[0].SignatureAlgorithm = cmsAlgorithmIdentifier{Algorithm: oidRSAPSS, Parameters: asn1.RawValue{FullBytes: pssParamsDER}}
	hPSS := sha256.Sum256(wrapTagSet(pssSD.SignerInfos[0].SignedAttrs.Bytes))
	pssSD.SignerInfos[0].Signature, err = rsa.SignPSS(rand.Reader, prt.Key, crypto.SHA256, hPSS[:], &rsa.PSSOptions{SaltLength: 20, Hash: crypto.SHA256})
	if err != nil {
		t.Fatal(err)
	}
	pssSDDER, _ := asn1.Marshal(pssSD)
	pssCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: pssSDDER},
	})
	if vr := VerifyDetachedCMS(pssCI, part1, prt.Cert); !vr.Verified || !vr.TrustedByPartner {
		t.Fatalf("expected valid RFC 4056 RSASSA-PSS saltLength=20 to verify, got %+v", vr)
	}

	badTrailerDER, _ := asn1.Marshal(2)
	badPSSParams, err := asn1.Marshal(cmsRSAPSSParams{
		HashAlgorithm:    cmsAlgorithmIdentifier{Algorithm: oidDigestSHA256, Parameters: asn1.NullRawValue},
		MaskGenAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidMGF1, Parameters: asn1.RawValue{FullBytes: mgfParam}},
		SaltLength:       asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, IsCompound: true, Bytes: salt20DER},
		TrailerField:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 3, IsCompound: true, Bytes: badTrailerDER},
	})
	if err != nil {
		t.Fatal(err)
	}
	pssSD.SignerInfos[0].SignatureAlgorithm.Parameters = asn1.RawValue{FullBytes: badPSSParams}
	badPSSDER, _ := asn1.Marshal(pssSD)
	badPSSCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: badPSSDER},
	})
	if vr := VerifyDetachedCMS(badPSSCI, part1, prt.Cert); vr.Verified {
		t.Fatalf("expected invalid trailerField=2 to be rejected")
	}

	// 6. ECDSA SignDetachedCMS + VerifyDetachedCMS round-trip.
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecTpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "nit755-ecdsa"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	ecCertDER, _ := x509.CreateCertificate(rand.Reader, ecTpl, ecTpl, &ecKey.PublicKey, ecKey)
	ecCert, _ := x509.ParseCertificate(ecCertDER)
	ecSig, err := SignDetachedCMS(part1, ecCert, ecKey, "sha-256")
	if err != nil {
		t.Fatalf("SignDetachedCMS ECDSA: %v", err)
	}
	if vr := VerifyDetachedCMS(ecSig, part1, ecCert); !vr.Verified || !vr.TrustedByPartner || vr.DigestAlgorithm != "sha-256" {
		t.Fatalf("VerifyDetachedCMS ECDSA failed: %+v", vr)
	}
}

func TestNIT756FoldedHeaderSmugglingAndDuplicateMDN(t *testing.T) {
	// 1. Folded continuation on Reporting-UA must NOT smuggle Disposition or Received-Content-MIC.
	rawHdr := []byte("Reporting-UA: EvilUA\r\n  Disposition: automatic-action/MDN-sent-automatically; processed\r\n\tReceived-Content-MIC: fake=, sha-256\r\n")
	if got := ExtractRawHeader(rawHdr, "Disposition"); got != "" {
		t.Fatalf("folded non-target line smuggled Disposition=%q", got)
	}
	if got := ExtractRawHeader(rawHdr, "Received-Content-MIC"); got != "" {
		t.Fatalf("folded non-target line smuggled Received-Content-MIC=%q", got)
	}

	// 2. Header folded immediately after ':' unfolds without leading space.
	mdnFoldedCT := "--b_fold\r\n" +
		"Content-Type: text/plain\r\n\r\nOK\r\n" +
		"--b_fold\r\n" +
		"Content-Type:\r\n message/disposition-notification\r\n\r\n" +
		"Original-Message-ID: <f@test>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n" +
		"--b_fold--\r\n"
	parsed, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="b_fold"`, []byte(mdnFoldedCT), nil)
	if err != nil || parsed.OriginalMessageID != "<f@test>" || parsed.Disposition != "automatic-action/MDN-sent-automatically; processed" {
		t.Fatalf("ParseMDN folded Content-Type failed: parsed=%+v err=%v", parsed, err)
	}

	// 3. Duplicate Disposition in MDN must be rejected.
	dupMDN := "--b_dup\r\n" +
		"Content-Type: text/plain\r\n\r\nOK\r\n" +
		"--b_dup\r\n" +
		"Content-Type: message/disposition-notification\r\n\r\n" +
		"Original-Message-ID: <d@test>\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; failed/Failure: error\r\n" +
		"Disposition: automatic-action/MDN-sent-automatically; processed\r\n" +
		"--b_dup--\r\n"
	if _, err := ParseMDN(`multipart/report; report-type=disposition-notification; boundary="b_dup"`, []byte(dupMDN), nil); err == nil {
		t.Fatal("expected duplicate Disposition headers in MDN to fail closed")
	}
}

func TestNIT757AuthEnvelopedDataGCMAndFailClosedPKCS7(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("nit757-st", 365)
	partner, _ := certs.GenerateRSACertPair("nit757-prt", 365)

	for _, cipherAlg := range []CipherAlg{CipherAES256GCM, CipherAES128GCM} {
		hdrs, body, _, err := BuildOutbound(OutboundOptions{
			AS2From: "PRT-GCM", AS2To: "ST-GCM", Payload: []byte(sampleX12850),
			Sign: true, Encrypt: true, CipherAlg: cipherAlg, RequestSignedMDN: true,
			SenderCert: partner.Cert, SenderKey: partner.Key, PartnerCert: station.Cert,
		})
		if err != nil {
			t.Fatalf("BuildOutbound %s: %v", cipherAlg, err)
		}
		if !strings.Contains(hdrs.Get("Content-Type"), "smime-type=authEnveloped-data") {
			t.Fatalf("expected RFC 6211 smime-type=authEnveloped-data, got %q", hdrs.Get("Content-Type"))
		}
		if oid, ok := PeekCMSContentTypeOID(body); !ok || !oid.Equal(oidCMSAuthEnvelopedData) {
			t.Fatalf("expected id-ct-authEnvelopedData OID, got %v ok=%v", oid, ok)
		}
		res, err := ProcessInbound(InboundRequest{
			Headers: hdrs, RawBody: body, StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
			RequireSigned: true, RequireEncrypted: true,
		})
		if err != nil || res.Disposition != "processed" || res.EncryptionCipher != string(cipherAlg) || string(res.DecryptedPayload) != sampleX12850 {
			t.Fatalf("ProcessInbound %s failed: res=%+v err=%v", cipherAlg, res, err)
		}
	}

	// AuthEnvelopedData with non-empty authAttrs [1] (RFC 5083 GCM AAD).
	cek := make([]byte, 32)
	_, _ = rand.Read(cek)
	blk, _ := aes.NewCipher(cek)
	gcm, _ := cipher.NewGCMWithTagSize(blk, 12)
	nonce := make([]byte, gcm.NonceSize())
	_, _ = rand.Read(nonce)
	ctDER, _ := asn1.Marshal(OIDCMSData)
	attrDER, _ := asn1.Marshal(cmsAttribute{
		Type: oidAttrContentType, Values: asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSet, IsCompound: true, Bytes: ctDER},
	})
	aad := wrapTagSet(attrDER)
	plainGCM := []byte("AUTH-ATTRS-AAD-TEST")
	sealed := gcm.Seal(nil, nonce, plainGCM, aad)
	encKey, _ := rsa.EncryptPKCS1v15(rand.Reader, &station.Key.PublicKey, cek)
	gcmParamDER, _ := asn1.Marshal(struct{ Nonce []byte }{Nonce: nonce}) // ICVLen truly omitted -> defaults to 12 per RFC 5084
	ktDER, _ := asn1.Marshal(cmsKeyTransRecipientInfoFull{
		Version: 0,
		RID: func() asn1.RawValue {
			b, _ := asn1.Marshal(cmsIssuerAndSerial{Issuer: asn1.RawValue{FullBytes: station.Cert.RawIssuer}, SerialNumber: station.Cert.SerialNumber})
			return asn1.RawValue{FullBytes: b}
		}(),
		KeyEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidRSAEncryption, Parameters: asn1.NullRawValue},
		EncryptedKey:           encKey,
	})
	aeDER, _ := asn1.Marshal(cmsAuthEnvelopedData{
		Version:        0,
		RecipientInfos: []asn1.RawValue{{FullBytes: ktDER}},
		AuthEncryptedContentInfo: cmsEncryptedContentInfo{
			ContentType:                OIDCMSData,
			ContentEncryptionAlgorithm: cmsAlgorithmIdentifier{Algorithm: oidEncryptionAES256GCM, Parameters: asn1.RawValue{FullBytes: gcmParamDER}},
			EncryptedContent:           asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: sealed[:len(sealed)-12]},
		},
		AuthAttrs: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 1, IsCompound: true, Bytes: attrDER},
		MAC:       sealed[len(sealed)-12:],
	})
	aeCI, _ := asn1.Marshal(cmsContentInfo{
		ContentType: oidCMSAuthEnvelopedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: aeDER},
	})
	gotAAD, algName, err := DecryptCMS(aeCI, station.Cert, station.Key)
	if err != nil || algName != "aes256-gcm" || !bytes.Equal(gotAAD, plainGCM) {
		t.Fatalf("AuthEnvelopedData with authAttrs failed: got=%q alg=%q err=%v", gotAAD, algName, err)
	}

	// Unrecognized smime-type must fail closed rather than delivering raw bytes as processed.
	unkHdrs := make(http.Header)
	unkHdrs.Set("AS2-From", "PRT")
	unkHdrs.Set("AS2-To", "STN")
	unkHdrs.Set("Message-ID", "<unk-smime@example>")
	unkHdrs.Set("Content-Type", `application/pkcs7-mime; smime-type=future-unknown`)
	unkHdrs.Set("Disposition-Notification-To", "PRT")
	unkRes, err := ProcessInbound(InboundRequest{Headers: unkHdrs, RawBody: []byte("opaque-junk"), StationCert: station.Cert, StationKey: station.Key})
	if err != nil || !IsErrorDisposition(unkRes.Disposition) || unkRes.Disposition != "failed/Failure: unsupported-format" {
		t.Fatalf("expected unsupported-format failure for unknown smime-type, got %+v err=%v", unkRes, err)
	}
}

func TestNIT758NIT759NIT760OutboundCRLFNegotiationAndHeaderless(t *testing.T) {
	station, _ := certs.GenerateRSACertPair("nit758-st", 365)
	partner, _ := certs.GenerateRSACertPair("nit758-prt", 365)

	// NIT-758: Bare-LF X12 payload sent through BuildOutbound must be canonicalized to CRLF before signing.
	bareLF := strings.ReplaceAll(sampleX12850, "\r\n", "\n")
	hdrs, body, _, err := BuildOutbound(OutboundOptions{
		AS2From: "PRT", AS2To: "STN", Payload: []byte(bareLF),
		Sign: true, Encrypt: false, SenderCert: partner.Cert, SenderKey: partner.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := ProcessInbound(InboundRequest{Headers: hdrs, RawBody: body, PartnerCert: partner.Cert})
	if err != nil || res.Disposition != "processed" || res.DualMIC.CRLFViolation || res.DualMIC.BareLFCount != 0 {
		t.Fatalf("expected canonicalized CRLF with zero bare LFs, got %+v err=%v", res, err)
	}

	// NIT-759: Inbound signed with sha-1 while requesting signed-receipt-micalg=required, sha-256 -> MDN uses sha-256!
	hSha1, bSha1, wantMIC256, err := BuildOutbound(OutboundOptions{
		AS2From: "PRT", AS2To: "STN", Payload: []byte(sampleX12850),
		Sign: true, HashAlg: "sha-1", Encrypt: false, RequestSignedMDN: true,
		SenderCert: partner.Cert, SenderKey: partner.Key,
	})
	if err != nil {
		t.Fatal(err)
	}
	hSha1.Set("Disposition-Notification-Options", "signed-receipt-protocol=required, pkcs7-signature; signed-receipt-micalg=required, sha-256")
	resNeg, err := ProcessInbound(InboundRequest{
		Headers: hSha1, RawBody: bSha1, StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert,
	})
	if err != nil || resNeg.Disposition != "processed" || resNeg.DualMIC.Algorithm != "sha-256" {
		t.Fatalf("expected MDN to honor DNO sha-256 over inbound sha-1 signature, got %+v err=%v", resNeg, err)
	}
	parsedMDN, err := ParseMDN(resNeg.MDNContentType, resNeg.MDNBody, station.Cert)
	if err != nil || !strings.HasSuffix(strings.ToLower(parsedMDN.ReceivedMIC), "sha-256") {
		t.Fatalf("expected MDN Received-Content-MIC to use sha-256, got %q err=%v", parsedMDN.ReceivedMIC, err)
	}
	_ = wantMIC256

	// Empty signed-receipt-micalg=required must fail with unsupported-MIC-algorithms, and ParseMICHeader rejects trailing comma.
	hEmptyDNO := hSha1.Clone()
	hEmptyDNO.Set("Disposition-Notification-Options", "signed-receipt-micalg=required, ")
	resEmptyDNO, _ := ProcessInbound(InboundRequest{Headers: hEmptyDNO, RawBody: bSha1, StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert})
	if resEmptyDNO.Disposition != "failed/Failure: unsupported-MIC-algorithms" {
		t.Fatalf("expected unsupported-MIC-algorithms for empty required DNO, got %q", resEmptyDNO.Disposition)
	}
	if _, _, ok := ParseMICHeader("n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg=,"); ok {
		t.Fatal("ParseMICHeader must reject trailing comma with empty algorithm")
	}

	// NIT-760a: Compress-then-Sign with CTE: base64 and no smime-type inside multipart/signed.
	innerMIME := []byte("Content-Type: application/edi-x12\r\n\r\n" + sampleX12850)
	compDER, _ := CompressCMS(innerMIME)
	var part1Comp bytes.Buffer
	part1Comp.WriteString("Content-Type: application/pkcs7-mime; name=\"smime.p7z\"\r\n")
	part1Comp.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	part1Comp.WriteString(wrapBase6476(compDER))
	sigComp, _ := SignDetachedCMS(part1Comp.Bytes(), partner.Cert, partner.Key, "sha-256")
	var wireComp bytes.Buffer
	wireComp.WriteString("--comp_b64\r\n")
	wireComp.Write(part1Comp.Bytes())
	wireComp.WriteString("\r\n--comp_b64\r\nContent-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
	wireComp.WriteString(wrapBase6476(sigComp))
	wireComp.WriteString("--comp_b64--\r\n")
	hComp := make(http.Header)
	hComp.Set("AS2-From", "PRT")
	hComp.Set("AS2-To", "STN")
	hComp.Set("Message-ID", "<comp-b64@example>")
	hComp.Set("Content-Type", `multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="comp_b64"`)
	hComp.Set("Disposition-Notification-To", "PRT")
	resComp, err := ProcessInbound(InboundRequest{Headers: hComp, RawBody: wireComp.Bytes(), StationCert: station.Cert, StationKey: station.Key, PartnerCert: partner.Cert})
	if err != nil || !resComp.Compressed || string(resComp.DecryptedPayload) != sampleX12850 {
		t.Fatalf("base64 CompressedData without smime-type failed: res=%+v err=%v", resComp, err)
	}

	// NIT-760b: Headerless encrypted payloads (both without blank lines and with blank lines like XML) stay intact.
	for _, rawPayload := range []string{
		"ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261208*1200*U*00501*000000001*0*P*>~",
		"<EPCISDocument>\r\n\r\n<EPCISBody><EventList/></EPCISBody>\r\n</EPCISDocument>",
	} {
		encRaw, _ := EncryptCMS([]byte(rawPayload), station.Cert, CipherAES256CBC)
		hRaw := make(http.Header)
		hRaw.Set("AS2-From", "PRT")
		hRaw.Set("AS2-To", "STN")
		hRaw.Set("Message-ID", "<hdrless@example>")
		hRaw.Set("Content-Type", `application/pkcs7-mime; smime-type=enveloped-data`)
		hRaw.Set("Disposition-Notification-To", "PRT")
		resRaw, err := ProcessInbound(InboundRequest{Headers: hRaw, RawBody: encRaw, StationCert: station.Cert, StationKey: station.Key})
		if err != nil || resRaw.Disposition != "processed" || string(resRaw.DecryptedPayload) != rawPayload {
			t.Fatalf("headerless decrypted payload truncated/errored: got=%q want=%q err=%v disp=%q", string(resRaw.DecryptedPayload), rawPayload, err, resRaw.Disposition)
		}
	}

	_ = base64.StdEncoding // keep import tidy if needed
}
