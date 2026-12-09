package conformance

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
)

type builtWireMessage struct {
	Headers     http.Header
	Body        []byte
	ComputedMIC string
	MessageID   string
}

func buildVectorWire(
	v VectorSpec,
	senderCert *x509.Certificate,
	senderKey crypto.PrivateKey,
	partnerCert *x509.Certificate,
	defaultAS2From, as2To string,
) (*builtWireMessage, error) {
	var payload []byte
	if v.PayloadFile != "" {
		b, err := LoadPayload(v.PayloadFile)
		if err != nil {
			return nil, err
		}
		payload = b
	}
	as2From := defaultAS2From
	if v.AS2From != "" {
		as2From = v.AS2From
	}
	cipherAlg, err := as2.ParseCipherAlg(v.Cipher)
	if err != nil {
		return nil, err
	}
	hashAlg := v.Hash
	if hashAlg == "" {
		hashAlg = "sha-256"
	}

	switch v.WireKind {
	case "", "custom_dno":
		hdrs, body, mic, err := as2.BuildOutbound(as2.OutboundOptions{
			AS2From:            as2From,
			AS2To:              as2To,
			Payload:            payload,
			PayloadContentType: "application/edi-x12",
			PayloadFilename:    v.PayloadFile,
			Sign:               v.Sign,
			HashAlg:            hashAlg,
			Encrypt:            v.Encrypt,
			CipherAlg:          cipherAlg,
			Compress:           v.Compress,
			RequestSignedMDN:   v.RequestSignedMDN,
			SenderCert:         senderCert,
			SenderKey:          senderKey,
			PartnerCert:        partnerCert,
			InjectBareLF:       v.InjectLFBug,
		})
		if err != nil {
			return nil, err
		}
		if v.WireKind == "custom_dno" && v.CustomDNO != "" {
			hdrs.Set("Disposition-Notification-Options", v.CustomDNO)
		}
		return &builtWireMessage{Headers: hdrs, Body: body, ComputedMIC: mic, MessageID: hdrs.Get("Message-ID")}, nil

	case "wrong_recipient_cert":
		decoy, err := certs.GenerateRSACertPair("rogue-recipient.example", 7)
		if err != nil {
			return nil, err
		}
		hdrs, body, mic, err := as2.BuildOutbound(as2.OutboundOptions{
			AS2From:            as2From,
			AS2To:              as2To,
			Payload:            payload,
			PayloadContentType: "application/edi-x12",
			PayloadFilename:    v.PayloadFile,
			Sign:               v.Sign,
			HashAlg:            hashAlg,
			Encrypt:            true,
			CipherAlg:          cipherAlg,
			RequestSignedMDN:   v.RequestSignedMDN,
			SenderCert:         senderCert,
			SenderKey:          senderKey,
			PartnerCert:        decoy.Cert,
		})
		if err != nil {
			return nil, err
		}
		return &builtWireMessage{Headers: hdrs, Body: body, ComputedMIC: mic, MessageID: hdrs.Get("Message-ID")}, nil

	case "base64_inner_cte":
		var inner bytes.Buffer
		inner.WriteString("Content-Type: application/edi-x12; name=\"" + v.PayloadFile + "\"\r\n")
		inner.WriteString("Content-Transfer-Encoding: base64\r\n")
		inner.WriteString("Content-Disposition: attachment; filename=\"" + v.PayloadFile + "\"\r\n\r\n")
		inner.WriteString(wrapBase6476(payload))
		part1 := inner.Bytes()
		sigDER, err := as2.SignDetachedCMS(part1, senderCert, senderKey, hashAlg)
		if err != nil {
			return nil, err
		}
		mic, err := as2.ComputeMIC(part1, hashAlg)
		if err != nil {
			return nil, err
		}
		return assembleSignedWire(part1, sigDER, hashAlg, cipherAlg, v.Encrypt, v.RequestSignedMDN, partnerCert, as2From, as2To, mic)

	case "certless_signed_data":
		part1 := buildBinaryInnerMIME(payload, v.PayloadFile)
		rawSigDER, err := as2.SignDetachedCMS(part1, senderCert, senderKey, hashAlg)
		if err != nil {
			return nil, err
		}
		strippedDER, err := stripCertsFromSignedDataDER(rawSigDER)
		if err != nil {
			return nil, err
		}
		mic, err := as2.ComputeMIC(part1, hashAlg)
		if err != nil {
			return nil, err
		}
		return assembleSignedWire(part1, strippedDER, hashAlg, cipherAlg, v.Encrypt, v.RequestSignedMDN, partnerCert, as2From, as2To, mic)

	case "tampered_part1":
		part1 := buildBinaryInnerMIME(payload, v.PayloadFile)
		sigDER, err := as2.SignDetachedCMS(part1, senderCert, senderKey, hashAlg)
		if err != nil {
			return nil, err
		}
		tampered := bytes.Replace(bytes.Clone(part1), []byte("PO-GOLDEN-850"), []byte("PO-TAMPER-850"), 1)
		if bytes.Equal(tampered, part1) {
			tampered[len(tampered)-1] ^= 0x01
		}
		mic, err := as2.ComputeMIC(part1, hashAlg)
		if err != nil {
			return nil, err
		}
		return assembleSignedWire(tampered, sigDER, hashAlg, cipherAlg, v.Encrypt, v.RequestSignedMDN, partnerCert, as2From, as2To, mic)

	default:
		return nil, fmt.Errorf("unknown wire_kind %q", v.WireKind)
	}
}

func buildBinaryInnerMIME(payload []byte, filename string) []byte {
	var inner bytes.Buffer
	inner.WriteString("Content-Type: application/edi-x12; name=\"" + filename + "\"\r\n")
	inner.WriteString("Content-Transfer-Encoding: binary\r\n")
	inner.WriteString("Content-Disposition: attachment; filename=\"" + filename + "\"\r\n\r\n")
	inner.Write(payload)
	return inner.Bytes()
}

func assembleSignedWire(
	part1, sigDER []byte,
	hashAlg string,
	cipherAlg as2.CipherAlg,
	encrypt, requestSignedMDN bool,
	partnerCert *x509.Certificate,
	as2From, as2To, mic string,
) (*builtWireMessage, error) {
	boundary := randomWireBoundary("as2conf")
	var signed bytes.Buffer
	signed.WriteString("--" + boundary + "\r\n")
	signed.Write(part1)
	signed.WriteString("\r\n--" + boundary + "\r\n")
	signed.WriteString("Content-Type: application/pkcs7-signature; name=\"smime.p7s\"\r\n")
	signed.WriteString("Content-Transfer-Encoding: base64\r\n")
	signed.WriteString("Content-Disposition: attachment; filename=\"smime.p7s\"\r\n\r\n")
	signed.WriteString(wrapBase6476(sigDER))
	signed.WriteString("--" + boundary + "--\r\n")

	signedCT := fmt.Sprintf(`multipart/signed; protocol="application/pkcs7-signature"; micalg=%s; boundary="%s"`, hashAlg, boundary)
	body := signed.Bytes()
	outerCT := signedCT
	outerCTE := ""

	if encrypt {
		var wrapped bytes.Buffer
		wrapped.WriteString("Content-Type: " + signedCT + "\r\n\r\n")
		wrapped.Write(body)
		encDER, err := as2.EncryptCMS(wrapped.Bytes(), partnerCert, cipherAlg)
		if err != nil {
			return nil, err
		}
		body = encDER
		outerCT = `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`
		outerCTE = "binary"
	}

	msgID := as2.NewMessageID("as2send.conformance")
	quotedFrom := as2.QuoteAS2Name(as2.UnquoteAS2Name(as2From))
	quotedTo := as2.QuoteAS2Name(as2.UnquoteAS2Name(as2To))

	hdrs := make(http.Header)
	hdrs.Set("AS2-Version", "1.2")
	hdrs.Set("AS2-From", quotedFrom)
	hdrs.Set("AS2-To", quotedTo)
	hdrs.Set("Message-ID", msgID)
	hdrs.Set("MIME-Version", "1.0")
	hdrs.Set("Content-Type", outerCT)
	if outerCTE != "" {
		hdrs.Set("Content-Transfer-Encoding", outerCTE)
	}
	hdrs.Set("Subject", "AS2 Conformance Test")
	hdrs.Set("Disposition-Notification-To", quotedFrom)
	if requestSignedMDN {
		hdrs.Set("Disposition-Notification-Options",
			fmt.Sprintf("signed-receipt-protocol=optional, pkcs7-signature; signed-receipt-micalg=optional, %s, sha-256, sha-1", hashAlg))
	}

	return &builtWireMessage{
		Headers:     hdrs,
		Body:        body,
		ComputedMIC: mic,
		MessageID:   msgID,
	}, nil
}

type asn1ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// stripCertsFromSignedDataDER removes the optional [0] IMPLICIT certificates field
// from a DER-encoded CMS ContentInfo/SignedData structure so servers must look up the
// registered partner certificate.
func stripCertsFromSignedDataDER(der []byte) ([]byte, error) {
	var ci asn1ContentInfo
	if _, err := asn1.Unmarshal(der, &ci); err != nil {
		return nil, fmt.Errorf("unmarshal ContentInfo: %w", err)
	}
	var sdFields []asn1.RawValue
	if _, err := asn1.Unmarshal(ci.Content.Bytes, &sdFields); err != nil {
		return nil, fmt.Errorf("unmarshal SignedData fields: %w", err)
	}
	var kept []byte
	for _, f := range sdFields {
		if f.Class == asn1.ClassContextSpecific && f.Tag == 0 {
			continue
		}
		kept = append(kept, f.FullBytes...)
	}
	sdDER, err := asn1.Marshal(asn1.RawValue{
		Class:      asn1.ClassUniversal,
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      kept,
	})
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(asn1ContentInfo{
		ContentType: ci.ContentType,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: sdDER},
	})
}

func randomWireBoundary(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

func wrapBase6476(raw []byte) string {
	enc := base64.StdEncoding.EncodeToString(raw)
	var b strings.Builder
	b.Grow(len(enc) + len(enc)/76*2 + 2)
	for i := 0; i < len(enc); i += 76 {
		end := i + 76
		if end > len(enc) {
			end = len(enc)
		}
		b.WriteString(enc[i:end])
		b.WriteString("\r\n")
	}
	return b.String()
}
