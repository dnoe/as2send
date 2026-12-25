package as2

import (
	"net/http"
	"testing"

	"github.com/dnoe/as2send/internal/certs"
)

func FuzzExtractMultipartParts(f *testing.F) {
	f.Add(`multipart/signed; boundary="b1"`, []byte("--b1\r\nContent-Type: text/plain\r\n\r\nhi\r\n--b1\r\nContent-Type: application/pkcs7-signature\r\n\r\nAAA=\r\n--b1--\r\n"))
	f.Add(`multipart/report; boundary="b2"`, []byte("preamble --b2_fake\n--b2 \t\n\nbody\n--b2--"))
	f.Fuzz(func(t *testing.T, ct string, raw []byte) {
		_, _, _, _, _ = ExtractMultipartParts(ct, raw)
	})
}

func FuzzSplitRawMIMEEntity(f *testing.F) {
	f.Add([]byte("Content-Type: text/plain\r\n\r\nbody"))
	f.Add([]byte("\r\nheaderless"))
	f.Add([]byte("Content-Type: application/edi-x12\n\nISA*00~"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _, _, _ = SplitRawMIMEEntity(raw)
	})
}

func FuzzBerToDER(f *testing.F) {
	f.Add([]byte{0x30, 0x80, 0x04, 0x02, 'h', 'i', 0x00, 0x00})
	f.Add([]byte{0x24, 0x80, 0x04, 0x01, 'a', 0x00, 0x00})
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x00})
	f.Add([]byte{0x30, 0x32, 0x00})
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = berToDER(raw)
	})
}

func FuzzProcessInbound(f *testing.F) {
	station, err := certs.GenerateRSACertPair("fuzz-station.example", 365)
	if err != nil {
		f.Fatalf("GenerateRSACertPair: %v", err)
	}
	f.Add("PRT", "ST", "<1@ex>", `multipart/signed; boundary="b"`, []byte("--b\r\nContent-Type: text/plain\r\n\r\nISA\r\n--b\r\nContent-Type: application/pkcs7-signature\r\n\r\nMA==\r\n--b--\r\n"))
	f.Add("PRT", "ST", "<2@ex>", `application/pkcs7-mime; smime-type=enveloped-data; name="smime.p7m"`, []byte{0x30, 0x05, 0x06, 0x03, 0x2a, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, from, to, msgID, ct string, body []byte) {
		if len(body) > 65536 {
			return
		}
		hdrs := make(http.Header)
		hdrs.Set("AS2-From", from)
		hdrs.Set("AS2-To", to)
		hdrs.Set("Message-ID", msgID)
		hdrs.Set("Content-Type", ct)
		hdrs.Set("Disposition-Notification-To", from)
		_, _ = ProcessInbound(InboundRequest{
			Headers:      hdrs,
			RawBody:      body,
			StationCert:  station.Cert,
			StationKey:   station.Key,
			LoopbackMode: true,
		})
	})
}
