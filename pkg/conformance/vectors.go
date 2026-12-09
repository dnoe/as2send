package conformance

import (
	"embed"
	"encoding/json"
	"fmt"
	"path"
)

//go:embed testdata/golden/*.edi testdata/golden/vectors.json
var goldenFS embed.FS

// VectorSpec defines a single golden AS2 conformance vector and its expected assertions.
type VectorSpec struct {
	ID               string         `json:"id"`
	Description      string         `json:"description"`
	Mode             string         `json:"mode"` // "wire" or "loopback_simulate_sse"
	WireKind         string         `json:"wire_kind,omitempty"`
	LoopbackOnly     bool           `json:"loopback_only,omitempty"`
	AS2From          string         `json:"as2_from,omitempty"`
	PayloadFile      string         `json:"payload_file,omitempty"`
	Sign             bool           `json:"sign"`
	Encrypt          bool           `json:"encrypt"`
	Cipher           string         `json:"cipher,omitempty"`
	Hash             string         `json:"hash,omitempty"`
	Compress         bool           `json:"compress"`
	InjectLFBug      bool           `json:"inject_lf_bug,omitempty"`
	RequestSignedMDN bool           `json:"request_signed_mdn"`
	CustomDNO        string         `json:"custom_dno,omitempty"`
	Expect           ExpectedOutput `json:"expect"`
}

// ExpectedOutput encodes golden assertions for both wire-level MDN responses and
// optional server-side Loopback Inspector handshake diagnostics.
type ExpectedOutput struct {
	HTTPStatus                 int      `json:"http_status"`
	Dispositions               []string `json:"dispositions,omitempty"`
	IsErrorDisposition         bool     `json:"is_error_disposition"`
	MDNSigned                  bool     `json:"mdn_signed"`
	VerifyMDNSignature         bool     `json:"verify_mdn_signature"`
	ExpectMICMatch             bool     `json:"expect_mic_match"`
	ExpectedAS2From            string   `json:"expected_as2_from,omitempty"`
	EncryptionOK               *bool    `json:"encryption_ok,omitempty"`
	EncryptionUsed             *bool    `json:"encryption_used,omitempty"`
	EncryptionCipher           string   `json:"encryption_cipher,omitempty"`
	CompressionUsed            *bool    `json:"compression_used,omitempty"`
	SignatureUsed              *bool    `json:"signature_used,omitempty"`
	SignatureOK                *bool    `json:"signature_ok,omitempty"`
	SignatureAlg               string   `json:"signature_alg,omitempty"`
	MICOK                      *bool    `json:"mic_ok,omitempty"`
	CRLFWarning                *bool    `json:"crlf_warning,omitempty"`
	RawMICDiffersFromCanonical bool     `json:"raw_mic_differs_from_canonical,omitempty"`
	EDIStandard                string   `json:"edi_standard,omitempty"`
	EDIVersion                 string   `json:"edi_version,omitempty"`
	ISAControlNumber           string   `json:"isa_control_number,omitempty"`
	STCodes                    []string `json:"st_codes,omitempty"`
}

// LoadVectors reads the embedded golden vectors manifest.
func LoadVectors() ([]VectorSpec, error) {
	raw, err := goldenFS.ReadFile("testdata/golden/vectors.json")
	if err != nil {
		return nil, fmt.Errorf("read embedded vectors.json: %w", err)
	}
	var out []VectorSpec
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("decode vectors.json: %w", err)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("vectors.json is empty")
	}
	return out, nil
}

// LoadPayload reads an embedded golden EDI fixture by filename.
func LoadPayload(name string) ([]byte, error) {
	clean := path.Base(name)
	raw, err := goldenFS.ReadFile("testdata/golden/" + clean)
	if err != nil {
		return nil, fmt.Errorf("read golden payload %q: %w", name, err)
	}
	return raw, nil
}
