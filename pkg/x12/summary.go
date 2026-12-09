package x12

import (
	"bytes"
	"strconv"
	"strings"
)

const maxTokenizedSegments = 250

type Delimiters struct {
	Element    string `json:"element"`
	Repetition string `json:"repetition"`
	Component  string `json:"component"`
	Segment    string `json:"segment"`
}

type ISAEnvelope struct {
	AuthQualifier  string `json:"auth_qualifier"`
	SecQualifier   string `json:"sec_qualifier"`
	SenderQual     string `json:"sender_qual"`
	SenderID       string `json:"sender_id"`
	ReceiverQual   string `json:"receiver_qual"`
	ReceiverID     string `json:"receiver_id"`
	Date           string `json:"date"`
	Time           string `json:"time"`
	ControlVersion string `json:"control_version"`
	ControlNumber  string `json:"control_number"`
	AckRequested   string `json:"ack_requested"`
	UsageIndicator string `json:"usage_indicator"`
}

type GSEnvelope struct {
	FunctionalID  string `json:"functional_id"`
	AppSender     string `json:"app_sender"`
	AppReceiver   string `json:"app_receiver"`
	Date          string `json:"date"`
	ControlNumber string `json:"control_number"`
	Version       string `json:"version"`
}

type TransactionSet struct {
	SetID         string `json:"set_id"`
	ControlNumber string `json:"control_number"`
	SegmentCount  int    `json:"segment_count"`
	ReferenceID   string `json:"reference_id,omitempty"` // e.g. BEG03 PO#, BIG02 Invoice#, BSN02 Shipment#, AK102
}

type Segment struct {
	ID       string   `json:"id"`
	Elements []string `json:"elements"`
}

type Summary struct {
	Format            string           `json:"format"`
	Delimiters        Delimiters       `json:"delimiters"`
	ISA               ISAEnvelope      `json:"isa"`
	Groups            []GSEnvelope     `json:"groups,omitempty"`
	Transactions      []TransactionSet `json:"transactions,omitempty"`
	TotalSegments     int              `json:"total_segments"`
	SegmentsTruncated bool             `json:"segments_truncated,omitempty"`
	Segments          []Segment        `json:"segments,omitempty"`
}

// ParseSummary performs a single-pass ISA/GS/ST envelope + segment tokenizer into JSON-friendly structures.
// Returns (nil, false) if the payload is not an ANSI X12 interchange starting with an ISA header.
func ParseSummary(payload []byte) (*Summary, bool) {
	trimmed := bytes.TrimLeft(payload, " \t\r\n")
	if len(trimmed) < 106 || !bytes.HasPrefix(trimmed, []byte("ISA")) {
		return nil, false
	}

	elemSep := trimmed[3]
	repSep := trimmed[82]
	compSep := trimmed[104]
	segTerm := trimmed[105]

	sum := &Summary{
		Format: "x12",
		Delimiters: Delimiters{
			Element:    string(elemSep),
			Repetition: string(repSep),
			Component:  string(compSep),
			Segment:    string(segTerm),
		},
	}

	var activeTx *TransactionSet

	pos := 0
	n := len(trimmed)
	for pos < n {
		for pos < n && (trimmed[pos] == '\r' || trimmed[pos] == '\n') {
			pos++
		}
		if pos >= n {
			break
		}
		end := bytes.IndexByte(trimmed[pos:], segTerm)
		var segBytes []byte
		if end < 0 {
			segBytes = trimmed[pos:]
			pos = n
		} else {
			segBytes = trimmed[pos : pos+end]
			pos += end + 1
		}
		if len(segBytes) == 0 {
			continue
		}

		sum.TotalSegments++
		parts := splitByte(segBytes, elemSep)
		if len(parts) == 0 {
			continue
		}
		segID := strings.TrimSpace(parts[0])
		if len(sum.Segments) < maxTokenizedSegments {
			sum.Segments = append(sum.Segments, Segment{
				ID:       segID,
				Elements: parts[1:],
			})
		} else {
			sum.SegmentsTruncated = true
		}

		switch segID {
		case "ISA":
			sum.ISA = ISAEnvelope{
				AuthQualifier:  elemAt(parts, 1),
				SecQualifier:   elemAt(parts, 3),
				SenderQual:     strings.TrimSpace(elemAt(parts, 5)),
				SenderID:       strings.TrimSpace(elemAt(parts, 6)),
				ReceiverQual:   strings.TrimSpace(elemAt(parts, 7)),
				ReceiverID:     strings.TrimSpace(elemAt(parts, 8)),
				Date:           elemAt(parts, 9),
				Time:           elemAt(parts, 10),
				ControlVersion: elemAt(parts, 12),
				ControlNumber:  strings.TrimSpace(elemAt(parts, 13)),
				AckRequested:   elemAt(parts, 14),
				UsageIndicator: elemAt(parts, 15),
			}
		case "GS":
			g := GSEnvelope{
				FunctionalID:  elemAt(parts, 1),
				AppSender:     elemAt(parts, 2),
				AppReceiver:   elemAt(parts, 3),
				Date:          elemAt(parts, 4),
				ControlNumber: elemAt(parts, 6),
				Version:       elemAt(parts, 8),
			}
			sum.Groups = append(sum.Groups, g)
		case "ST":
			tx := TransactionSet{
				SetID:         elemAt(parts, 1),
				ControlNumber: elemAt(parts, 2),
			}
			sum.Transactions = append(sum.Transactions, tx)
			activeTx = &sum.Transactions[len(sum.Transactions)-1]
		case "BEG":
			if activeTx != nil && activeTx.ReferenceID == "" {
				activeTx.ReferenceID = elemAt(parts, 3)
			}
		case "BIG":
			if activeTx != nil && activeTx.ReferenceID == "" {
				activeTx.ReferenceID = elemAt(parts, 2)
			}
		case "BSN":
			if activeTx != nil && activeTx.ReferenceID == "" {
				activeTx.ReferenceID = elemAt(parts, 2)
			}
		case "AK1":
			if activeTx != nil && activeTx.ReferenceID == "" {
				activeTx.ReferenceID = elemAt(parts, 2)
			}
		case "SE":
			if activeTx != nil {
				if cnt, err := strconv.Atoi(strings.TrimSpace(elemAt(parts, 1))); err == nil {
					activeTx.SegmentCount = cnt
				}
				activeTx = nil
			}
		}
	}

	return sum, true
}

func splitByte(b []byte, sep byte) []string {
	cnt := 1
	for _, c := range b {
		if c == sep {
			cnt++
		}
	}
	out := make([]string, 0, cnt)
	start := 0
	for i := 0; i < len(b); i++ {
		if b[i] == sep {
			out = append(out, string(b[start:i]))
			start = i + 1
		}
	}
	out = append(out, string(b[start:]))
	return out
}

func elemAt(parts []string, idx int) string {
	if idx < 0 || idx >= len(parts) {
		return ""
	}
	return parts[idx]
}
