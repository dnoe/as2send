package x12

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"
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
	groupIdx      int
}

type Segment struct {
	ID       string   `json:"id"`
	Elements []string `json:"elements"`
}

type Summary struct {
	Format            string           `json:"format"`
	Delimiters        Delimiters       `json:"delimiters"`
	ISA               ISAEnvelope      `json:"isa"`
	Interchanges      []ISAEnvelope    `json:"interchanges,omitempty"`
	Groups            []GSEnvelope     `json:"groups,omitempty"`
	Transactions      []TransactionSet `json:"transactions,omitempty"`
	TotalSegments     int              `json:"total_segments"`
	SegmentsTruncated bool             `json:"segments_truncated,omitempty"`
	Segments          []Segment        `json:"segments,omitempty"`
	Warnings          []string         `json:"warnings,omitempty"`
}

// detectISADelimiters scans 16 occurrences of the ISA element separator starting at index 3
// rather than hardcoding 106-byte offsets, handling ERPs that omit trailing space padding in ISA06/ISA08.
func detectISADelimiters(trimmed []byte) (elemSep, repSep, compSep, segTerm byte, controlVersion string, ok bool) {
	if len(trimmed) < 30 || !bytes.HasPrefix(trimmed, []byte("ISA")) {
		return 0, 0, 0, 0, "", false
	}
	elemSep = trimmed[3]
	sepPositions := make([]int, 0, 16)
	limit := len(trimmed)
	if limit > 256 {
		limit = 256
	}
	for i := 3; i < limit; i++ {
		if trimmed[i] == elemSep {
			sepPositions = append(sepPositions, i)
			if len(sepPositions) == 16 {
				break
			}
		}
	}
	if len(sepPositions) < 16 {
		return 0, 0, 0, 0, "", false
	}
	// Element 11 sits between sepPositions[10] and sepPositions[11].
	if sepPositions[11] > sepPositions[10]+1 {
		repSep = trimmed[sepPositions[10]+1]
	}
	// Element 12 (ControlVersion) sits between sepPositions[11] and sepPositions[12].
	if sepPositions[12] > sepPositions[11]+1 {
		controlVersion = strings.TrimSpace(string(trimmed[sepPositions[11]+1 : sepPositions[12]]))
	}
	// In 00401 and earlier, ISA11 is the Interchange Control Standards ID ('U'), not a repetition separator.
	if controlVersion != "" && controlVersion < "00402" && repSep == 'U' {
		repSep = 0
	}
	isa16Pos := sepPositions[15] + 1
	if isa16Pos+1 >= len(trimmed) {
		return 0, 0, 0, 0, "", false
	}
	compSep = trimmed[isa16Pos]
	segTerm = trimmed[isa16Pos+1]
	return elemSep, repSep, compSep, segTerm, controlVersion, true
}

// ParseSummary performs a single-pass ISA/GS/ST envelope + segment tokenizer into JSON-friendly structures.
// Returns (nil, false) if the payload is not an ANSI X12 interchange starting with an ISA header.
func ParseSummary(payload []byte) (*Summary, bool) {
	trimmed := bytes.TrimLeft(payload, " \t\r\n")
	elemSep, repSep, compSep, segTerm, _, ok := detectISADelimiters(trimmed)
	if !ok {
		return nil, false
	}

	repStr := ""
	if repSep != 0 {
		repStr = string(repSep)
	}
	sum := &Summary{
		Format: "x12",
		Delimiters: Delimiters{
			Element:    string(elemSep),
			Repetition: repStr,
			Component:  string(compSep),
			Segment:    string(segTerm),
		},
	}

	var activeTx *TransactionSet
	var activeTxActualSegs int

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
		if activeTx != nil {
			activeTxActualSegs++
		}

		var parts []string
		var segID string
		if len(sum.Segments) < maxTokenizedSegments {
			parts = splitByte(segBytes, elemSep)
			if len(parts) == 0 {
				continue
			}
			segID = strings.TrimSpace(parts[0])
			sum.Segments = append(sum.Segments, Segment{
				ID:       segID,
				Elements: parts[1:],
			})
		} else {
			sum.SegmentsTruncated = true
			idSlice := segBytes
			if sepIdx := bytes.IndexByte(segBytes, elemSep); sepIdx >= 0 {
				idSlice = segBytes[:sepIdx]
			}
			segID = strings.TrimSpace(string(idSlice))
			switch segID {
			case "ISA", "GS", "ST", "BEG", "BIG", "BSN", "AK1", "SE":
				parts = splitByte(segBytes, elemSep)
			default:
				continue
			}
		}

		switch segID {
		case "ISA":
			isa := ISAEnvelope{
				AuthQualifier:  elemAt(parts, 1),
				SecQualifier:   elemAt(parts, 3),
				SenderQual:     strings.TrimSpace(elemAt(parts, 5)),
				SenderID:       strings.TrimSpace(elemAt(parts, 6)),
				ReceiverQual:   strings.TrimSpace(elemAt(parts, 7)),
				ReceiverID:     strings.TrimSpace(elemAt(parts, 8)),
				Date:           elemAt(parts, 9),
				Time:           elemAt(parts, 10),
				ControlVersion: strings.TrimSpace(elemAt(parts, 12)),
				ControlNumber:  strings.TrimSpace(elemAt(parts, 13)),
				AckRequested:   elemAt(parts, 14),
				UsageIndicator: strings.TrimSpace(elemAt(parts, 15)),
			}
			if len(sum.Interchanges) == 0 {
				sum.ISA = isa
			}
			sum.Interchanges = append(sum.Interchanges, isa)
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
				ControlNumber: strings.TrimSpace(elemAt(parts, 2)),
				groupIdx:      len(sum.Groups) - 1,
			}
			sum.Transactions = append(sum.Transactions, tx)
			activeTx = &sum.Transactions[len(sum.Transactions)-1]
			activeTxActualSegs = 1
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
					if cnt != activeTxActualSegs {
						sum.Warnings = append(sum.Warnings, fmt.Sprintf("ST %s SE01 count=%d actual=%d", activeTx.ControlNumber, cnt, activeTxActualSegs))
					}
				}
				seCtrl := strings.TrimSpace(elemAt(parts, 2))
				if seCtrl != "" && activeTx.ControlNumber != "" && seCtrl != activeTx.ControlNumber {
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("ST02 (%s) != SE02 (%s)", activeTx.ControlNumber, seCtrl))
				}
				activeTx = nil
				activeTxActualSegs = 0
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

func pad15(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 15 {
		return s[:15]
	}
	return s + strings.Repeat(" ", 15-len(s))
}

func sanitizeX12Field(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*', '>', '~', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Synthesize997 builds a clean ANSI X12 997 Functional Acknowledgment for a parsed Summary.
func Synthesize997(sum *Summary) string {
	if sum == nil {
		return ""
	}
	now := time.Now().UTC()
	d6 := now.Format("060102")
	d8 := now.Format("20060102")
	t4 := now.Format("1504")

	senderQual := sanitizeX12Field(strings.TrimSpace(sum.ISA.ReceiverQual))
	if len(senderQual) != 2 {
		senderQual = "ZZ"
	}
	receiverQual := sanitizeX12Field(strings.TrimSpace(sum.ISA.SenderQual))
	if len(receiverQual) != 2 {
		receiverQual = "ZZ"
	}
	ctrlNum := sanitizeX12Field(strings.TrimSpace(sum.ISA.ControlNumber))
	if len(ctrlNum) < 9 {
		ctrlNum = strings.Repeat("0", 9-len(ctrlNum)) + ctrlNum
	} else if len(ctrlNum) > 9 {
		ctrlNum = ctrlNum[:9]
	}
	ver := sanitizeX12Field(strings.TrimSpace(sum.ISA.ControlVersion))
	if len(ver) != 5 {
		ver = "00501"
	}
	repSep := "^"
	if ver <= "00401" {
		repSep = "U"
	}
	usage := sanitizeX12Field(strings.TrimSpace(sum.ISA.UsageIndicator))
	if len(usage) != 1 {
		usage = "P"
	}

	isaSenderID := sanitizeX12Field(sum.ISA.ReceiverID)
	isaReceiverID := sanitizeX12Field(sum.ISA.SenderID)

	groups := sum.Groups
	if len(groups) == 0 {
		groups = []GSEnvelope{{}}
	}

	var segs []string
	segs = append(segs, fmt.Sprintf("ISA*00*          *00*          *%s*%s*%s*%s*%s*%s*%s*%s*%s*0*%s*>",
		senderQual, pad15(isaSenderID), receiverQual, pad15(isaReceiverID), d6, t4, repSep, ver, ctrlNum, usage))

	stSeq := 0
	for gi, g := range groups {
		gsSender := sanitizeX12Field(strings.TrimSpace(sum.ISA.ReceiverID))
		gsReceiver := sanitizeX12Field(strings.TrimSpace(sum.ISA.SenderID))
		funcID := "PO"
		gsCtrl := fmt.Sprintf("%d", gi+1)
		gsVer := "005010"
		if v := sanitizeX12Field(strings.TrimSpace(g.AppReceiver)); v != "" {
			gsSender = v
		}
		if v := sanitizeX12Field(strings.TrimSpace(g.AppSender)); v != "" {
			gsReceiver = v
		}
		if v := sanitizeX12Field(strings.TrimSpace(g.FunctionalID)); v != "" {
			funcID = v
		}
		if v := sanitizeX12Field(strings.TrimSpace(g.ControlNumber)); v != "" {
			gsCtrl = v
		}
		if v := sanitizeX12Field(strings.TrimSpace(g.Version)); v != "" {
			gsVer = v
		}

		var groupTxs []TransactionSet
		for _, tx := range sum.Transactions {
			if len(sum.Groups) == 0 || tx.groupIdx == gi || (tx.groupIdx < 0 && gi == 0) {
				if sanitizeX12Field(strings.TrimSpace(tx.SetID)) != "" {
					groupTxs = append(groupTxs, tx)
				}
			}
		}

		segs = append(segs, fmt.Sprintf("GS*FA*%s*%s*%s*%s*%s*X*%s", gsSender, gsReceiver, d8, t4, gsCtrl, gsVer))
		stSeq++
		stCtrl := fmt.Sprintf("%04d", stSeq)
		stStartIdx := len(segs)
		segs = append(segs, fmt.Sprintf("ST*997*%s", stCtrl))
		segs = append(segs, fmt.Sprintf("AK1*%s*%s", funcID, gsCtrl))
		for _, tx := range groupTxs {
			setID := sanitizeX12Field(strings.TrimSpace(tx.SetID))
			ctrl := sanitizeX12Field(strings.TrimSpace(tx.ControlNumber))
			if ctrl == "" {
				ctrl = "0001"
			}
			segs = append(segs, fmt.Sprintf("AK2*%s*%s", setID, ctrl))
			segs = append(segs, "AK5*A")
		}
		txCount := len(groupTxs)
		if txCount == 0 {
			segs = append(segs, "AK9*R*0*0*0")
		} else {
			segs = append(segs, fmt.Sprintf("AK9*A*%d*%d*%d", txCount, txCount, txCount))
		}
		stSegCount := (len(segs) - stStartIdx) + 1 // ST through SE inclusive
		segs = append(segs, fmt.Sprintf("SE*%d*%s", stSegCount, stCtrl))
		segs = append(segs, fmt.Sprintf("GE*1*%s", gsCtrl))
	}
	segs = append(segs, fmt.Sprintf("IEA*%d*%s", len(groups), ctrlNum))
	return strings.Join(segs, "~\r\n") + "~\r\n"
}
