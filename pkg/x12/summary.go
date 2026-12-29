package x12

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	maxTokenizedSegments   = 250
	maxSummaryInterchanges = 50
	maxSummaryGroups       = 100
	maxSummaryTransactions = 250
	maxSummaryWarnings     = 100
	MaxSummaryJSONBytes    = 128 * 1024
)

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
	FunctionalID   string `json:"functional_id"`
	AppSender      string `json:"app_sender"`
	AppReceiver    string `json:"app_receiver"`
	Date           string `json:"date"`
	ControlNumber  string `json:"control_number"`
	Version        string `json:"version"`
	interchangeIdx int
	hasWarning     bool
	closed         bool
}

type TransactionSet struct {
	SetID         string `json:"set_id"`
	ControlNumber string `json:"control_number"`
	SegmentCount  int    `json:"segment_count"`
	ReferenceID   string `json:"reference_id,omitempty"` // e.g. BEG03 PO#, BIG02 Invoice#, BSN02 Shipment#, AK102
	groupIdx      int
	hasWarning    bool
	closed        bool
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
	SummaryTruncated  bool             `json:"summary_truncated,omitempty"`
	Segments          []Segment        `json:"segments,omitempty"`
	Warnings          []string         `json:"warnings,omitempty"`
}

func isDisallowedX12Delim(b byte) bool {
	return b <= ' ' || b >= 0x7f || (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isDisallowedSegTerm(b byte) bool {
	if b == '\n' || b == '\r' {
		return false
	}
	return isDisallowedX12Delim(b)
}

// detectISADelimiters validates ISA delimiter characters and field widths before accepting X12.
// Supports ERPs that omit trailing space padding in ISA06/ISA08 while rejecting plain prose.
func detectISADelimiters(trimmed []byte) (elemSep, repSep, compSep, segTerm byte, controlVersion string, ok bool) {
	if len(trimmed) < 30 || !bytes.HasPrefix(trimmed, []byte("ISA")) {
		return 0, 0, 0, 0, "", false
	}
	elemSep = trimmed[3]
	if isDisallowedX12Delim(elemSep) {
		return 0, 0, 0, 0, "", false
	}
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
	fieldLen := func(fieldIdx int) int {
		return sepPositions[fieldIdx] - sepPositions[fieldIdx-1] - 1
	}
	// Enforce X12 ISA field widths (allowing unpadded ISA02/04/06/08, exact widths for qualifiers/dates/controls).
	if fieldLen(1) != 2 || fieldLen(2) < 1 || fieldLen(2) > 10 ||
		fieldLen(3) != 2 || fieldLen(4) < 1 || fieldLen(4) > 10 ||
		fieldLen(5) != 2 || fieldLen(6) < 1 || fieldLen(6) > 15 ||
		fieldLen(7) != 2 || fieldLen(8) < 1 || fieldLen(8) > 15 ||
		fieldLen(9) != 6 || fieldLen(10) != 4 ||
		fieldLen(11) != 1 || fieldLen(12) != 5 ||
		fieldLen(13) != 9 || fieldLen(14) != 1 || fieldLen(15) != 1 {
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
	// In 00501 and earlier, ISA11 'U' is the legacy Interchange Control Standards ID, not a repetition separator.
	if controlVersion != "" && controlVersion <= "00501" && repSep == 'U' {
		repSep = 0
	}
	isa16Pos := sepPositions[15] + 1
	if isa16Pos+1 >= len(trimmed) {
		return 0, 0, 0, 0, "", false
	}
	compSep = trimmed[isa16Pos]
	segTerm = trimmed[isa16Pos+1]
	if isDisallowedX12Delim(compSep) || isDisallowedSegTerm(segTerm) {
		return 0, 0, 0, 0, "", false
	}
	if elemSep == compSep || elemSep == segTerm || compSep == segTerm {
		return 0, 0, 0, 0, "", false
	}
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
	activeGroupIdx := -1
	activeGroupTxCount := 0
	activeICIdx := -1
	activeICGroupCount := 0

	pos := 0
	n := len(trimmed)
	for pos < n {
		for pos < n && (trimmed[pos] == '\r' || trimmed[pos] == '\n') {
			pos++
		}
		if pos >= n {
			break
		}
		// Re-detect delimiters when a new ISA interchange begins after a previous IEA.
		if activeICIdx == -1 && len(sum.Interchanges) > 0 && bytes.HasPrefix(trimmed[pos:], []byte("ISA")) {
			if e2, r2, c2, s2, _, ok2 := detectISADelimiters(trimmed[pos:]); ok2 {
				elemSep, repSep, compSep, segTerm = e2, r2, c2, s2
			}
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
			case "ISA", "GS", "ST", "BEG", "BIG", "BSN", "AK1", "SE", "GE", "IEA":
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
			if len(sum.Interchanges) < maxSummaryInterchanges {
				sum.Interchanges = append(sum.Interchanges, isa)
				activeICIdx = len(sum.Interchanges) - 1
			} else {
				sum.SummaryTruncated = true
				activeICIdx = -1
			}
			activeICGroupCount = 0
		case "GS":
			g := GSEnvelope{
				FunctionalID:   elemAt(parts, 1),
				AppSender:      elemAt(parts, 2),
				AppReceiver:    elemAt(parts, 3),
				Date:           elemAt(parts, 4),
				ControlNumber:  strings.TrimSpace(elemAt(parts, 6)),
				Version:        elemAt(parts, 8),
				interchangeIdx: activeICIdx,
			}
			if len(sum.Groups) < maxSummaryGroups {
				sum.Groups = append(sum.Groups, g)
				activeGroupIdx = len(sum.Groups) - 1
			} else {
				sum.SummaryTruncated = true
				activeGroupIdx = -1
			}
			activeGroupTxCount = 0
			if activeICIdx >= 0 {
				activeICGroupCount++
			}
		case "ST":
			tx := TransactionSet{
				SetID:         elemAt(parts, 1),
				ControlNumber: strings.TrimSpace(elemAt(parts, 2)),
				groupIdx:      activeGroupIdx,
			}
			if len(sum.Transactions) < maxSummaryTransactions {
				sum.Transactions = append(sum.Transactions, tx)
				activeTx = &sum.Transactions[len(sum.Transactions)-1]
			} else {
				sum.SummaryTruncated = true
				activeTx = nil
			}
			activeTxActualSegs = 1
			if activeGroupIdx >= 0 {
				activeGroupTxCount++
			}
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
				activeTx.closed = true
				if cnt, err := strconv.Atoi(strings.TrimSpace(elemAt(parts, 1))); err == nil {
					activeTx.SegmentCount = cnt
					if cnt != activeTxActualSegs {
						activeTx.hasWarning = true
						sum.Warnings = append(sum.Warnings, fmt.Sprintf("ST %s SE01 count=%d actual=%d", activeTx.ControlNumber, cnt, activeTxActualSegs))
					}
				} else {
					activeTx.hasWarning = true
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("ST %s invalid SE01 count %q", activeTx.ControlNumber, elemAt(parts, 1)))
				}
				seCtrl := strings.TrimSpace(elemAt(parts, 2))
				if seCtrl != "" && activeTx.ControlNumber != "" && seCtrl != activeTx.ControlNumber {
					activeTx.hasWarning = true
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("ST02 (%s) != SE02 (%s)", activeTx.ControlNumber, seCtrl))
				}
				activeTx = nil
				activeTxActualSegs = 0
			}
		case "GE":
			if activeTx != nil {
				activeTx.hasWarning = true
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed ST %s before GE", activeTx.ControlNumber))
				activeTx = nil
				activeTxActualSegs = 0
			}
			if activeGroupIdx >= 0 {
				g := &sum.Groups[activeGroupIdx]
				g.closed = true
				if cnt, err := strconv.Atoi(strings.TrimSpace(elemAt(parts, 1))); err != nil || cnt != activeGroupTxCount {
					g.hasWarning = true
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("GS %s GE01 count=%s actual=%d", g.ControlNumber, strings.TrimSpace(elemAt(parts, 1)), activeGroupTxCount))
				}
				geCtrl := strings.TrimSpace(elemAt(parts, 2))
				if geCtrl != g.ControlNumber {
					g.hasWarning = true
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("GS06 (%s) != GE02 (%s)", g.ControlNumber, geCtrl))
				}
				activeGroupIdx = -1
				activeGroupTxCount = 0
			}
		case "IEA":
			if activeTx != nil {
				activeTx.hasWarning = true
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed ST %s before IEA", activeTx.ControlNumber))
				activeTx = nil
				activeTxActualSegs = 0
			}
			if activeGroupIdx >= 0 {
				sum.Groups[activeGroupIdx].hasWarning = true
				sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed GS %s before IEA", sum.Groups[activeGroupIdx].ControlNumber))
				activeGroupIdx = -1
				activeGroupTxCount = 0
			}
			if activeICIdx >= 0 {
				ic := sum.Interchanges[activeICIdx]
				if cnt, err := strconv.Atoi(strings.TrimSpace(elemAt(parts, 1))); err != nil || cnt != activeICGroupCount {
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("ISA %s IEA01 count=%s actual=%d", ic.ControlNumber, strings.TrimSpace(elemAt(parts, 1)), activeICGroupCount))
				}
				ieaCtrl := strings.TrimSpace(elemAt(parts, 2))
				if ieaCtrl != ic.ControlNumber {
					sum.Warnings = append(sum.Warnings, fmt.Sprintf("ISA13 (%s) != IEA02 (%s)", ic.ControlNumber, ieaCtrl))
				}
				activeICIdx = -1
				activeICGroupCount = 0
			}
		}
	}

	if activeTx != nil {
		activeTx.hasWarning = true
		sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed ST %s (missing SE)", activeTx.ControlNumber))
	}
	if activeGroupIdx >= 0 {
		sum.Groups[activeGroupIdx].hasWarning = true
		sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed GS %s (missing GE)", sum.Groups[activeGroupIdx].ControlNumber))
	}
	if activeICIdx >= 0 {
		sum.Warnings = append(sum.Warnings, fmt.Sprintf("unclosed ISA %s (missing IEA)", sum.Interchanges[activeICIdx].ControlNumber))
	}

	if len(sum.Warnings) > maxSummaryWarnings {
		sum.Warnings = sum.Warnings[:maxSummaryWarnings]
		sum.SummaryTruncated = true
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
	var b strings.Builder
	b.Grow(15)
	for i := 0; i < len(s) && b.Len() < 15; i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		}
	}
	for b.Len() < 15 {
		b.WriteByte(' ')
	}
	return b.String()
}

func sanitizeX12Field(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '*', '>', '~', '^', '\r', '\n':
			continue
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Synthesize997 builds a clean ANSI X12 997 Functional Acknowledgment for a parsed Summary.
// Returns "" when there are no groups or only functional acknowledgment (FA/997/999) groups.
func Synthesize997(sum *Summary) string {
	if sum == nil || len(sum.Groups) == 0 {
		return ""
	}
	// Scope synthesis to the first interchange containing non-FA groups (ASC X12.22).
	targetIC := -1
	var ackGroups []struct {
		idx int
		g   GSEnvelope
		txs []TransactionSet
	}
	for gi, g := range sum.Groups {
		if targetIC >= 0 && g.interchangeIdx != targetIC {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(g.FunctionalID), "FA") {
			continue
		}
		var groupTxs []TransactionSet
		sawFA := false
		for _, tx := range sum.Transactions {
			if tx.groupIdx == gi {
				setID := sanitizeX12Field(strings.TrimSpace(tx.SetID))
				if setID == "997" || setID == "999" {
					sawFA = true
					continue
				}
				if setID != "" {
					groupTxs = append(groupTxs, tx)
				}
			}
		}
		if sawFA && len(groupTxs) == 0 {
			continue
		}
		if targetIC < 0 {
			targetIC = g.interchangeIdx
		}
		ackGroups = append(ackGroups, struct {
			idx int
			g   GSEnvelope
			txs []TransactionSet
		}{idx: gi, g: g, txs: groupTxs})
	}
	if len(ackGroups) == 0 {
		return ""
	}

	isa := sum.ISA
	if targetIC >= 0 && targetIC < len(sum.Interchanges) {
		isa = sum.Interchanges[targetIC]
	}

	now := time.Now().UTC()
	d6 := now.Format("060102")
	d8 := now.Format("20060102")
	t4 := now.Format("1504")

	senderQual := sanitizeX12Field(strings.TrimSpace(isa.ReceiverQual))
	if len(senderQual) != 2 {
		senderQual = "ZZ"
	}
	receiverQual := sanitizeX12Field(strings.TrimSpace(isa.SenderQual))
	if len(receiverQual) != 2 {
		receiverQual = "ZZ"
	}
	ctrlNum := sanitizeX12Field(strings.TrimSpace(isa.ControlNumber))
	if len(ctrlNum) < 9 {
		ctrlNum = strings.Repeat("0", 9-len(ctrlNum)) + ctrlNum
	} else if len(ctrlNum) > 9 {
		ctrlNum = ctrlNum[:9]
	}
	ver := sanitizeX12Field(strings.TrimSpace(isa.ControlVersion))
	if len(ver) != 5 {
		ver = "00501"
	}
	repSep := "^"
	if ver <= "00501" {
		repSep = "U"
	}
	usage := sanitizeX12Field(strings.TrimSpace(isa.UsageIndicator))
	if len(usage) != 1 {
		usage = "P"
	}

	isaSenderID := sanitizeX12Field(isa.ReceiverID)
	isaReceiverID := sanitizeX12Field(isa.SenderID)

	var segs []string
	segs = append(segs, fmt.Sprintf("ISA*00*          *00*          *%s*%s*%s*%s*%s*%s*%s*%s*%s*0*%s*>",
		senderQual, pad15(isaSenderID), receiverQual, pad15(isaReceiverID), d6, t4, repSep, ver, ctrlNum, usage))

	stSeq := 0
	for i, ag := range ackGroups {
		g := ag.g
		gsSender := sanitizeX12Field(strings.TrimSpace(isa.ReceiverID))
		gsReceiver := sanitizeX12Field(strings.TrimSpace(isa.SenderID))
		funcID := "PO"
		gsCtrl := fmt.Sprintf("%d", i+1)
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
			// Strip HIPAA/TR3 implementation guide suffixes (e.g., 005010X222A1 -> 005010).
			if len(v) > 6 {
				v = v[:6]
			}
			gsVer = v
		}

		segs = append(segs, fmt.Sprintf("GS*FA*%s*%s*%s*%s*%s*X*%s", gsSender, gsReceiver, d8, t4, gsCtrl, gsVer))
		stSeq++
		stCtrl := fmt.Sprintf("%04d", stSeq)
		stStartIdx := len(segs)
		segs = append(segs, fmt.Sprintf("ST*997*%s", stCtrl))
		segs = append(segs, fmt.Sprintf("AK1*%s*%s", funcID, gsCtrl))
		accepted := 0
		for _, tx := range ag.txs {
			setID := sanitizeX12Field(strings.TrimSpace(tx.SetID))
			ctrl := sanitizeX12Field(strings.TrimSpace(tx.ControlNumber))
			if ctrl == "" {
				ctrl = "0001"
			}
			segs = append(segs, fmt.Sprintf("AK2*%s*%s", setID, ctrl))
			if tx.hasWarning || !tx.closed {
				segs = append(segs, "AK5*R")
			} else {
				accepted++
				segs = append(segs, "AK5*A")
			}
		}
		txCount := len(ag.txs)
		ak9Code := "A"
		switch {
		case txCount == 0 || g.hasWarning || accepted == 0:
			ak9Code = "R"
		case accepted < txCount:
			ak9Code = "P"
		}
		segs = append(segs, fmt.Sprintf("AK9*%s*%d*%d*%d", ak9Code, txCount, txCount, accepted))
		stSegCount := (len(segs) - stStartIdx) + 1 // ST through SE inclusive
		segs = append(segs, fmt.Sprintf("SE*%d*%s", stSegCount, stCtrl))
		segs = append(segs, fmt.Sprintf("GE*1*%s", gsCtrl))
	}
	segs = append(segs, fmt.Sprintf("IEA*%d*%s", len(ackGroups), ctrlNum))
	return strings.Join(segs, "~\r\n") + "~\r\n"
}
