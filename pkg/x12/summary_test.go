package x12

import (
	"strings"
	"testing"
)

const testSample850 = "ISA*00*          *00*          *ZZ*ACMEPARTNER    *ZZ*AS2SENDDEMO    *261208*1200*U*00401*000000042*0*P*>~\r\n" +
	"GS*PO*ACMEPARTNER*AS2SENDDEMO*20261208*1200*42*X*004010~\r\n" +
	"ST*850*0001~\r\n" +
	"BEG*00*NE*PO-2026-8841**20261208~\r\n" +
	"PO1*1*10*EA*49.50**VP*SKU-1001~\r\n" +
	"SE*4*0001~\r\n" +
	"GE*1*42~\r\n" +
	"IEA*1*000000042~\r\n"

func TestParseSummary850810856997(t *testing.T) {
	sum, ok := ParseSummary([]byte(testSample850))
	if !ok {
		t.Fatalf("expected X12 detection")
	}
	if sum.ISA.SenderID != "ACMEPARTNER" || sum.ISA.ReceiverID != "AS2SENDDEMO" || sum.ISA.ControlNumber != "000000042" {
		t.Fatalf("unexpected ISA: %+v", sum.ISA)
	}
	if len(sum.Groups) != 1 || sum.Groups[0].FunctionalID != "PO" {
		t.Fatalf("unexpected GS groups: %+v", sum.Groups)
	}
	if len(sum.Transactions) != 1 || sum.Transactions[0].SetID != "850" || sum.Transactions[0].ReferenceID != "PO-2026-8841" || sum.Transactions[0].SegmentCount != 4 {
		t.Fatalf("unexpected transactions: %+v", sum.Transactions)
	}
	if sum.TotalSegments != 8 {
		t.Fatalf("TotalSegments=%d want 8", sum.TotalSegments)
	}

	raw810 := "ISA*00*          *00*          *ZZ*SELLER         *ZZ*BUYER          *261208*1215*U*00401*000000099*0*P*>~\r\n" +
		"GS*IN*SELLER*BUYER*20261208*1215*99*X*004010~\r\n" +
		"ST*810*0001~\r\n" +
		"BIG*20261208*INV-2026-100*20261201*PO-2026-8841~\r\n" +
		"SE*3*0001~\r\n" +
		"GE*1*99~\r\n" +
		"IEA*1*000000099~\r\n"
	sum810, ok := ParseSummary([]byte(raw810))
	if !ok || sum810.Transactions[0].SetID != "810" || sum810.Transactions[0].ReferenceID != "INV-2026-100" {
		t.Fatalf("unexpected 810 summary: %+v", sum810)
	}

	raw856 := "ISA*00*          *00*          *ZZ*SHIPPER        *ZZ*RECEIVER       *261208*1230*U*00401*000000105*0*P*>~\r\n" +
		"GS*SH*SHIPPER*RECEIVER*20261208*1230*105*X*004010~\r\n" +
		"ST*856*0001~\r\n" +
		"BSN*00*ASN-778899*20261208*1230~\r\n" +
		"SE*3*0001~\r\n" +
		"GE*1*105~\r\n" +
		"IEA*1*000000105~\r\n"
	sum856, ok := ParseSummary([]byte(raw856))
	if !ok || sum856.Transactions[0].ReferenceID != "ASN-778899" {
		t.Fatalf("unexpected 856 summary: %+v", sum856)
	}

	raw997 := "ISA*00*          *00*          *ZZ*RECEIVER       *ZZ*SENDER         *261208*1245*U*00401*000000112*0*P*>~\r\n" +
		"GS*FA*RECEIVER*SENDER*20261208*1245*112*X*004010~\r\n" +
		"ST*997*0001~\r\n" +
		"AK1*PO*42~\r\n" +
		"AK9*A*1*1*1~\r\n" +
		"SE*4*0001~\r\n" +
		"GE*1*112~\r\n" +
		"IEA*1*000000112~\r\n"
	sum997, ok := ParseSummary([]byte(raw997))
	if !ok || sum997.Transactions[0].ReferenceID != "42" {
		t.Fatalf("unexpected 997 summary: %+v", sum997)
	}

	// Test truncation over maxTokenizedSegments.
	var many strings.Builder
	many.WriteString("ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261208*1200*U*00401*000000001*0*P*>~\n")
	many.WriteString("GS*PO*SENDER*RECEIVER*20261208*1200*1*X*004010~\nST*850*0001~\n")
	for i := 0; i < 260; i++ {
		many.WriteString("N9*ZZ*LINE~\n")
	}
	many.WriteString("SE*262*0001~\nGE*1*1~\nIEA*1*000000001~")
	longSum, ok := ParseSummary([]byte(many.String()))
	if !ok || !longSum.SegmentsTruncated || len(longSum.Segments) != maxTokenizedSegments || longSum.TotalSegments != 266 {
		t.Fatalf("expected truncated segments cap, got truncated=%v len=%d total=%d", longSum.SegmentsTruncated, len(longSum.Segments), longSum.TotalSegments)
	}

	if _, ok := ParseSummary([]byte(`{"not":"x12"}`)); ok {
		t.Fatalf("expected JSON payload not to match X12")
	}
	if got := elemAt([]string{"ISA"}, -1); got != "" {
		t.Fatalf("expected empty for negative elemAt index, got %q", got)
	}
	if got := elemAt([]string{"ISA"}, 5); got != "" {
		t.Fatalf("expected empty for out-of-bounds elemAt index, got %q", got)
	}

	// Non-standard custom delimiters (|, ^, :, \n segment terminator).
	customISA := "ISA|00|          |00|          |ZZ|SENDER1        |ZZ|RECEIVER1      |261208|1200|^|00501|000000777|0|P|:\n" +
		"GS|PO|SENDER1|RECEIVER1|20261208|1200|777|X|005010\n" +
		"ST|850|0001\nBEG|00|NE|PO-CUSTOM-1\nSE|3|0001\nGE|1|777\nIEA|1|000000777\n"
	csum, ok := ParseSummary([]byte(customISA))
	if !ok || csum.Delimiters.Element != "|" || csum.Delimiters.Segment != "\n" || csum.ISA.ControlNumber != "000000777" {
		t.Fatalf("unexpected custom delimiter summary: %+v", csum)
	}
}

func FuzzParseSummary(f *testing.F) {
	f.Add([]byte(testSample850))
	f.Add([]byte("ISA"))
	f.Add([]byte(`{"json":true}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		sum, ok := ParseSummary(data)
		if ok && sum == nil {
			t.Fatal("ok=true with nil summary")
		}
	})
}

func BenchmarkParseSummary(b *testing.B) {
	raw := []byte(testSample850)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := ParseSummary(raw); !ok {
			b.Fatal("expected valid x12")
		}
	}
}

func TestSynthesize997(t *testing.T) {
	if got := Synthesize997(nil); got != "" {
		t.Fatalf("expected empty string for nil summary, got %q", got)
	}

	sum, ok := ParseSummary([]byte(testSample850))
	if !ok {
		t.Fatal("ParseSummary failed")
	}
	ackRaw := Synthesize997(sum)
	ackSum, ok := ParseSummary([]byte(ackRaw))
	if !ok {
		t.Fatalf("ParseSummary on generated 997 failed:\n%s", ackRaw)
	}
	if len(ackSum.Warnings) > 0 {
		t.Fatalf("Synthesize997 generated warnings: %v\n%s", ackSum.Warnings, ackRaw)
	}
	if ackSum.ISA.SenderID != "AS2SENDDEMO" || ackSum.ISA.ReceiverID != "ACMEPARTNER" {
		t.Fatalf("expected swapped ISA IDs, got sender=%q receiver=%q", ackSum.ISA.SenderID, ackSum.ISA.ReceiverID)
	}
	if len(ackSum.Transactions) != 1 || ackSum.Transactions[0].SetID != "997" {
		t.Fatalf("expected ST 997, got %+v", ackSum.Transactions)
	}

	edge := &Summary{
		ISA: ISAEnvelope{
			SenderQual:     "1",
			SenderID:       "VERYLONGSENDERIDENTIFIER",
			ReceiverQual:   "9",
			ReceiverID:     "SHORT",
			ControlNumber:  "42",
			ControlVersion: "bad",
			UsageIndicator: "",
		},
		Groups:       []GSEnvelope{{FunctionalID: "PO", ControlNumber: "1", Version: "005010"}},
		Transactions: []TransactionSet{{SetID: ""}},
	}
	edgeAck := Synthesize997(edge)
	edgeParsed, ok := ParseSummary([]byte(edgeAck))
	if !ok || edgeParsed.ISA.ControlVersion != "00501" || edgeParsed.ISA.ControlNumber != "000000042" {
		t.Fatalf("unexpected edge Synthesize997 parse: ok=%v sum=%+v", ok, edgeParsed)
	}
	if Synthesize997(&Summary{ISA: ISAEnvelope{ControlNumber: "1"}}) != "" {
		t.Fatalf("expected empty 997 for zero-group summary")
	}
	longCtrl := &Summary{
		ISA: ISAEnvelope{
			ControlNumber: "1234567890123",
		},
		Groups: []GSEnvelope{{FunctionalID: "PO", ControlNumber: "1", Version: "005010"}},
	}
	if got := Synthesize997(longCtrl); !strings.Contains(got, "*123456789*0*P*>~") {
		t.Fatalf("expected truncated 9-digit ISA control number, got %s", got)
	}
}

func TestNIT761LargeMultiGS00401AndCustomDelimiter997(t *testing.T) {
	// 1. 400-segment multi-transaction batch across 2 GS groups and 00401 interchange.
	var b strings.Builder
	b.WriteString("ISA*00*          *00*          *ZZ*ACMEPARTNER    *ZZ*AS2RECEIVER    *261208*1200*U*00401*000000042*0*P*>~\r\n")
	b.WriteString("GS*PO*ACME1*AS22*20261208*1200*42*X*004010~\r\n")
	b.WriteString("ST*850*0001~\r\n")
	b.WriteString("BEG*00*NE*PO-1**20261208~\r\n")
	for i := 0; i < 390; i++ {
		b.WriteString("PO1*1*10*EA*49.50**VP*SKU~\r\n")
	}
	b.WriteString("SE*393*0001~\r\n")
	b.WriteString("GE*1*42~\r\n")
	b.WriteString("GS*SH*ACMESH*AS2SH*20261208*1205*43*X*004010~\r\n")
	b.WriteString("ST*856*0002~\r\n")
	b.WriteString("BSN*00*ASN-99*20261208*1205~\r\n")
	b.WriteString("SE*3*0002~\r\n")
	b.WriteString("GE*1*43~\r\n")
	b.WriteString("GS*IN*EMPTYIN*AS2IN*20261208*1210*44*X*004010~\r\n")
	b.WriteString("GE*0*44~\r\n")
	b.WriteString("IEA*3*000000042~\r\n")

	sum, ok := ParseSummary([]byte(b.String()))
	if !ok {
		t.Fatal("expected ParseSummary ok=true")
	}
	if !sum.SegmentsTruncated || sum.TotalSegments != 404 {
		t.Fatalf("unexpected TotalSegments=%d truncated=%v", sum.TotalSegments, sum.SegmentsTruncated)
	}
	if len(sum.Groups) != 3 || len(sum.Transactions) != 2 {
		t.Fatalf("expected 3 groups & 2 transactions, got groups=%d txs=%d", len(sum.Groups), len(sum.Transactions))
	}
	if sum.Transactions[1].ReferenceID != "ASN-99" || sum.Transactions[1].SegmentCount != 3 {
		t.Fatalf("transaction after 250 segments lost: %+v", sum.Transactions[1])
	}

	ack := Synthesize997(sum)
	ackSum, ackOK := ParseSummary([]byte(ack))
	if !ackOK {
		t.Fatalf("Synthesize997 produced unparseable X12:\n%s", ack)
	}
	if len(ackSum.Groups) != 3 || len(ackSum.Transactions) != 3 {
		t.Fatalf("expected 3 997 functional groups & 3 ST*997 sets, got groups=%d txs=%d\n%s", len(ackSum.Groups), len(ackSum.Transactions), ack)
	}
	if !strings.Contains(ack, "*U*00401*") {
		t.Fatalf("expected ISA11=U for 00401 interchange in:\n%s", ack)
	}
	if !strings.Contains(ack, "AK2*850*0001~") || !strings.Contains(ack, "AK2*856*0002~") || !strings.Contains(ack, "AK9*R*0*0*0~") {
		t.Fatalf("expected AK2*850, AK2*856, and zero-tx AK9*R*0*0*0 in:\n%s", ack)
	}

	// 2. Custom-delimiter interchange containing '*', '>', '\r' in partner IDs must be stripped cleanly.
	custom := "ISA|00|          |00|          |ZZ|ACME*1>2\r\n     |ZZ|AS2*RCV>X      |261208|1200|^|00501|000000099|0|P|:!\r\n" +
		"GS|PO|ACME*1|AS2>2|20261208|1200|99|X|005010!\r\n" +
		"ST|850|00*1>!\r\n" +
		"BEG|00|NE|PO-CUST||20261208!\r\n" +
		"SE|3|00*1>!\r\n" +
		"GE|1|99!\r\n" +
		"IEA|1|000000099!\r\n"
	custSum, ok := ParseSummary([]byte(custom))
	if !ok {
		t.Fatal("custom delimiter ParseSummary failed")
	}
	custAck := Synthesize997(custSum)
	if strings.Contains(custAck, "ACME*1") || strings.Contains(custAck, "AS2>2") || strings.Contains(custAck, "00*1>") {
		t.Fatalf("Synthesize997 failed to strip X12 delimiter chars from custom interchange:\n%s", custAck)
	}
	if _, ok := ParseSummary([]byte(custAck)); !ok {
		t.Fatalf("custom Synthesize997 output unparseable:\n%s", custAck)
	}
}
