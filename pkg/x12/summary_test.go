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
	if !ok || !longSum.SegmentsTruncated || len(longSum.Segments) != maxTokenizedSegments || longSum.TotalSegments != maxTokenizedSegments {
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
		Transactions: []TransactionSet{{SetID: ""}},
	}
	edgeAck := Synthesize997(edge)
	edgeParsed, ok := ParseSummary([]byte(edgeAck))
	if !ok || edgeParsed.ISA.ControlVersion != "00501" || edgeParsed.ISA.ControlNumber != "000000042" {
		t.Fatalf("unexpected edge Synthesize997 parse: ok=%v sum=%+v", ok, edgeParsed)
	}
	longCtrl := &Summary{
		ISA: ISAEnvelope{
			ControlNumber: "1234567890123",
		},
	}
	if got := Synthesize997(longCtrl); !strings.Contains(got, "*123456789*0*P*>~") {
		t.Fatalf("expected truncated 9-digit ISA control number, got %s", got)
	}
}
