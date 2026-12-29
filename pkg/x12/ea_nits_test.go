package x12

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNITDZZ_BoundedSummary(t *testing.T) {
	isa := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261215*1200*^*00501*000000101*0*P*>~"
	gs := "GS*PO*SENDER*RECEIVER*20261215*1200*101*X*005010~"
	var b strings.Builder
	b.WriteString(isa)
	b.WriteString(gs)
	for i := 0; i < 50000; i++ {
		b.WriteString("ST*850*1~")
	}
	sum, ok := ParseSummary([]byte(b.String()))
	if !ok || sum == nil {
		t.Fatal("expected summary")
	}
	if !sum.SummaryTruncated {
		t.Fatal("expected SummaryTruncated=true")
	}
	if len(sum.Transactions) > maxSummaryTransactions {
		t.Fatalf("transactions exceeded cap: %d", len(sum.Transactions))
	}
	if len(sum.Warnings) > maxSummaryWarnings {
		t.Fatalf("warnings exceeded cap: %d", len(sum.Warnings))
	}
	raw, err := json.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) >= 128*1024 {
		t.Fatalf("serialized summary JSON too large: %d bytes", len(raw))
	}
}

func TestNITEAG_Pad15ASCIIBytes(t *testing.T) {
	got := pad15("ééééééééééABCDEFGHIJKLMN")
	if len(got) != 15 {
		t.Fatalf("expected exactly 15 bytes, got %d (%q)", len(got), got)
	}
	for i := 0; i < len(got); i++ {
		if got[i] < 0x20 || got[i] > 0x7e {
			t.Fatalf("non-ASCII byte at %d: 0x%x", i, got[i])
		}
	}
	if got != "ABCDEFGHIJKLMN " {
		t.Fatalf("unexpected pad15 result: %q", got)
	}
}
