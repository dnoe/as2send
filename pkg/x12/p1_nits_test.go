package x12

import (
	"strings"
	"testing"
)

func TestP1NitsX12ProseTrailersAnd997(t *testing.T) {
	// 1. Plain English prose starting with "ISA " must NOT parse as X12 (NIT-CVR).
	prose := "ISA compliance memo for fiscal year 2026 covering sixteen words and more text here for testing."
	if s, ok := ParseSummary([]byte(prose)); ok {
		t.Fatalf("expected English prose not to parse as X12, got %+v", s)
	}

	// 2. Disallowed delimiters (alphanumeric or duplicate elem/comp/seg) must fail.
	badDelim := "ISAa00a          a00a          aZZaSENDER         aZZaRECEIVER       a261209a1200aUa00501a000000001a0aPa>~"
	if _, ok := ParseSummary([]byte(badDelim)); ok {
		t.Fatalf("expected alphanumeric elemSep to fail")
	}
	dupDelim := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000001*0*P**~"
	if _, ok := ParseSummary([]byte(dupDelim)); ok {
		t.Fatalf("expected duplicate elem/comp delim to fail")
	}

	// 3. ISA11='U' in 00501 reports Repetition == "".
	x00501 := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000001*0*P*>~\r\n" +
		"GS*PO*SENDER*RECEIVER*20261209*1200*1*X*005010X222A1~\r\n" +
		"ST*850*0001~\r\nBEG*00*NE*PO-1**20261209~\r\nSE*3*0001~\r\nGE*1*1~\r\nIEA*1*000000001~\r\n"
	sum501, ok := ParseSummary([]byte(x00501))
	if !ok {
		t.Fatalf("expected valid 00501 X12")
	}
	if sum501.Delimiters.Repetition != "" {
		t.Fatalf("expected empty Repetition for 00501 ISA11=U, got %q", sum501.Delimiters.Repetition)
	}
	// GS08 implementation guide suffix must be stripped to 6 chars in Synthesize997.
	ack501 := Synthesize997(sum501)
	if !strings.Contains(ack501, "*X*005010~") {
		t.Fatalf("expected GS08 stripped to 005010, got:\n%s", ack501)
	}

	// 4. Inbound 997-only interchange must NOT synthesize a 997 loop.
	fa997 := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000002*0*P*>~\r\n" +
		"GS*FA*SENDER*RECEIVER*20261209*1200*2*X*005010~\r\n" +
		"ST*997*0001~\r\nAK1*PO*1~\r\nAK9*A*1*1*1~\r\nSE*4*0001~\r\nGE*1*2~\r\nIEA*1*000000002~\r\n"
	faSum, ok := ParseSummary([]byte(fa997))
	if !ok {
		t.Fatalf("expected 997 interchange to parse")
	}
	if got := Synthesize997(faSum); got != "" {
		t.Fatalf("expected empty Synthesize997 for inbound 997, got:\n%s", got)
	}

	// 5. Missing SE / GE / IEA and count mismatches record warnings and emit AK5*R / AK9*R.
	broken := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000003*0*P*>~\r\n" +
		"GS*PO*SENDER*RECEIVER*20261209*1200*3*X*005010~\r\n" +
		"ST*850*0001~\r\nBEG*00*NE*PO-BROKEN**20261209~\r\n"
	bSum, ok := ParseSummary([]byte(broken))
	if !ok || len(bSum.Warnings) < 3 {
		t.Fatalf("expected unclosed ST/GS/ISA warnings, got ok=%v warnings=%v", ok, bSum.Warnings)
	}
	bAck := Synthesize997(bSum)
	if !strings.Contains(bAck, "AK5*R~") || !strings.Contains(bAck, "AK9*R*") {
		t.Fatalf("expected AK5*R and AK9*R for unclosed ST, got:\n%s", bAck)
	}

	// 6. Mismatched GE01/GE02 and IEA01/IEA02 record warnings.
	badTrailers := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000004*0*P*>~\r\n" +
		"GS*PO*SENDER*RECEIVER*20261209*1200*4*X*005010~\r\n" +
		"ST*850*0001~\r\nBEG*00*NE*PO-T**20261209~\r\nSE*9*9999~\r\n" +
		"ST*850*0002~\r\nBEG*00*NE*PO-T2**20261209~\r\nSE*3*0002~\r\n" +
		"GE*5*888~\r\nIEA*2*999999999~\r\n"
	tSum, ok := ParseSummary([]byte(badTrailers))
	if !ok || len(tSum.Warnings) < 4 {
		t.Fatalf("expected SE/GE/IEA mismatch warnings, got warnings=%v", tSum.Warnings)
	}
	tAck := Synthesize997(tSum)
	if !strings.Contains(tAck, "AK5*R~") || !strings.Contains(tAck, "AK5*A~") || !strings.Contains(tAck, "AK9*R*") {
		t.Fatalf("expected AK5*R/A and AK9*R for bad GE group, got:\n%s", tAck)
	}

	// 7. Unclosed ST before GE and before IEA.
	unclosedBeforeGE := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000005*0*P*>~\r\n" +
		"GS*PO*SENDER*RECEIVER*20261209*1200*5*X*005010~\r\n" +
		"ST*850*0001~\r\nGE*1*5~\r\nIEA*1*000000005~\r\n"
	if uSum, ok := ParseSummary([]byte(unclosedBeforeGE)); !ok || len(uSum.Warnings) == 0 {
		t.Fatalf("expected warning for unclosed ST before GE, got %+v", uSum)
	}
	unclosedBeforeIEA := "ISA*00*          *00*          *ZZ*SENDER         *ZZ*RECEIVER       *261209*1200*U*00501*000000006*0*P*>~\r\n" +
		"GS*PO*SENDER*RECEIVER*20261209*1200*6*X*005010~\r\n" +
		"ST*850*0001~\r\nIEA*1*000000006~\r\n"
	if uSum, ok := ParseSummary([]byte(unclosedBeforeIEA)); !ok || len(uSum.Warnings) < 2 {
		t.Fatalf("expected warnings for unclosed ST/GS before IEA, got %+v", uSum)
	}

	// 8. pad15 rune safety & sanitizeX12Field strips '^'.
	if got := pad15("héllo^world"); len([]rune(got)) != 15 {
		t.Fatalf("pad15 rune len=%d want 15", len([]rune(got)))
	}
	if strings.Contains(sanitizeX12Field("A^B*C~D"), "^") {
		t.Fatalf("sanitizeX12Field failed to strip ^")
	}
}
