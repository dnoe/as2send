package main

import (
	"bufio"
	"encoding/json"
	"strings"
	"testing"
)

func TestExplainAS2DispositionAllAndMCPErrors(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"automatic-action/MDN-sent-automatically; processed", "accepted cleanly"},
		{"processed/Error: authentication-failed", "authentication-failed"},
		{"processed/Error: decryption-failed", "decryption-failed"},
		{"processed/Error: integrity-check-failed", "integrity-check-failed"},
		{"processed/Error: unexpected-processing-error", "unexpected-processing-error"},
		{"processed/Warning: duplicate-document", "warning"},
		{"failed/Failure: unknown-custom", "RFC 4130"},
	}
	for _, tc := range cases {
		if got := explainAS2Disposition(tc.in); !strings.Contains(strings.ToLower(got), strings.ToLower(tc.want)) {
			t.Fatalf("explainAS2Disposition(%q) = %q, want substring %q", tc.in, got, tc.want)
		}
	}

	for _, raw := range []string{
		`{bad`,
		`{"name":"no_such_tool","arguments":{}}`,
		`{"name":"as2_inspect_cert","arguments":{"pem":"not-a-pem"}}`,
		`{"name":"as2_conformance","arguments":{"host":"http://127.0.0.1:1","filter":"plain"}}`,
	} {
		if r := handleMCPToolCall(json.RawMessage(raw)); r["isError"] != true {
			t.Fatalf("expected isError=true for %s, got %+v", raw, r)
		}
	}

	// Overlong line in readMCPLine + cmdMCP error responses
	if _, tooLong, err := readMCPLine(bufio.NewReader(strings.NewReader(strings.Repeat("a", 128)+"\n")), 16); err != nil || !tooLong {
		t.Fatalf("expected tooLong=true err=nil, got tooLong=%v err=%v", tooLong, err)
	}
	var out strings.Builder
	_ = cmdMCP(strings.NewReader("{bad json}\n"+strings.Repeat("x", maxMCPLineBytes+10)+"\n"), &out, nil)
	if !strings.Contains(out.String(), "-32700") || !strings.Contains(out.String(), "-32600") {
		t.Fatalf("expected JSON-RPC parse/length errors, got %s", out.String())
	}

	// writeFileSafe errors
	if err := writeFileSafe("/nonexistent_dir_xyz/file.bin", []byte("x"), 0600, false); err == nil {
		t.Fatal("expected writeFileSafe error on nonexistent dir")
	}
	// handleMCPToolCall valid in-process conformance + explain disposition
	rExp := handleMCPToolCall(json.RawMessage(`{"name":"as2_explain_disposition","arguments":{"disposition":"processed"}}`))
	if rExp["isError"] != false {
		t.Fatalf("expected isError=false, got %+v", rExp)
	}
	rConf := handleMCPToolCall(json.RawMessage(`{"name":"as2_conformance","arguments":{"filter":"^V01"}}`))
	if rConf["isError"] != false {
		t.Fatalf("expected in-process as2_conformance success, got %+v", rConf)
	}
	// Quick CLI flag-validation error coverage for cmdLoopback, cmdKeygen, cmdX12, cmdMIC, cmdVerifyMDN.
	var errOut strings.Builder
	if rc := cmdLoopback([]string{"extra-pos"}, nil, &out, &errOut); rc != 2 {
		t.Fatalf("expected rc=2, got %d", rc)
	}
	if rc := cmdLoopback([]string{"--cipher", "bogus"}, nil, &out, &errOut); rc != 2 {
		t.Fatalf("expected rc=2, got %d", rc)
	}
	if rc := cmdLoopback([]string{"--hash", "md4"}, nil, &out, &errOut); rc != 2 {
		t.Fatalf("expected rc=2, got %d", rc)
	}
	if rc := cmdLoopback([]string{"--file", "/nonexistent_file_xyz"}, nil, &out, &errOut); rc != 2 && rc != 1 {
		t.Fatalf("expected nonzero rc, got %d", rc)
	}
	if rc := cmdKeygen([]string{"--bits", "512"}, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for invalid RSA key bits")
	}
	if rc := cmdKeygen([]string{"--out-dir", "/nonexistent_dir_xyz/sub", "--cn", "x"}, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for unwritable out-dir")
	}
	if rc := cmdX12([]string{"/nonexistent_x12_xyz"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing x12 file")
	}
	if rc := cmdMIC([]string{"--alg", "md4"}, strings.NewReader("hi"), &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for invalid mic alg")
	}
	if rc := cmdVerifyMDN([]string{"--file", "/nonexistent_mdn_xyz"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing mdn file")
	}
	if rc := cmdSend([]string{"--url", "http://127.0.0.1:1", "--from", "A", "--to", "B", "--cipher", "bogus"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for bogus cipher")
	}
	if rc := cmdSend([]string{"--url", "http://127.0.0.1:1", "--from", "A", "--to", "B", "--hash", "md4"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for bogus hash")
	}
	if rc := cmdSend([]string{"--url", "http://127.0.0.1:1", "--from", "A", "--to", "B", "--file", "/nonexistent_send_xyz"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing file")
	}
	if rc := cmdSend([]string{"--url", "http://127.0.0.1:1", "--from", "A", "--to", "B", "--encrypt=true"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing partner cert")
	}
	if rc := cmdSend([]string{"--from", "A", "--to", "B"}, nil, &out, &errOut); rc != 2 {
		t.Fatalf("expected rc=2 for missing url, got %d", rc)
	}
	if rc := cmdVerifyMDN([]string{"--file", "-"}, strings.NewReader("not-an-mdn"), &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for invalid mdn on stdin")
	}
	if rc := cmdMIC([]string{"--file", "/nonexistent_mic_xyz"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing mic file")
	}
	if rc := cmdCertInfo([]string{"/nonexistent_cert_xyz"}, nil, &out, &errOut); rc == 0 {
		t.Fatal("expected nonzero rc for missing cert file")
	}
	if _, err := readInput("-", strings.NewReader("hi")); err != nil {
		t.Fatalf("readInput stdin err: %v", err)
	}
	if _, err := readInput("/nonexistent_read_xyz", nil); err == nil {
		t.Fatal("expected readInput error on missing file")
	}
	if rc := run([]string{"unknown-subcommand"}, nil, &out, &errOut); rc != 2 {
		t.Fatalf("expected rc=2 for unknown subcommand, got %d", rc)
	}
	if rc := run([]string{"version"}, nil, &out, &errOut); rc != 0 {
		t.Fatalf("expected rc=0 for version, got %d", rc)
	}
}
