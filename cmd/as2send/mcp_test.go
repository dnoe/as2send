package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_MCP(t *testing.T) {
	dir := t.TempDir()
	certPath := filepath.Join(dir, "station.pem")
	keyPath := filepath.Join(dir, "station.key")
	var kgOut, kgErr bytes.Buffer
	if rc := run([]string{"keygen", "--cn", "mcp-test-station", "--days", "90", "--out-cert", certPath, "--out-key", keyPath}, nil, &kgOut, &kgErr); rc != 0 {
		t.Fatalf("keygen failed (%d): %s", rc, kgErr.String())
	}
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}

	reqs := []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "ping"},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{
			"name":      "as2_inspect_cert",
			"arguments": map[string]any{"pem": string(certPEM)},
		}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{
			"name":      "as2_explain_disposition",
			"arguments": map[string]any{"disposition": "automatic-action/MDN-sent-automatically; processed/error: integrity-check-failed"},
		}},
	}
	var inBuf bytes.Buffer
	for _, r := range reqs {
		b, _ := json.Marshal(r)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	var out, errBuf bytes.Buffer
	if rc := run([]string{"mcp"}, &inBuf, &out, &errBuf); rc != 0 {
		t.Fatalf("mcp exit=%d stderr=%s", rc, errBuf.String())
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses (notification ignored), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], `"name":"as2send"`) {
		t.Fatalf("unexpected initialize result: %s", lines[0])
	}
	if !strings.Contains(lines[2], "as2_inspect_cert") || !strings.Contains(lines[2], "as2_explain_disposition") || !strings.Contains(lines[2], "as2_conformance") {
		t.Fatalf("tools/list missing expected tools: %s", lines[2])
	}
	if !strings.Contains(lines[3], `"isError":false`) || !strings.Contains(lines[3], "mcp-test-station") {
		t.Fatalf("as2_inspect_cert failed: %s", lines[3])
	}
	if !strings.Contains(lines[4], `"isError":false`) || !strings.Contains(lines[4], "integrity-check-failed") {
		t.Fatalf("as2_explain_disposition failed: %s", lines[4])
	}
}

type forbiddenRoundTripper struct {
	t *testing.T
}

func (f forbiddenRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	f.t.Errorf("unexpected outbound network request attempted: %s %s", r.Method, r.URL.String())
	return nil, errors.New("external network dialing forbidden in offline MCP test")
}

func TestCLI_MCP_ConformanceOfflineZeroNetwork(t *testing.T) {
	origTransport := http.DefaultTransport
	http.DefaultTransport = forbiddenRoundTripper{t: t}
	t.Cleanup(func() { http.DefaultTransport = origTransport })

	req := map[string]any{
		"jsonrpc": "2.0",
		"id":      42,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "as2_conformance",
			"arguments": map[string]any{},
		},
	}
	b, _ := json.Marshal(req)
	var out, errBuf bytes.Buffer
	if rc := run([]string{"mcp"}, bytes.NewReader(append(b, '\n')), &out, &errBuf); rc != 0 {
		t.Fatalf("mcp exit=%d stderr=%s", rc, errBuf.String())
	}

	var resp struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &resp); err != nil {
		t.Fatalf("decode MCP response: %v (raw=%s)", err, out.String())
	}
	if resp.Result.IsError {
		t.Fatalf("expected offline as2_conformance to succeed, got error: %s", out.String())
	}
	if len(resp.Result.Content) == 0 {
		t.Fatalf("empty MCP content: %s", out.String())
	}
	var rep struct {
		Target  string `json:"target"`
		Passed  int    `json:"passed"`
		Failed  int    `json:"failed"`
		Skipped int    `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(resp.Result.Content[0].Text), &rep); err != nil {
		t.Fatalf("decode conformance report JSON: %v (text=%s)", err, resp.Result.Content[0].Text)
	}
	if rep.Target != "in-process" || rep.Passed != 20 || rep.Failed != 0 {
		t.Fatalf("unexpected offline conformance report: %+v", rep)
	}
}

func TestCLI_SendRejectsSignedMDNWithoutPartnerCert(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"send", "--url", "http://127.0.0.1:1", "--to", "ST", "--encrypt=false"}, nil, &out, &errBuf); rc != 2 {
		t.Fatalf("expected exit 2 when --encrypt=false omits --partner-cert with signed MDN, got rc=%d stderr=%s", rc, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "--partner-cert is required") {
		t.Fatalf("unexpected stderr: %s", errBuf.String())
	}
}
