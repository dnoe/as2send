package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/dnoe/as2send/pkg/conformance"
)

const maxMCPLineBytes = 8 * 1024 * 1024

type mcpReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func readMCPLine(br *bufio.Reader, maxLen int) ([]byte, bool, error) {
	var buf bytes.Buffer
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if buf.Len()+len(chunk) > maxLen {
				tooLong = true
				buf.Reset()
			} else {
				buf.Write(chunk)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf.Bytes(), tooLong, err
	}
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "as2_inspect_cert",
			"description": "Inspect an X.509 PEM certificate (expiry, key algorithm/strength, subject, SANs) offline.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"pem"},
				"properties": map[string]any{
					"pem": map[string]any{"type": "string", "description": "X.509 PEM certificate contents."},
				},
			},
		},
		{
			"name":        "as2_explain_disposition",
			"description": "Explain an RFC 4130 AS2 MDN disposition string offline.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"disposition"},
				"properties": map[string]any{
					"disposition": map[string]any{"type": "string", "description": "AS2 Disposition header value."},
				},
			},
		},
		{
			"name":        "as2_conformance",
			"description": "Run built-in offline RFC 4130 AS2 conformance tests in-process (or against an explicit remote host if specified).",
			"inputSchema": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"host":   map[string]any{"type": "string", "description": "Optional remote loopback host URL. Omit to run 100% offline in-process."},
					"filter": map[string]any{"type": "string", "description": "Optional regex matching conformance vector IDs to run."},
				},
			},
		},
	}
}

func explainAS2Disposition(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.Contains(d, "processed") && !strings.Contains(d, "error") && !strings.Contains(d, "warning"):
		return "processed: Message was received, decrypted, verified, and accepted cleanly by the trading partner."
	case strings.Contains(d, "authentication-failed"):
		return "authentication-failed: AS2 partner signature verification failed. Check partner signing certificate and rollover status."
	case strings.Contains(d, "decryption-failed"):
		return "decryption-failed: Partner could not decrypt the S/MIME envelope. Confirm recipient encryption certificate matches the active station key."
	case strings.Contains(d, "integrity-check-failed"):
		return "integrity-check-failed: Computed MIC does not match signed message content. Check CRLF canonicalization or proxy re-encoding."
	case strings.Contains(d, "unexpected-processing-error"):
		return "unexpected-processing-error: Partner encountered an internal processing error. Retry with the same Message-ID after checking partner logs."
	case strings.Contains(d, "warning"):
		return "processed/warning: Message was accepted with a non-fatal warning (for example duplicate Message-ID or unsupported optional header)."
	default:
		return "Disposition: " + strings.TrimSpace(raw) + " (verify RFC 4130 / RFC 3798 disposition modifiers)."
	}
}

func handleMCPToolCall(rawParams json.RawMessage) map[string]any {
	var p struct {
		Name      string `json:"name"`
		Arguments struct {
			PEM         string `json:"pem"`
			Disposition string `json:"disposition"`
			Host        string `json:"host"`
			Filter      string `json:"filter"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return mcpTextResult("invalid arguments JSON: "+err.Error(), true)
	}
	var out, errBuf bytes.Buffer
	var rc int
	switch p.Name {
	case "as2_inspect_cert":
		rc = cmdCertInfo([]string{"--json", "-"}, strings.NewReader(p.Arguments.PEM), &out, &errBuf)
		if rc != 0 && strings.Contains(errBuf.String(), "flag provided but not defined") {
			out.Reset()
			errBuf.Reset()
			rc = cmdCertInfo([]string{"-"}, strings.NewReader(p.Arguments.PEM), &out, &errBuf)
		}
	case "as2_explain_disposition":
		return mcpTextResult(explainAS2Disposition(p.Arguments.Disposition), false)
	case "as2_conformance":
		host := strings.TrimSpace(p.Arguments.Host)
		filter := strings.TrimSpace(p.Arguments.Filter)
		if host != "" {
			args := []string{"--json", "--host", host}
			if filter != "" {
				args = append(args, "--filter", filter)
			}
			rc = cmdConformance(args, &out, &errBuf)
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			rep, err := conformance.RunInProcess(ctx, conformance.Config{
				Filter:  filter,
				Timeout: 60 * time.Second,
			})
			if err != nil {
				return mcpTextResult("conformance suite error: "+err.Error(), true)
			}
			writeJSON(&out, rep)
			if rep.Failed > 0 {
				rc = 1
			}
		}
	default:
		return mcpTextResult("unknown tool: "+p.Name, true)
	}
	text := strings.TrimSpace(out.String())
	if text == "" {
		text = strings.TrimSpace(errBuf.String())
	} else if errBuf.Len() > 0 && rc != 0 {
		text = text + "\n" + strings.TrimSpace(errBuf.String())
	}
	return mcpTextResult(text, rc != 0)
}

func mcpTextResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func cmdMCP(stdin io.Reader, stdout, _ io.Writer) int {
	br := bufio.NewReaderSize(stdin, 64*1024)
	enc := json.NewEncoder(stdout)
	for {
		rawLine, tooLong, err := readMCPLine(br, maxMCPLineBytes)
		if tooLong {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "request exceeds maximum line size"}})
			if err == nil {
				continue
			}
		}
		if len(rawLine) > 0 {
			line := bytes.TrimSpace(rawLine)
			if len(line) > 0 {
				var req mcpReq
				if uErr := json.Unmarshal(line, &req); uErr != nil {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
				} else if req.JSONRPC != "2.0" {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32600, "message": `jsonrpc must be "2.0"`}})
				} else if len(req.ID) > 0 && string(req.ID) != "null" {
					switch req.Method {
					case "initialize":
						_ = enc.Encode(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"protocolVersion": "2024-11-05",
								"serverInfo":      map[string]any{"name": "as2send", "version": strings.TrimPrefix(version, "v")},
								"capabilities":    map[string]any{"tools": map[string]any{}},
							},
						})
					case "ping":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
					case "tools/list":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": mcpToolDefinitions()}})
					case "tools/call":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": handleMCPToolCall(req.Params)})
					default:
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return 1
		}
	}
	return 0
}
