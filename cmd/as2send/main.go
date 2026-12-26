package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"github.com/dnoe/as2send/internal/certs"
	"github.com/dnoe/as2send/pkg/as2"
	"github.com/dnoe/as2send/pkg/conformance"
	"github.com/dnoe/as2send/pkg/x12"
)

var (
	version = "0.1.0"
	commit  = "dev"
)

const builtInSample850 = "ISA*00*          *00*          *ZZ*AS2SEND        *ZZ*AS2RECEIVER    *261208*1200*U*00501*000000001*0*P*>~\r\n" +
	"GS*PO*AS2SEND*AS2RECEIVER*20261208*1200*1*X*005010~\r\n" +
	"ST*850*0001~\r\n" +
	"BEG*00*NE*PO-CLI-100**20261208~\r\n" +
	"PO1*1*10*EA*49.50**VP*SKU-1001~\r\n" +
	"CTT*1*10~\r\n" +
	"SE*5*0001~\r\n" +
	"GE*1*1~\r\n" +
	"IEA*1*000000001~\r\n"

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}

	switch args[0] {
	case "send":
		return cmdSend(args[1:], stdin, stdout, stderr)
	case "loopback":
		return cmdLoopback(args[1:], stdin, stdout, stderr)
	case "conformance":
		return cmdConformance(args[1:], stdout, stderr)
	case "mic":
		return cmdMIC(args[1:], stdin, stdout, stderr)
	case "verify-mdn":
		return cmdVerifyMDN(args[1:], stdin, stdout, stderr)
	case "x12":
		return cmdX12(args[1:], stdin, stdout, stderr)
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "cert-info":
		return cmdCertInfo(args[1:], stdin, stdout, stderr)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr)
	case "version", "--version", "-v":
		v, c := version, commit
		if v == "0.1.0" && c == "dev" {
			if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				v = bi.Main.Version
			}
		}
		fmt.Fprintf(stdout, "as2send %s (%s)\n", v, c)
		return 0
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	default:
		// Backward-compatible flag-first invocation routes directly to `send`
		// (e.g. `as2send --url https://... --to STATION --partner-cert cert.pem`).
		if strings.HasPrefix(args[0], "-") {
			return cmdSend(args, stdin, stdout, stderr)
		}
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `as2send — Open-source RFC 4130 AS2 EDI CLI & interop toolkit (https://as2hook.dev)

Usage:
  as2send send        --url <url> --to <as2_to> [--partner-cert <pem>] [--file <edi | ->] [flags]
  as2send loopback    [--host https://as2hook.dev] [--file <edi | ->] [--compress] [--inject-lf] [--json]
  as2send conformance [--host https://as2hook.dev] [--url <url> --to <as2_to> --partner-cert <pem>] [--filter <regex>] [--json]
  as2send mic        <file | -> [--alg sha-256|sha-384|sha-512|sha-1] [--strict-crlf] [--json]
  as2send verify-mdn <mdn_file | -> [--content-type <ct>] [--partner-cert <pem>] [--expected-mic <mic>] [--require-signed] [--json]
  as2send x12        <file | -> [--json]
  as2send keygen     [--cn as2-station] [--days 365] [--out-cert as2.pem] [--out-key as2.key] [--force] [--json]
  as2send cert-info  <cert.pem | -> [--json]
  as2send mcp
  as2send version`)
}

// reorderFlags moves flags before positional arguments so callers can pass flags
// either before or after `<file | ->`.
func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if eq := strings.IndexByte(name, '='); eq >= 0 {
				continue
			}
			if valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

const maxInputBytes = 64 << 20

func readInput(target string, stdin io.Reader) ([]byte, error) {
	if target == "-" {
		data, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxInputBytes {
			return nil, fmt.Errorf("input exceeds 64 MiB limit")
		}
		return data, nil
	}
	f, err := os.Open(target)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("%s: input exceeds 64 MiB limit", target)
	}
	return data, nil
}

func writeJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func dispositionIsProcessed(disp string) bool {
	return !as2.IsErrorDisposition(disp)
}

func cmdSend(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("send", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "", "Target AS2 receiver URL (required)")
	as2From := fs.String("from", "AS2SEND-CLI", "AS2-From identifier")
	as2To := fs.String("to", "", "AS2-To identifier (required)")
	certPath := fs.String("cert", "", "Sender PEM certificate (ephemeral generated if omitted)")
	keyPath := fs.String("key", "", "Sender PEM PKCS#8 or PKCS#1 private key")
	partnerCertPath := fs.String("partner-cert", "", "Recipient PEM certificate (required when --encrypt)")
	filePath := fs.String("file", "", "Payload file path or '-' for stdin (sample X12 850 if omitted)")
	contentType := fs.String("content-type", "application/edi-x12", "Payload Content-Type")
	cipherName := fs.String("cipher", "aes256-cbc", "Cipher: aes256-cbc, aes128-cbc, 3des-cbc, aes256-gcm, aes128-gcm")
	hashAlg := fs.String("hash", "sha-256", "Hash algorithm: sha-256, sha-384, sha-512, or sha-1")
	sign := fs.Bool("sign", true, "Sign outbound AS2 message")
	encrypt := fs.Bool("encrypt", true, "Encrypt outbound AS2 message")
	compress := fs.Bool("compress", false, "RFC 3274 zlib compress payload")
	compressAfter := fs.Bool("compress-after-sign", false, "Compress after signing instead of before signing")
	unsignedMDN := fs.Bool("unsigned-mdn", false, "Request unsigned MDN instead of signed MDN")
	allowUntrustedMDNSigner := fs.Bool("insecure-allow-untrusted-mdn-signer", false, "Diagnostic only: accept signed MDNs without a pinned --partner-cert")
	asyncMDNURL := fs.String("async-mdn-url", "", "Optional Receipt-Delivery-Option async MDN URL")
	injectLF := fs.Bool("inject-lf", false, "Intentionally inject bare LF after signing (CRLF diagnostic test)")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP request timeout")
	saveMDN := fs.String("save-mdn", "", "Optional file path to save the returned MDN with Content-Type header")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{
		"url": true, "from": true, "to": true, "cert": true, "key": true,
		"partner-cert": true, "file": true, "content-type": true,
		"cipher": true, "hash": true, "async-mdn-url": true, "timeout": true, "save-mdn": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if strings.TrimSpace(*targetURL) == "" || strings.TrimSpace(*as2To) == "" {
		fmt.Fprintln(stderr, "usage: as2send send --url <url> --to <as2_to> [--partner-cert <pem>] [--file <edi | ->]")
		return 2
	}
	if (*certPath == "") != (*keyPath == "") {
		fmt.Fprintln(stderr, "error: --cert and --key must both be provided together")
		return 2
	}

	var senderCert *x509.Certificate
	var senderKey crypto.PrivateKey
	if *certPath != "" {
		c, k, err := certs.LoadCertAndKey(*certPath, *keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "load sender cert/key: %v\n", err)
			return 1
		}
		senderCert, senderKey = c, k
	} else {
		pair, err := certs.GenerateRSACertPair(*as2From+".as2send", 30)
		if err != nil {
			fmt.Fprintf(stderr, "generate ephemeral sender cert: %v\n", err)
			return 1
		}
		senderCert, senderKey = pair.Cert, pair.Key
	}

	var partnerCert *x509.Certificate
	if *partnerCertPath != "" {
		c, err := certs.LoadCert(*partnerCertPath)
		if err != nil {
			fmt.Fprintf(stderr, "load partner cert: %v\n", err)
			return 1
		}
		partnerCert = c
	} else if *encrypt {
		fmt.Fprintln(stderr, "error: --partner-cert is required when --encrypt=true")
		return 2
	} else if !*unsignedMDN && !*allowUntrustedMDNSigner {
		fmt.Fprintln(stderr, "error: --partner-cert is required when requesting a signed MDN (pass --unsigned-mdn or --insecure-allow-untrusted-mdn-signer to override)")
		return 2
	}

	payload := []byte(builtInSample850)
	filename := "sample_850.edi"
	if *filePath != "" {
		b, err := readInput(*filePath, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read payload: %v\n", err)
			return 1
		}
		payload = b
		if *filePath == "-" {
			filename = "stdin.edi"
		} else {
			filename = filepath.Base(*filePath)
		}
	}

	cipherAlg, err := as2.ParseCipherAlg(*cipherName)
	if err != nil {
		fmt.Fprintf(stderr, "invalid cipher: %v\n", err)
		return 2
	}
	if _, err := as2.NormalizeMICAlg(*hashAlg); err != nil {
		fmt.Fprintf(stderr, "invalid hash algorithm: %v\n", err)
		return 2
	}

	if *timeout <= 0 {
		*timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := as2.SendOutbound(ctx, client, as2.OutboundOptions{
		TargetURL:               *targetURL,
		AS2From:                 *as2From,
		AS2To:                   *as2To,
		Payload:                 payload,
		PayloadContentType:      *contentType,
		PayloadFilename:         filename,
		Sign:                    *sign,
		HashAlg:                 *hashAlg,
		Encrypt:                 *encrypt,
		CipherAlg:               cipherAlg,
		Compress:                *compress,
		CompressAfterSign:       *compressAfter,
		RequestSignedMDN:        !*unsignedMDN,
		AllowUntrustedMDNSigner: *allowUntrustedMDNSigner,
		AsyncMDNURL:             *asyncMDNURL,
		SenderCert:              senderCert,
		SenderKey:               senderKey,
		PartnerCert:             partnerCert,
		InjectBareLF:            *injectLF,
	})
	if *saveMDN != "" && res != nil && len(res.RawMDNBody) > 0 {
		var buf bytes.Buffer
		if res.MDNContentType != "" {
			buf.WriteString("Content-Type: " + res.MDNContentType + "\r\n\r\n")
		}
		buf.Write(res.RawMDNBody)
		if wErr := os.WriteFile(*saveMDN, buf.Bytes(), 0644); wErr != nil {
			fmt.Fprintf(stderr, "save MDN to %s: %v\n", *saveMDN, wErr)
			return 1
		}
	}
	if err != nil {
		if *jsonOut && res != nil {
			writeJSON(stdout, res)
		}
		fmt.Fprintf(stderr, "as2send failed: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeJSON(stdout, res)
	} else {
		printSendSummary(stdout, res, *saveMDN)
	}

	return evaluateOutboundExit(res)
}

func evaluateOutboundExit(res *as2.OutboundResult) int {
	if res != nil && (res.Delivered || res.AsyncMDN) && res.HTTPStatus >= 200 && res.HTTPStatus < 300 {
		return 0
	}
	return 1
}

func printSendSummary(w io.Writer, res *as2.OutboundResult, savedPath string) {
	fmt.Fprintf(w, "Message-ID:   %s\n", res.MessageID)
	fmt.Fprintf(w, "HTTP Status:  %d\n", res.HTTPStatus)
	fmt.Fprintf(w, "Computed MIC: %s\n", res.ComputedMIC)
	if res.AsyncMDN {
		fmt.Fprintf(w, "MDN Mode:     async (%d %s)\n", res.HTTPStatus, http.StatusText(res.HTTPStatus))
		return
	}
	if res.MDN != nil {
		fmt.Fprintf(w, "Disposition:  %s\n", res.MDN.Disposition)
		fmt.Fprintf(w, "Received MIC: %s\n", res.MDN.ReceivedMIC)
		fmt.Fprintf(w, "MIC Matched:  %v\n", res.MICMatched)
		if res.MDN.Signed {
			fmt.Fprintf(w, "MDN Signed:   %v (verified=%v)\n", res.MDN.Signed, res.MDN.SignatureVerified)
		} else {
			fmt.Fprintln(w, "MDN Signed:   false")
		}
	}
	if savedPath != "" {
		fmt.Fprintf(w, "Saved MDN:    %s\n", savedPath)
	}
}

type loopbackSessionResp struct {
	SessionID                string `json:"session_id"`
	AS2ID                    string `json:"as2_id"`
	InboundURL               string `json:"inbound_url"`
	ExpiresAt                string `json:"expires_at"`
	StationCertPEM           string `json:"station_cert_pem"`
	StationFingerprintSHA256 string `json:"station_fingerprint_sha256"`
}

func cmdLoopback(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("loopback", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", "https://as2hook.dev", "Loopback host base URL")
	as2From := fs.String("from", "AS2SEND-CLI", "AS2-From identifier")
	filePath := fs.String("file", "", "Payload file path or '-' for stdin (sample X12 850 if omitted)")
	contentType := fs.String("content-type", "application/edi-x12", "Payload Content-Type")
	cipherName := fs.String("cipher", "aes256-cbc", "Cipher: aes256-cbc, aes128-cbc, 3des-cbc, aes256-gcm, aes128-gcm")
	hashAlg := fs.String("hash", "sha-256", "Hash algorithm: sha-256, sha-384, sha-512, or sha-1")
	sign := fs.Bool("sign", true, "Sign outbound AS2 message")
	encrypt := fs.Bool("encrypt", true, "Encrypt outbound AS2 message")
	compress := fs.Bool("compress", false, "RFC 3274 zlib compress payload")
	injectLF := fs.Bool("inject-lf", false, "Intentionally inject bare LF after signing (CRLF diagnostic test)")
	timeout := fs.Duration("timeout", 30*time.Second, "HTTP request timeout")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{
		"host": true, "from": true, "file": true, "content-type": true,
		"cipher": true, "hash": true, "timeout": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %v\n", fs.Args())
		return 2
	}

	cipherAlg, err := as2.ParseCipherAlg(*cipherName)
	if err != nil {
		fmt.Fprintf(stderr, "invalid cipher: %v\n", err)
		return 2
	}
	if _, err := as2.NormalizeMICAlg(*hashAlg); err != nil {
		fmt.Fprintf(stderr, "invalid hash algorithm: %v\n", err)
		return 2
	}

	payload := []byte(builtInSample850)
	filename := "sample_850.edi"
	if *filePath != "" {
		b, err := readInput(*filePath, stdin)
		if err != nil {
			fmt.Fprintf(stderr, "read payload: %v\n", err)
			return 1
		}
		payload = b
		if *filePath == "-" {
			filename = "stdin.edi"
		} else {
			filename = filepath.Base(*filePath)
		}
	}

	baseHost := strings.TrimRight(strings.TrimSpace(*host), "/")
	if baseHost == "" {
		fmt.Fprintln(stderr, "error: --host cannot be empty")
		return 2
	}

	if *timeout <= 0 {
		*timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	client := &http.Client{
		Timeout: *timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	allocReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseHost+"/api/loopback/sessions", nil)
	if err != nil {
		fmt.Fprintf(stderr, "build loopback request: %v\n", err)
		return 1
	}
	allocResp, err := client.Do(allocReq)
	if err != nil {
		fmt.Fprintf(stderr, "allocate loopback session on %s: %v\n", baseHost, err)
		return 1
	}
	defer allocResp.Body.Close()
	allocBody, err := io.ReadAll(io.LimitReader(allocResp.Body, 1<<20))
	if err != nil {
		fmt.Fprintf(stderr, "read loopback response: %v\n", err)
		return 1
	}
	if allocResp.StatusCode < 200 || allocResp.StatusCode >= 300 {
		fmt.Fprintf(stderr, "loopback session allocation failed (HTTP %d): %s\n", allocResp.StatusCode, strings.TrimSpace(string(allocBody)))
		return 1
	}
	var sess loopbackSessionResp
	if err := json.Unmarshal(allocBody, &sess); err != nil {
		fmt.Fprintf(stderr, "decode loopback session JSON: %v\n", err)
		return 1
	}
	if sess.AS2ID == "" {
		sess.AS2ID = sess.SessionID
	}
	inboundURL, err := conformance.ResolveSameOriginURL(baseHost, sess.InboundURL)
	if err != nil {
		fmt.Fprintf(stderr, "invalid loopback inbound_url: %v\n", err)
		return 1
	}
	stationCert, err := certs.LoadCertBytes([]byte(sess.StationCertPEM))
	if err != nil {
		fmt.Fprintf(stderr, "parse loopback station cert: %v\n", err)
		return 1
	}
	pair, err := certs.GenerateRSACertPair(*as2From+".as2send", 30)
	if err != nil {
		fmt.Fprintf(stderr, "generate ephemeral sender cert: %v\n", err)
		return 1
	}

	res, err := as2.SendOutbound(ctx, client, as2.OutboundOptions{
		TargetURL:          inboundURL,
		AS2From:            *as2From,
		AS2To:              sess.AS2ID,
		Payload:            payload,
		PayloadContentType: *contentType,
		PayloadFilename:    filename,
		Sign:               *sign,
		HashAlg:            *hashAlg,
		Encrypt:            *encrypt,
		CipherAlg:          cipherAlg,
		Compress:           *compress,
		RequestSignedMDN:   true,
		SenderCert:         pair.Cert,
		SenderKey:          pair.Key,
		PartnerCert:        stationCert,
		InjectBareLF:       *injectLF,
	})
	if err != nil {
		fmt.Fprintf(stderr, "loopback AS2 send failed: %v\n", err)
		return 1
	}

	if *jsonOut {
		writeJSON(stdout, map[string]any{
			"session": sess,
			"result":  res,
		})
	} else {
		fmt.Fprintf(stdout, "Loopback Session: %s (%s)\n", sess.AS2ID, inboundURL)
		printSendSummary(stdout, res, "")
	}
	return evaluateOutboundExit(res)
}

func cmdConformance(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("conformance", flag.ContinueOnError)
	fs.SetOutput(stderr)
	host := fs.String("host", conformance.DefaultHost, "Loopback host base URL")
	directURL := fs.String("url", "", "Direct RFC 4130 receiver URL (skips loopback-only vectors)")
	as2To := fs.String("to", "", "AS2-To identifier (required with --url)")
	as2From := fs.String("from", "AS2SEND-CONFORMANCE", "Default AS2-From identifier")
	partnerCertPath := fs.String("partner-cert", "", "Recipient PEM certificate path (required with --url)")
	certPath := fs.String("cert", "", "Optional sender PEM certificate (ephemeral generated if omitted)")
	keyPath := fs.String("key", "", "Optional sender PEM private key")
	filter := fs.String("filter", "", "Optional regex matching vector IDs to run")
	timeout := fs.Duration("timeout", 60*time.Second, "Overall HTTP timeout")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{
		"host": true, "url": true, "to": true, "from": true, "partner-cert": true,
		"cert": true, "key": true, "filter": true, "timeout": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if (*certPath == "") != (*keyPath == "") {
		fmt.Fprintln(stderr, "error: --cert and --key must both be provided together")
		return 2
	}

	cfg := conformance.Config{
		Host:      *host,
		DirectURL: *directURL,
		AS2To:     *as2To,
		AS2From:   *as2From,
		Filter:    *filter,
		Timeout:   *timeout,
	}

	if *certPath != "" {
		c, k, err := certs.LoadCertAndKey(*certPath, *keyPath)
		if err != nil {
			fmt.Fprintf(stderr, "load sender cert/key: %v\n", err)
			return 2
		}
		cfg.SenderCert, cfg.SenderKey = c, k
	}

	if strings.TrimSpace(*directURL) != "" {
		if strings.TrimSpace(*as2To) == "" || strings.TrimSpace(*partnerCertPath) == "" {
			fmt.Fprintln(stderr, "usage: as2send conformance --url <url> --to <as2_to> --partner-cert <pem>")
			return 2
		}
		pemBytes, err := os.ReadFile(*partnerCertPath)
		if err != nil {
			fmt.Fprintf(stderr, "read partner cert: %v\n", err)
			return 2
		}
		cfg.PartnerCertPEM = pemBytes
	}

	if *timeout <= 0 {
		*timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	rep, err := conformance.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(stderr, "conformance suite error: %v\n", err)
		return 2
	}

	if *jsonOut {
		writeJSON(stdout, rep)
	} else {
		conformance.FormatTable(stdout, rep)
	}
	if rep.Failed > 0 {
		return 1
	}
	return 0
}

func cmdMIC(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mic", flag.ContinueOnError)
	fs.SetOutput(stderr)
	alg := fs.String("alg", "sha-256", "Hash algorithm: sha-256, sha-384, sha-512, or sha-1")
	strictCRLF := fs.Bool("strict-crlf", false, "Exit with code 2 if bare LF bytes are detected")
	rawMode := fs.Bool("raw", false, "Hash raw input bytes without extracting multipart/signed Part 1")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{"alg": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: as2send mic <file | -> [--alg sha-256|sha-384|sha-512|sha-1] [--strict-crlf] [--raw] [--json]")
		return 2
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read input: %v\n", err)
		return 1
	}
	target := raw
	if !*rawMode {
		if hdr, body, _, sErr := as2.SplitRawMIMEEntity(raw); sErr == nil {
			if ct := as2.ExtractRawHeader(hdr, "Content-Type"); strings.Contains(strings.ToLower(ct), "multipart/signed") {
				if sp, pErr := as2.ExtractSignedParts(ct, body); pErr == nil {
					target = sp.Part1Raw
				}
			}
		}
	}
	res, err := as2.ComputeDualMIC(target, *alg)
	if err != nil {
		fmt.Fprintf(stderr, "compute MIC: %v\n", err)
		return 2
	}

	if *jsonOut {
		writeJSON(stdout, res)
	} else {
		fmt.Fprintf(stdout, "Algorithm:     %s\n", res.Algorithm)
		fmt.Fprintf(stdout, "Raw Wire MIC:  %s\n", res.RawMIC)
		fmt.Fprintf(stdout, "Canonical MIC: %s\n", res.CanonicalMIC)
		fmt.Fprintf(stdout, "Bare LF Count: %d\n", res.BareLFCount)
		if res.CRLFViolation {
			fmt.Fprintln(stdout, "Warning:       CRLF violation detected (raw wire MIC differs from canonical CRLF MIC)")
		} else {
			fmt.Fprintln(stdout, "Status:        Exact CRLF match")
		}
	}

	if *strictCRLF && res.BareLFCount > 0 {
		return 2
	}
	return 0
}

func cmdVerifyMDN(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-mdn", flag.ContinueOnError)
	fs.SetOutput(stderr)
	contentType := fs.String("content-type", "", "MDN Content-Type header (auto-detected if input contains MIME headers)")
	partnerCertPath := fs.String("partner-cert", "", "Partner PEM certificate (or bundle) to pin MDN signer against")
	expectedMIC := fs.String("expected-mic", "", "Optional expected Received-Content-MIC string")
	expectedMsgID := fs.String("expected-message-id", "", "Optional expected Original-Message-ID")
	requireSigned := fs.Bool("require-signed", false, "Require MDN to be cryptographically signed")
	insecureAllowUntrusted := fs.Bool("insecure-allow-untrusted-mdn-signer", false, "Allow self-signed/unpinned MDN signers when --partner-cert is omitted")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{
		"content-type":        true,
		"partner-cert":        true,
		"expected-mic":        true,
		"expected-message-id": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: as2send verify-mdn <mdn_file | -> [--content-type <ct>] [--partner-cert <pem>] [--expected-mic <mic>] [--expected-message-id <id>] [--require-signed] [--json]")
		return 2
	}
	if strings.TrimSpace(*expectedMIC) != "" {
		if _, _, ok := as2.ParseMICHeader(*expectedMIC); !ok {
			fmt.Fprintln(stderr, "error: invalid --expected-mic format (expected '<base64>, <alg>')")
			return 2
		}
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read MDN: %v\n", err)
		return 1
	}

	ct := strings.TrimSpace(*contentType)
	body := raw
	if !bytes.HasPrefix(bytes.TrimLeft(raw, " \t\r\n"), []byte("--")) {
		trimmed := bytes.TrimLeft(raw, "\r\n")
		if hdr, parsedBody, _, splitErr := as2.SplitRawMIMEEntity(trimmed); splitErr == nil {
			if hdrCT := as2.ExtractRawHeader(hdr, "Content-Type"); hdrCT != "" {
				if ct == "" {
					ct = hdrCT
				}
				body = parsedBody
			}
		}
	}
	if ct == "" {
		fmt.Fprintln(stderr, "error: --content-type is required when MDN file has no leading Content-Type header")
		return 2
	}

	var partnerCerts []*x509.Certificate
	if *partnerCertPath != "" {
		cs, err := certs.LoadCerts(*partnerCertPath)
		if err != nil {
			fmt.Fprintf(stderr, "load partner cert: %v\n", err)
			return 1
		}
		partnerCerts = cs
	}

	mdn, err := as2.ParseMDNWithCerts(ct, body, partnerCerts)
	if err != nil {
		fmt.Fprintf(stderr, "parse MDN: %v\n", err)
		return 1
	}

	micMatch := true
	if strings.TrimSpace(*expectedMIC) != "" {
		micMatch = as2.MICsEqual(mdn.ReceivedMIC, *expectedMIC)
	}
	msgIDMatch := true
	if expID := strings.TrimSpace(*expectedMsgID); expID != "" {
		msgIDMatch = strings.TrimSpace(mdn.OriginalMessageID) == expID
	}
	sigOK := true
	if len(partnerCerts) > 0 {
		sigOK = mdn.Signed && mdn.SignatureVerified && mdn.VerifyResult.TrustedByPartner
	} else if *requireSigned {
		sigOK = mdn.Signed && mdn.SignatureVerified && *insecureAllowUntrusted
	} else if mdn.Signed {
		sigOK = mdn.SignatureVerified
	}
	valid := !as2.IsErrorDisposition(mdn.Disposition) && micMatch && msgIDMatch && sigOK

	if *jsonOut {
		writeJSON(stdout, map[string]any{
			"valid":       valid,
			"mic_matched": micMatch,
			"mdn":         mdn,
		})
	} else {
		fmt.Fprintf(stdout, "Original-Message-ID:  %s\n", mdn.OriginalMessageID)
		fmt.Fprintf(stdout, "Disposition:          %s\n", mdn.Disposition)
		fmt.Fprintf(stdout, "Received-Content-MIC: %s\n", mdn.ReceivedMIC)
		if strings.TrimSpace(*expectedMIC) != "" {
			fmt.Fprintf(stdout, "MIC Matched:          %v\n", micMatch)
		}
		fmt.Fprintf(stdout, "Signed:               %v (verified=%v, trusted_by_partner=%v)\n",
			mdn.Signed, mdn.SignatureVerified, mdn.VerifyResult.TrustedByPartner)
		if mdn.SignatureError != "" {
			fmt.Fprintf(stdout, "Signature Error:      %s\n", mdn.SignatureError)
		}
	}

	if !valid {
		return 1
	}
	return 0
}

func cmdX12(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("x12", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, nil)
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: as2send x12 <file | -> [--json]")
		return 2
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read X12 input: %v\n", err)
		return 1
	}
	sum, ok := x12.ParseSummary(raw)
	if !ok {
		fmt.Fprintln(stderr, "error: input does not begin with a valid ANSI X12 ISA envelope")
		return 1
	}

	if *jsonOut {
		writeJSON(stdout, sum)
	} else {
		fmt.Fprintf(stdout, "Format:      %s\n", strings.ToUpper(sum.Format))
		fmt.Fprintf(stdout, "ISA Route:   %s:%s -> %s:%s (Control #%s, Ver %s, Usage %s)\n",
			sum.ISA.SenderQual, sum.ISA.SenderID, sum.ISA.ReceiverQual, sum.ISA.ReceiverID,
			sum.ISA.ControlNumber, sum.ISA.ControlVersion, sum.ISA.UsageIndicator)
		fmt.Fprintf(stdout, "Delimiters:  element=%q repetition=%q component=%q segment=%q\n",
			sum.Delimiters.Element, sum.Delimiters.Repetition, sum.Delimiters.Component, sum.Delimiters.Segment)
		if sum.SegmentsTruncated {
			fmt.Fprintf(stdout, "Segments:    %d (segment preview truncated at %d)\n", sum.TotalSegments, len(sum.Segments))
		} else {
			fmt.Fprintf(stdout, "Segments:    %d\n", sum.TotalSegments)
		}
		for _, tx := range sum.Transactions {
			fmt.Fprintf(stdout, "Transaction: ST %s #%s (segs=%d, ref=%q)\n",
				tx.SetID, tx.ControlNumber, tx.SegmentCount, tx.ReferenceID)
		}
	}
	return 0
}

func cmdKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cn := fs.String("cn", "as2-station", "Certificate Common Name (CN)")
	days := fs.Int("days", 365, "Validity period in days")
	outCert := fs.String("out-cert", "as2.pem", "Output certificate PEM path")
	outKey := fs.String("out-key", "as2.key", "Output PKCS#8 private key PEM path")
	force := fs.Bool("force", false, "Overwrite existing output files")
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, map[string]bool{
		"cn": true, "days": true, "out-cert": true, "out-key": true,
	})
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	if *days <= 0 || *days > 36500 {
		fmt.Fprintln(stderr, "error: --days must be between 1 and 36500")
		return 2
	}
	cleanCert := filepath.Clean(*outCert)
	cleanKey := filepath.Clean(*outKey)
	if cleanCert == cleanKey {
		fmt.Fprintln(stderr, "error: --out-cert and --out-key must be different paths")
		return 2
	}
	if cfi, cerr := os.Stat(cleanCert); cerr == nil {
		if kfi, kerr := os.Stat(cleanKey); kerr == nil && os.SameFile(cfi, kfi) {
			fmt.Fprintln(stderr, "error: --out-cert and --out-key refer to the same file")
			return 2
		}
	}
	if !*force {
		for _, p := range []string{cleanCert, cleanKey} {
			if _, err := os.Stat(p); err == nil {
				fmt.Fprintf(stderr, "error: %s already exists (use --force to overwrite)\n", p)
				return 1
			} else if !errors.Is(err, os.ErrNotExist) {
				fmt.Fprintf(stderr, "stat %s: %v\n", p, err)
				return 1
			}
		}
	}

	pair, err := certs.GenerateRSACertPair(*cn, *days)
	if err != nil {
		fmt.Fprintf(stderr, "generate keypair: %v\n", err)
		return 1
	}
	if err := writeFileSafe(cleanCert, pair.CertPEM, 0644, *force); err != nil {
		fmt.Fprintf(stderr, "write cert %s: %v\n", cleanCert, err)
		return 1
	}
	if err := writeFileSafe(cleanKey, pair.KeyPEM, 0600, *force); err != nil {
		fmt.Fprintf(stderr, "write key %s: %v\n", cleanKey, err)
		return 1
	}

	info := certs.InspectCert(pair.Cert)
	if *jsonOut {
		writeJSON(stdout, map[string]any{
			"cert_path": *outCert,
			"key_path":  *outKey,
			"cert":      info,
		})
	} else {
		fmt.Fprintf(stdout, "Certificate: %s (0644)\n", *outCert)
		fmt.Fprintf(stdout, "Private Key: %s (0600 PKCS#8)\n", *outKey)
		fmt.Fprintf(stdout, "Common Name: %s\n", info.CommonName)
		fmt.Fprintf(stdout, "SHA-256:     %s\n", info.SHA256Fingerprint)
		fmt.Fprintf(stdout, "Expires:     %s (%d days)\n", info.NotAfter.Format(time.RFC3339), info.DaysRemaining)
	}
	return 0
}

func cmdCertInfo(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cert-info", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "Output structured JSON")

	reordered := reorderFlags(args, nil)
	if err := fs.Parse(reordered); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(stderr, "usage: as2send cert-info <cert.pem | -> [--json]")
		return 2
	}

	raw, err := readInput(fs.Arg(0), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read cert: %v\n", err)
		return 1
	}
	cert, err := certs.LoadCertBytes(raw)
	if err != nil {
		fmt.Fprintf(stderr, "parse cert: %v\n", err)
		return 1
	}

	info := certs.InspectCert(cert)
	if *jsonOut {
		writeJSON(stdout, info)
	} else {
		fmt.Fprintf(stdout, "Subject:     %s\n", info.Subject)
		fmt.Fprintf(stdout, "Issuer:      %s\n", info.Issuer)
		fmt.Fprintf(stdout, "Serial:      %s\n", info.Serial)
		fmt.Fprintf(stdout, "Public Key:  %s %d-bit\n", info.KeyType, info.KeyBits)
		fmt.Fprintf(stdout, "Not Before:  %s\n", info.NotBefore.Format(time.RFC3339))
		fmt.Fprintf(stdout, "Not After:   %s (%d days remaining, expired=%v)\n",
			info.NotAfter.Format(time.RFC3339), info.DaysRemaining, info.Expired)
		fmt.Fprintf(stdout, "SHA-256:     %s\n", info.SHA256Fingerprint)
	}
	return 0
}

func writeFileSafe(path string, data []byte, mode os.FileMode, force bool) error {
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil {
			_ = os.Remove(path)
			return wErr
		}
		return cErr
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".as2send-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Chmod(path, mode)
}
