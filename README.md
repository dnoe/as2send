# `as2send`

[![CI](https://github.com/dnoe/as2send/actions/workflows/ci.yml/badge.svg)](https://github.com/dnoe/as2send/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/dnoe/as2send.svg)](https://pkg.go.dev/github.com/dnoe/as2send)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Official open-source (MIT) RFC 4130 AS2 EDI CLI, interop diagnostic harness, and Go library companion for **[as2hook.dev](https://as2hook.dev)** — the serverless AS2-to-Webhook & X12 JSON bridge for Walmart GEM, Amazon Vendor Central, DSCSA, and 3PL integrations.

Builds a single zero-CGO static binary supporting PKCS#7 `EnvelopedData` (`AES-256-CBC`, `AES-128-CBC`, `3DES-CBC`) & `AuthEnvelopedData` (`AES-256-GCM`, `AES-128-GCM`), detached `SignedData` (`SHA-256`, `SHA-384`, `SHA-512`, `SHA-1`, including RSA-PSS & ECDSA), RFC 3274 Zlib compression (`CompressedData`), zero-copy canonical CRLF MIC calculation, signed/unsigned sync/async MDN verification, X12 `ISA/GS/ST` inspection, and a 20-vector RFC 4130 golden conformance suite.

**[as2hook.dev](https://as2hook.dev)** · **[Live Loopback Sandbox (No Signup)](https://as2hook.dev/#sandbox)** · **[Setup Guides](https://as2hook.dev/guides)** · **[MDN Errors](https://as2hook.dev/errors)** · **[Tenant Portal](https://as2hook.dev/app)** · **[LLMs.txt](https://as2hook.dev/llms.txt)**

## Installation

```bash
brew install dnoe/tap/as2send
# or
go install github.com/dnoe/as2send/cmd/as2send@latest
```

Prebuilt Linux, macOS, and Windows binaries are also published on [GitHub Releases](https://github.com/dnoe/as2send/releases). Or build from source:

```bash
go build -o as2send ./cmd/as2send
```

## Subcommands

### 1. `loopback` — One-Command Live AS2 Interop Test

Allocates a free ephemeral loopback station on [as2hook.dev](https://as2hook.dev/#sandbox), downloads its X.509 public cert, transmits a real encrypted & signed X12 `850` Purchase Order, and verifies the returned cryptographic MDN receipt.

```bash
as2send loopback
as2send loopback --compress --hash sha-256 --cipher aes256-cbc
as2send loopback --inject-lf   # Reproduce & diagnose bare-LF CRLF MIC mismatches
```

### 2. `send` — Transmit RFC 4130 AS2 Messages

Sends an S/MIME encrypted, signed, and optionally RFC 3274 compressed payload over HTTP/HTTPS and verifies the synchronous MDN disposition and `Received-Content-MIC`.

```bash
as2send send \
  --url https://api.as2hook.dev/loop/LOOP-8F2A \
  --from MY-PARTNER \
  --to LOOP-8F2A \
  --partner-cert station.pem \
  --cert sender.pem \
  --key sender.key \
  --file testdata/sample_850.edi \
  --compress \
  --save-mdn receipt.mdn
```

Flag-first invocation (`as2send --url ... --to ... --partner-cert ...`) is also supported for direct CLI scripts, and `--file -` reads from stdin.

### 3. `mic` — Compute Dual Wire & Canonical CRLF MIC

Pinpoints the #1 AS2 interoperability bug (clients normalizing `\r\n` to bare `\n` before signing or hashing Part 1):

```bash
as2send mic payload.mime
as2send mic payload.mime --alg sha-256 --strict-crlf --json
```

### 4. `verify-mdn` — Parse & Cryptographically Verify MDN Receipts

Verifies detached PKCS#7 MDN signatures (`--partner-cert`), checks `Disposition`, and compares `Received-Content-MIC` against `--expected-mic`:

```bash
as2send verify-mdn receipt.mdn --partner-cert station.pem --expected-mic "<base64>, sha-256"
```

### 5. `x12` — Inspect ANSI X12 `ISA / GS / ST` Envelopes

```bash
as2send x12 testdata/sample_850.edi --json
```

### 6. `keygen` & `cert-info` — RSA-2048 AS2 Certificate Utilities

```bash
as2send keygen --cn my-as2-station --days 730 --out-cert station.pem --out-key station.key
as2send cert-info station.pem
```

### 7. `conformance` — 20-Vector RFC 4130 Golden Interop Suite

Runs 20 embedded RFC 4130 golden inputs & expected outputs covering `AES-256-CBC`, `AES-128-CBC`, `3DES-CBC`, `SHA-256/384/512/1`, RFC 3274 Zlib compression, quoted `AS2-From` headers, base64 inner `Content-Transfer-Encoding`, multi-interchange non-standard X12 delimiters, certless `SignedData`, bare-LF CRLF violation detection, tampered signatures, unsupported critical `Disposition-Notification-Options`, and live SSE diagnostics:

```bash
# Run all 20 vectors against live as2hook.dev (creates an ephemeral loopback session, no signup needed)
as2send conformance --host https://as2hook.dev

# Run against a local or staging instance
as2send conformance --host http://127.0.0.1:8080 --filter "bare_lf|3des"

# Run the 18 wire-level vectors directly against any third-party RFC 4130 AS2 receiver
as2send conformance --url https://partner.example/as2 --to PARTNER-ID --partner-cert partner.pem --json
```

You can also run the conformance suite via `go test`:

```bash
AS2HOOK_E2E_HOST=https://as2hook.dev go test -v -run TestConformanceLive ./pkg/conformance
```

## Protocol Reference & Troubleshooting Guides (`as2hook.dev`)

- [AWS Transfer Family AS2 Alternative ($49/mo vs $216/mo Idle)](https://as2hook.dev/guides/aws-transfer-family-as2-alternative)
- [Walmart GEM AS2 Setup Guide](https://as2hook.dev/guides/walmart-gem-as2-setup)
- [Amazon Vendor Central & 3PL AS2 Webhooks](https://as2hook.dev/guides/amazon-vendor-central-3pl-as2-webhooks)
- [Pharma DSCSA AS2 & EPCIS Transport](https://as2hook.dev/guides/dscsa-pharma-as2-epcis)
- [Zero-Downtime AS2 Certificate Rotation](https://as2hook.dev/guides/as2-certificate-rotation-zero-downtime)
- [MIC Mismatch & Bare-LF CRLF Line-Ending Errors](https://as2hook.dev/errors/mic-mismatch-crlf)
- [Async MDN Timeout & Firewall Troubleshooting](https://as2hook.dev/errors/async-mdn-timeout-firewall-troubleshooting)
- [All Guides](https://as2hook.dev/guides) · [All Error Docs](https://as2hook.dev/errors) · [LLMs.txt](https://as2hook.dev/llms.txt)

## Free Local CLI (`as2send`) vs. Hosted AS2 Gateway (`as2hook.dev`)

| Capability | `as2send` (MIT CLI / Library, `$0`) | `as2hook.dev` Hosted Gateway |
| --- | --- | --- |
| Best for | Local MIC/CRLF debugging, MDN signature checks, keygen & CI conformance tests | Always-on production AS2 receiving stations, partner routing, WORM archives & outbound AS2 |
| Inbound HTTPS / Sync & Async MDN | One-shot test runs via `loopback` / `send` | Managed multi-station HTTPS termination, sync & async signed MDNs, WORM `.tar.zst` custody |
| Outbound Static IP & Cert Rotation | Local `keygen` / `send` | Managed dual-key overlap rotation, expiry webhook alerts & Static IPv4 egress (`Growth` / `Compliance`) |
| Pricing | `$0` (MIT open source) | Free 2h Loopback Sandbox; `$49/mo` Starter, `$129/mo` Growth (+ Static IPv4), `$299/mo` Compliance (14-day money-back guarantee) |

## Go Library Usage

Import `github.com/dnoe/as2send/pkg/as2` and `github.com/dnoe/as2send/pkg/x12` directly in Go services:

```go
import (
    "github.com/dnoe/as2send/pkg/as2"
    "github.com/dnoe/as2send/pkg/x12"
)
```

Key primitives include `as2.ExtractSignedParts` (verbatim raw MIME boundary slicer that never re-serializes headers through `net/mail`), `as2.ComputeDualMIC`, `as2.BuildOutbound`, `as2.SendOutbound`, `as2.ProcessInbound`, `as2.BuildMDN`, `as2.ParseMDN`, `as2.CompressCMS` / `as2.DecompressCMS`, and `x12.ParseSummary`.

## Testing & Verification

`as2send` maintains >=90% statement coverage across all packages and runs continuously via GitHub Actions CI across Linux, macOS, and Windows, including 9 native Go fuzzers (`FuzzExtractSignedParts`, `FuzzExtractMultipartParts`, `FuzzSplitRawMIMEEntity`, `FuzzBerToDER`, `FuzzProcessInbound`, `FuzzDecompressCMS`, `FuzzParseMDN`, `FuzzParseSummary`, `FuzzReorderFlags`) and allocation benchmarks.

```bash
go vet ./...
go test -count=1 -race -cover ./...
go test -run=^$ -fuzz=FuzzExtractSignedParts -fuzztime=5s ./pkg/as2
go test -run=^$ -bench=. ./...
```

---

Built by Dan Noé ([isomerica.net](https://isomerica.net)) as the open-source companion CLI to [as2hook.dev](https://as2hook.dev).

## MCP Server (stdio) & GitHub Action

Run `as2send` offline as a JSON-RPC 2.0 stdio MCP server (`as2_inspect_cert`, `as2_explain_disposition`, `as2_conformance`):

```json
{
  "mcpServers": {
    "as2send": {
      "command": "as2send",
      "args": ["mcp"]
    }
  }
}
```

Or inspect partner certificates / X12 payloads in CI with the composite GitHub Action:

```yaml
- uses: dnoe/as2send@main
  with:
    mode: cert-info
    files: "certs/*.pem"
```
