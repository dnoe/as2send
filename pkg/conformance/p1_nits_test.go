package conformance

import (
	"context"
	"strings"
	"testing"
)

func TestP1NitsResolveSameOriginAndSSE(t *testing.T) {
	// Userinfo must be rejected (NIT-CVM).
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "https://user:secret@as2hook.dev/api/loopback"); err == nil {
		t.Fatalf("expected userinfo URL to be rejected")
	}
	// Explicit :443 on api.<host> must be allowed.
	if got, err := ResolveSameOriginURL("https://as2hook.dev", "https://api.as2hook.dev:443/loop/123"); err != nil || !strings.HasPrefix(got, "https://api.as2hook.dev:443/") {
		t.Fatalf("expected https://api.as2hook.dev:443 to be allowed, got %q err=%v", got, err)
	}
	// Cross-origin host and scheme mismatch rejected.
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "http://as2hook.dev/foo"); err == nil {
		t.Fatalf("expected scheme mismatch error")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", "https://evil.example/foo"); err == nil {
		t.Fatalf("expected origin mismatch error")
	}
	if _, err := ResolveSameOriginURL("https://as2hook.dev", ""); err == nil {
		t.Fatalf("expected empty URL error")
	}
	if _, err := ResolveSameOriginURL("ftp://as2hook.dev", "/foo"); err == nil {
		t.Fatalf("expected invalid base host error")
	}

	// readSSEStream rejects accumulated multi-line data > 1 MiB.
	huge := "event: handshake\ndata: " + strings.Repeat("A", 600*1024) + "\ndata: " + strings.Repeat("B", 600*1024) + "\n\n"
	ch := make(chan sseFrame, 4)
	readSSEStream(context.Background(), strings.NewReader(huge), ch)
	f, ok := <-ch
	if !ok || f.Err == nil {
		t.Fatalf("expected SSE size limit error frame, got ok=%v frame=%+v", ok, f)
	}

	// readSSEStream exits promptly when ctx is canceled on a full channel.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	full := make(chan sseFrame)
	readSSEStream(ctx, strings.NewReader("event: ready\ndata: {}\n\n"), full)
}
