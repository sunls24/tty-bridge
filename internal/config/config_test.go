package config

import "testing"

func TestEffectiveClientDoesNotLeakLocalTokenToRemote(t *testing.T) {
	t.Setenv("TTY_BRIDGE_ADDR", "http://10.0.0.3:17654")
	t.Setenv("TTY_BRIDGE_TOKEN", "")

	cfg := Default()
	cfg.Hub.Token = "local-hub-secret"

	addr, tok := cfg.EffectiveClient()
	if addr != "http://10.0.0.3:17654" {
		t.Fatalf("unexpected addr: %s", addr)
	}
	if tok != "" {
		t.Fatalf("must not leak local hub token to remote addr, got %q", tok)
	}

	// Local fallback reuses local hub token
	t.Setenv("TTY_BRIDGE_ADDR", "")
	addr, tok = cfg.EffectiveClient()
	if addr != "http://127.0.0.1:17654" || tok != "local-hub-secret" {
		t.Fatalf("expected local fallback to reuse hub token, got addr=%s tok=%q", addr, tok)
	}
}
