package auth

import (
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Registry 2.x fails to parse tokens whose "aud" is a JSON array.
func TestTokenAudienceIsString(t *testing.T) {
	dir := t.TempDir()
	iss, err := LoadOrCreateIssuer(filepath.Join(dir, "k"), filepath.Join(dir, "c"), "reg", "reg", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := iss.Issue("someone", nil)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(tok, ".")[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if got := string(claims["aud"]); got != `"reg"` {
		t.Fatalf("aud = %s, want a plain string", got)
	}
}
