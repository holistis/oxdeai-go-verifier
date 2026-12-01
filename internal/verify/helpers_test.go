package verify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

const (
	tIssuer   = "oxdeai.policy-engine"
	tAudience = "merchant-gateway"
	tKid      = "2026-01"
	tNow      = 1730000010
)

var tAuthID = strings.Repeat("1", 64)

// testKey is a fixed test key so every run is reproducible.
func testKey() (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	der, _ := x509.MarshalPKIXPublicKey(priv.Public())
	return priv, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func baseFields() map[string]any {
	return map[string]any{
		"auth_id":     tAuthID,
		"issuer":      tIssuer,
		"audience":    tAudience,
		"decision":    "ALLOW",
		"intent_hash": strings.Repeat("a", 64),
		"state_hash":  strings.Repeat("b", 64),
		"policy_id":   strings.Repeat("c", 64),
		"issued_at":   int64(1730000000),
		"expiry":      int64(1730000060),
	}
}

type shape int

const (
	shapeFlat shape = iota
	shapeNestedTop
	shapeSift
)

// canonOf canonicalizes m. When m cannot be canonicalized (a defect that a
// test plants on purpose) it returns the raw JSON, so the artifact still gets
// some signature and the verifier must reject it before step 10.
func canonOf(t *testing.T, m map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := canon.CanonicalizeJSON(raw)
	if err != nil {
		return raw
	}
	return b
}

func canonForTest(raw string) ([]byte, error) { return canon.CanonicalizeJSON([]byte(raw)) }

func sha(b []byte) string { return canon.SHA256Hex(b) }

// base64Std converts an unpadded base64url string to padded standard base64.
func base64Std(s string) string {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func copyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// signArtifact signs fields in the given shape. It builds the preimage from
// the spec text and does not call the verifier's own preimage code.
func signArtifact(t *testing.T, fields map[string]any, s shape) map[string]any {
	t.Helper()
	priv, _ := testKey()
	f := copyMap(fields)
	switch s {
	case shapeFlat:
		f["alg"], f["kid"] = "Ed25519", tKid
		payload := copyMap(f)
		delete(payload, "expires_at") // in the flat encoding the alias is not signed
		msg := append([]byte("OXDEAI_AUTH_V1\n"), canonOf(t, payload)...)
		f["signature"] = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))
	case shapeNestedTop:
		f["alg"], f["kid"] = "Ed25519", tKid
		msg := append([]byte("OXDEAI_AUTH_V1\n"), canonOf(t, f)...)
		f["signature"] = map[string]any{"alg": "Ed25519", "kid": tKid,
			"sig": base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg))}
	case shapeSift:
		if v, ok := f["expiry"]; ok {
			f["expires_at"] = v
			delete(f, "expiry")
		}
		payload := copyMap(f)
		payload["signature"] = map[string]any{"alg": "ed25519", "kid": tKid}
		sig := ed25519.Sign(priv, canonOf(t, payload))
		f["signature"] = map[string]any{"alg": "ed25519", "kid": tKid,
			"sig": base64.RawURLEncoding.EncodeToString(sig)}
	}
	return f
}

func marshal(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func str(s string) *string { return &s }

func baseConfig() *Config {
	_, pub := testKey()
	return &Config{
		Now: tNow, HasNow: true, Strict: true,
		KeySets:          []KeySet{{Issuer: tIssuer, Keys: []Key{{Kid: tKid, Alg: "Ed25519", PublicKey: pub}}}},
		KeySetsSupplied:  true,
		ExpectedIssuer:   str(tIssuer),
		ExpectedAudience: str(tAudience),
		Replay:           NewMemoryReplay(),
	}
}

func mustResult(t *testing.T, got Result, wantStep int, wantCode string) {
	t.Helper()
	if got.ConfigError != "" {
		t.Fatalf("unexpected config error %q", got.ConfigError)
	}
	if wantCode == "" {
		if !got.Valid {
			t.Fatalf("want ALLOW, got DENY %s at step %d", got.Code, got.Step)
		}
		return
	}
	if got.Valid || got.Code != wantCode || got.Step != wantStep {
		t.Fatalf("want DENY %s at step %d, got valid=%v %s at step %d", wantCode, wantStep, got.Valid, got.Code, got.Step)
	}
}
