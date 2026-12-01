package verify

import (
	"crypto/ed25519"
	"encoding/base64"

	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

// domainPrefix is prepended to the preimage of Encoding A (Ed25519).
const domainPrefix = "OXDEAI_AUTH_V1\n"

// unsignedFields are present in the closed field set but never part of the
// preimage: the signature bytes and the PolicyEngine legacy fields.
var unsignedFields = map[string]bool{
	"signature": true, "authorization_id": true, "policy_version": true,
	"state_snapshot_hash": true, "engine_signature": true,
}

// buildPreimage reconstructs the signed payload (authorization-v1.md
// section 5, "Signing preimage") and returns its canonical bytes with the
// domain prefix when the encoding requires one.
func buildPreimage(root canon.Value, a *artifact) ([]byte, error) {
	obj := canon.Value{Kind: canon.Object}
	for _, m := range root.Members {
		if unsignedFields[m.Key] {
			continue
		}
		// In the flat encoding expires_at is an unsigned alias.
		if m.Key == "expires_at" && !a.nested {
			continue
		}
		obj.Members = append(obj.Members, m)
	}
	if a.nested {
		_, hasAlg := root.Get("alg")
		_, hasKid := root.Get("kid")
		if !hasAlg && !hasKid {
			// Sift form: the signature object, without sig, is signed.
			obj.Members = append(obj.Members, canon.Member{
				Key: "signature",
				Val: canon.Value{Kind: canon.Object, Members: []canon.Member{
					{Key: "alg", Val: canon.Value{Kind: canon.String, Str: a.alg}},
					{Key: "kid", Val: canon.Value{Kind: canon.String, Str: a.kid}},
				}},
			})
		}
	}
	b, err := canon.Canonicalize(obj)
	if err != nil {
		return nil, err
	}
	if a.alg == "Ed25519" {
		b = append([]byte(domainPrefix), b...)
	}
	return b, nil
}

func isAlphabet(s string, urlSafe bool) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case !urlSafe && (c == '+' || c == '/' || c == '='):
		case urlSafe && (c == '-' || c == '_'):
		default:
			return false
		}
	}
	return true
}

// decodeSignature decodes sig in the alphabet bound to alg. Ed25519 uses
// canonical padded standard base64, ed25519 uses canonical unpadded
// base64url. There is no fallback to the other alphabet. Go's base64 decoder
// skips CR and LF, so the alphabet is checked first.
func decodeSignature(alg, sig string) ([]byte, bool) {
	var raw []byte
	var err error
	switch alg {
	case "Ed25519":
		if !isAlphabet(sig, false) {
			return nil, false
		}
		raw, err = base64.StdEncoding.Strict().DecodeString(sig)
	case "ed25519":
		if !isAlphabet(sig, true) {
			return nil, false
		}
		raw, err = base64.RawURLEncoding.Strict().DecodeString(sig)
	default:
		return nil, false
	}
	if err != nil || len(raw) != ed25519.SignatureSize {
		return nil, false
	}
	return raw, true
}

// signatureValid is step 10. Every failure, including a key that cannot be
// decoded or a preimage that cannot be canonicalized, is a signature failure.
func signatureValid(root canon.Value, a *artifact, key Key) bool {
	pub, ok := decodePublicKey(key.PublicKey)
	if !ok {
		return false
	}
	sig, ok := decodeSignature(a.alg, a.sig)
	if !ok {
		return false
	}
	msg, err := buildPreimage(root, a)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, msg, sig)
}
