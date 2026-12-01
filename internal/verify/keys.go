package verify

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"strings"
)

// canonicalKeyAlg is the key algorithm used for every lookup, whether the
// artifact says "Ed25519" or "ed25519" (authorization-v1.md section 8).
const canonicalKeyAlg = "Ed25519"

// resolveKey is step 8. The kid is looked up only in the key sets whose
// issuer equals the artifact issuer exactly. No other issuer is searched.
// An unknown issuer, an unknown kid, an ambiguous match (the same kid twice)
// and a key entry that is not an Ed25519 key all fail.
func resolveKey(cfg *Config, issuer, kid string) (Key, bool) {
	var matches []Key
	for _, set := range cfg.KeySets {
		if set.Issuer != issuer {
			continue
		}
		for _, k := range set.Keys {
			if !k.Malformed && k.Kid == kid {
				matches = append(matches, k)
			} else if k.Malformed && k.Kid == kid && k.Kid != "" {
				// A malformed entry that claims this kid is ambiguity,
				// not absence. It still fails the step.
				return Key{}, false
			}
		}
	}
	if len(matches) != 1 {
		return Key{}, false
	}
	if matches[0].Alg != canonicalKeyAlg {
		return Key{}, false
	}
	return matches[0], true
}

// keyActive is step 9: status and validity window of the resolved key at
// the verification time. A status other than "active" and a window that
// does not contain now both fail. The window is inclusive at both ends.
func keyActive(k Key, now int64) bool {
	if k.HasStatus && k.Status != "active" {
		return false
	}
	if k.HasNotBefore && now < k.NotBefore {
		return false
	}
	if k.HasNotAfter && now > k.NotAfter {
		return false
	}
	return true
}

// decodePublicKey accepts a PEM block or bare base64 of an SPKI DER Ed25519
// key. Anything else, including raw 32 byte keys, is rejected.
func decodePublicKey(s string) (ed25519.PublicKey, bool) {
	var der []byte
	if block, rest := pem.Decode([]byte(s)); block != nil {
		if block.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
			return nil, false
		}
		der = block.Bytes
	} else {
		b, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(s))
		if err != nil {
			return nil, false
		}
		der = b
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, false
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok || len(ed) != ed25519.PublicKeySize {
		return nil, false
	}
	return ed, true
}
