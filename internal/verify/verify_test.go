package verify

import (
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestValidShapes(t *testing.T) {
	for name, s := range map[string]shape{"flat": shapeFlat, "nested with top level": shapeNestedTop, "sift": shapeSift} {
		t.Run(name, func(t *testing.T) {
			art := signArtifact(t, baseFields(), s)
			mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 0, "")
		})
	}
}

func TestPreconditionsAreConfigErrors(t *testing.T) {
	art := marshal(t, signArtifact(t, baseFields(), shapeFlat))
	noNow := baseConfig()
	noNow.HasNow = false
	noKeys := baseConfig()
	noKeys.KeySetsSupplied = false
	lax := baseConfig()
	lax.Strict = false
	for name, cfg := range map[string]*Config{"no now": noNow, "no key sets": noKeys, "not strict": lax, "nil config": nil} {
		r := Verify(art, cfg, nil)
		if r.Valid || r.ConfigError == "" || r.Code != "" || r.Step != 0 {
			t.Errorf("%s: want a configuration error without code, got %+v", name, r)
		}
		if r.Verdict() != "DENY" {
			t.Errorf("%s: a configuration error must still deny", name)
		}
	}
}

func TestStep1(t *testing.T) {
	for name, in := range map[string]string{
		"array": `[]`, "string": `"x"`, "null": `null`, "empty": ``, "truncated": `{"auth_id":`,
		"duplicate key": `{"auth_id":"a","auth_id":"b"}`, "trailing": `{} {}`, "invalid utf8": "{\"a\":\"\xff\"}",
	} {
		mustResult(t, Verify([]byte(in), baseConfig(), nil), 1, CodeMissingField)
		_ = name
	}
}

func TestStep2(t *testing.T) {
	type mut func(f map[string]any)
	cases := []struct {
		name string
		mut  mut
		code string
	}{
		{"unknown field", func(f map[string]any) { f["memo"] = "x" }, CodeSignatureInvalid},
		{"authorization_id differs", func(f map[string]any) { f["authorization_id"] = "other" }, CodeSignatureInvalid},
		{"authorization_id not a string", func(f map[string]any) { f["authorization_id"] = 5 }, CodeSignatureInvalid},
		{"policy_version not a string", func(f map[string]any) { f["policy_version"] = 5 }, CodeSignatureInvalid},
		{"state_snapshot_hash not a string", func(f map[string]any) { f["state_snapshot_hash"] = []any{} }, CodeSignatureInvalid},
		{"engine_signature not a string", func(f map[string]any) { f["engine_signature"] = nil }, CodeSignatureInvalid},
		{"missing auth_id", func(f map[string]any) { delete(f, "auth_id") }, CodeMissingField},
		{"missing issuer", func(f map[string]any) { delete(f, "issuer") }, CodeMissingField},
		{"missing audience", func(f map[string]any) { delete(f, "audience") }, CodeMissingField},
		{"missing decision", func(f map[string]any) { delete(f, "decision") }, CodeMissingField},
		{"missing intent_hash", func(f map[string]any) { delete(f, "intent_hash") }, CodeMissingField},
		{"missing state_hash", func(f map[string]any) { delete(f, "state_hash") }, CodeMissingField},
		{"missing policy_id", func(f map[string]any) { delete(f, "policy_id") }, CodeMissingField},
		{"missing issued_at", func(f map[string]any) { delete(f, "issued_at") }, CodeMissingField},
		{"issued_at string", func(f map[string]any) { f["issued_at"] = "1730000000" }, CodeMissingField},
		{"issued_at float", func(f map[string]any) { f["issued_at"] = json.Number("1730000000.5") }, CodeMissingField},
		{"issued_at unsafe", func(f map[string]any) { f["issued_at"] = json.Number("9007199254740993") }, CodeMissingField},
		{"issuer not a string", func(f map[string]any) { f["issuer"] = 1 }, CodeMissingField},
		{"intent_hash uppercase", func(f map[string]any) { f["intent_hash"] = strings.Repeat("A", 64) }, CodeMissingField},
		{"intent_hash short", func(f map[string]any) { f["intent_hash"] = "abc" }, CodeMissingField},
		{"state_hash not hex", func(f map[string]any) { f["state_hash"] = strings.Repeat("g", 64) }, CodeMissingField},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := baseFields()
			c.mut(f)
			mustResult(t, Verify(marshal(t, signArtifact(t, f, shapeNestedTop)), baseConfig(), nil), 2, c.code)
		})
	}
	t.Run("signature shapes", func(t *testing.T) {
		good := signArtifact(t, baseFields(), shapeNestedTop)
		for name, mut := range map[string]struct {
			fn   func(a map[string]any)
			code string
		}{
			"missing signature":        {func(a map[string]any) { delete(a, "signature") }, CodeMissingField},
			"signature number":         {func(a map[string]any) { a["signature"] = 5 }, CodeMissingField},
			"signature null":           {func(a map[string]any) { a["signature"] = nil }, CodeMissingField},
			"signature array":          {func(a map[string]any) { a["signature"] = []any{} }, CodeMissingField},
			"nested sig missing":       {func(a map[string]any) { delete(a["signature"].(map[string]any), "sig") }, CodeMissingField},
			"nested kid not string":    {func(a map[string]any) { a["signature"].(map[string]any)["kid"] = 1 }, CodeMissingField},
			"nested extra field":       {func(a map[string]any) { a["signature"].(map[string]any)["x"] = "y" }, CodeSignatureInvalid},
			"flat without top alg":     {func(a map[string]any) { a["signature"] = "AAAA"; delete(a, "alg") }, CodeMissingField},
			"flat without top kid":     {func(a map[string]any) { a["signature"] = "AAAA"; delete(a, "kid") }, CodeMissingField},
			"flat with alg not string": {func(a map[string]any) { a["signature"] = "AAAA"; a["alg"] = 1 }, CodeMissingField},
		} {
			a := copyMap(good)
			a["signature"] = copyMap(good["signature"].(map[string]any))
			mut.fn(a)
			r := Verify(marshal(t, a), baseConfig(), nil)
			if r.Valid || r.Step != 2 || r.Code != mut.code {
				t.Errorf("%s: got %+v, want step 2 %s", name, r, mut.code)
			}
		}
	})
	t.Run("legacy fields accepted when well formed", func(t *testing.T) {
		f := baseFields()
		f["authorization_id"] = tAuthID
		f["policy_version"], f["state_snapshot_hash"], f["engine_signature"] = "v", "s", "e"
		art := signArtifact(t, baseFields(), shapeNestedTop)
		for k, v := range f {
			if k == "authorization_id" || k == "policy_version" || k == "state_snapshot_hash" || k == "engine_signature" {
				art[k] = v // not signed: the signature must still verify
			}
		}
		mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 0, "")
	})
	t.Run("optional signed fields are covered by the signature", func(t *testing.T) {
		f := baseFields()
		f["version"], f["nonce"], f["capability"] = "AuthorizationV1", "n-1", map[string]any{"b": 1, "a": []any{"x"}}
		art := signArtifact(t, f, shapeNestedTop)
		mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 0, "")
		art["nonce"] = "n-2"
		mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 10, CodeSignatureInvalid)
	})
}

func TestStep3And4(t *testing.T) {
	f := baseFields()
	f["auth_id"] = "e" + string(rune(0x301)) + "x"
	mustResult(t, Verify(marshal(t, signArtifact(t, f, shapeFlat)), baseConfig(), nil), 3, CodeIDNoncanonical)
	f["auth_id"] = string(rune(0xE9)) + "x"
	mustResult(t, Verify(marshal(t, signArtifact(t, f, shapeFlat)), baseConfig(), nil), 0, "")
	for _, d := range []any{"DENY", "allow", "", nil, 1, true} {
		f := baseFields()
		f["decision"] = d
		r := Verify(marshal(t, signArtifact(t, f, shapeFlat)), baseConfig(), nil)
		want := 4
		code := CodeDecisionInvalid
		if d == nil || d == 1 || d == true {
			want, code = 2, CodeMissingField // a non-string decision fails the type check first
		}
		mustResult(t, r, want, code)
	}
}

func TestStep5Algorithm(t *testing.T) {
	good := signArtifact(t, baseFields(), shapeNestedTop)
	setAlg := func(top, nested any) map[string]any {
		a := copyMap(good)
		a["signature"] = copyMap(good["signature"].(map[string]any))
		if top == nil {
			delete(a, "alg")
		} else {
			a["alg"] = top
		}
		a["signature"].(map[string]any)["alg"] = nested
		return a
	}
	for name, a := range map[string]map[string]any{
		"ED25519":               setAlg("ED25519", "ED25519"),
		"EdDSA":                 setAlg("EdDSA", "EdDSA"),
		"ed448":                 setAlg("ed448", "ed448"),
		"HMAC-SHA256":           setAlg("HMAC-SHA256", "HMAC-SHA256"),
		"empty":                 setAlg("", ""),
		"nested differs":        setAlg("Ed25519", "ed25519"),
		"top alg only differs":  setAlg("ed25519", "Ed25519"),
		"top alg null":          setAlg(nil, "Ed25519"), // alg removed, kid kept: partial pair
		"top alg is a number":   setAlg(5, "Ed25519"),
		"top alg is null value": func() map[string]any { a := setAlg("x", "Ed25519"); a["alg"] = nil; return a }(),
		"top kid differs":       func() map[string]any { a := copyMap(good); a["kid"] = "other"; return a }(),
		"top kid null value":    func() map[string]any { a := copyMap(good); a["kid"] = nil; return a }(),
		"top kid removed":       func() map[string]any { a := copyMap(good); delete(a, "kid"); return a }(),
		"top kid empty":         func() map[string]any { a := copyMap(good); a["kid"] = ""; return a }(),
		"flat ed25519":          func() map[string]any { a := copyMap(good); a["alg"] = "ed25519"; a["signature"] = "AAAA"; return a }(),
		"flat EdDSA":            func() map[string]any { a := copyMap(good); a["alg"] = "EdDSA"; a["signature"] = "AAAA"; return a }(),
	} {
		r := Verify(marshal(t, a), baseConfig(), nil)
		if r.Valid || r.Step != 5 || r.Code != CodeAlgUnsupported {
			t.Errorf("%s: got %+v, want step 5 AUTH_ALG_UNSUPPORTED", name, r)
		}
	}
}

func TestStep5Expiry(t *testing.T) {
	type tc struct {
		name  string
		s     shape
		build func(f map[string]any)
		step  int
		code  string
	}
	cases := []tc{
		{"expiry string", shapeNestedTop, func(f map[string]any) { f["expiry"] = "1730000060" }, 5, CodeMissingField},
		{"expiry float", shapeNestedTop, func(f map[string]any) { f["expiry"] = json.Number("1730000060.0") }, 5, CodeMissingField},
		{"expiry null", shapeNestedTop, func(f map[string]any) { f["expiry"] = nil }, 5, CodeMissingField},
		{"expiry unsafe", shapeNestedTop, func(f map[string]any) { f["expiry"] = json.Number("9007199254740993") }, 5, CodeMissingField},
		{"malformed expiry is not skipped for a good expires_at", shapeNestedTop, func(f map[string]any) {
			f["expiry"] = "x"
			f["expires_at"] = int64(1730000060)
		}, 5, CodeMissingField},
		{"malformed expires_at beside good expiry", shapeNestedTop, func(f map[string]any) { f["expires_at"] = "x" }, 5, CodeMissingField},
		{"neither", shapeNestedTop, func(f map[string]any) { delete(f, "expiry") }, 5, CodeMissingField},
		{"nested differing fields", shapeNestedTop, func(f map[string]any) { f["expires_at"] = int64(1730000099) }, 5, CodeSignatureInvalid},
		{"flat only expires_at", shapeFlat, func(f map[string]any) { f["expires_at"] = f["expiry"]; delete(f, "expiry") }, 5, CodeMissingField},
		{"flat differing alias", shapeFlat, func(f map[string]any) { f["expires_at"] = int64(1730000099) }, 5, CodeSignatureInvalid},
		{"flat equal alias accepted", shapeFlat, func(f map[string]any) { f["expires_at"] = f["expiry"] }, 0, ""},
		{"nested only expires_at accepted", shapeNestedTop, func(f map[string]any) { f["expires_at"] = f["expiry"]; delete(f, "expiry") }, 0, ""},
		{"nested equal fields accepted", shapeNestedTop, func(f map[string]any) { f["expires_at"] = f["expiry"] }, 0, ""},
		{"sift expires_at accepted", shapeSift, func(f map[string]any) {}, 0, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := baseFields()
			c.build(f)
			mustResult(t, Verify(marshal(t, signArtifact(t, f, c.s)), baseConfig(), nil), c.step, c.code)
		})
	}
	t.Run("flat alias is unsigned, nested alias is signed", func(t *testing.T) {
		// Flat: changing the alias after signing leaves the signature valid
		// only if it still equals expiry. Nested: both fields are signed.
		f := baseFields()
		f["expires_at"] = f["expiry"]
		art := signArtifact(t, f, shapeFlat)
		mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 0, "")
		delete(art, "expires_at")
		mustResult(t, Verify(marshal(t, art), baseConfig(), nil), 0, "")
	})
}

func TestStep6To9Config(t *testing.T) {
	art := marshal(t, signArtifact(t, baseFields(), shapeNestedTop))
	cfg := baseConfig()
	cfg.ExpectedIssuer = str("other")
	mustResult(t, Verify(art, cfg, nil), 6, CodeIssuerMismatch)
	cfg.ExpectedIssuer = nil
	mustResult(t, Verify(art, cfg, nil), 0, "")

	cfg = baseConfig()
	cfg.AuthoritiesSupplied = true
	mustResult(t, Verify(art, cfg, nil), 7, CodeIssuerPolicyNotAuth) // empty list denies
	cfg.Authorities = []Authority{{Issuer: tIssuer, PolicyID: "other"}, {Issuer: "other", PolicyID: strings.Repeat("c", 64)}}
	mustResult(t, Verify(art, cfg, nil), 7, CodeIssuerPolicyNotAuth)
	cfg.Authorities = append(cfg.Authorities, Authority{Issuer: tIssuer, PolicyID: strings.Repeat("c", 64)})
	mustResult(t, Verify(art, cfg, nil), 0, "")

	// Step 8: no key set for the issuer, a key set of another issuer that
	// holds the right kid, an unknown kid, a duplicate kid, a wrong key alg.
	_, pub := testKey()
	cfg = baseConfig()
	cfg.KeySets = nil
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	cfg.KeySets = []KeySet{{Issuer: "other", Keys: []Key{{Kid: tKid, Alg: "Ed25519", PublicKey: pub}}}}
	cfg.ExpectedIssuer = nil
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{{Kid: "other", Alg: "Ed25519", PublicKey: pub}}}}
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	k := Key{Kid: tKid, Alg: "Ed25519", PublicKey: pub}
	cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{k, k}}}
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{k}}, {Issuer: tIssuer, Keys: []Key{k}}}
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{{Kid: tKid, Alg: "ed448", PublicKey: pub}}}}
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{{Kid: tKid, Malformed: true}}}}
	mustResult(t, Verify(art, cfg, nil), 8, CodeKidUnknown)
	// A key set of the issuer is found even when other sets come first.
	cfg.KeySets = []KeySet{{Issuer: "other", Keys: []Key{k}}, {Issuer: tIssuer, Keys: []Key{k}}}
	mustResult(t, Verify(art, cfg, nil), 0, "")
}

func TestStep9KeyValidity(t *testing.T) {
	art := marshal(t, signArtifact(t, baseFields(), shapeNestedTop))
	_, pub := testKey()
	run := func(mod func(k *Key)) Result {
		cfg := baseConfig()
		k := Key{Kid: tKid, Alg: "Ed25519", PublicKey: pub}
		mod(&k)
		cfg.KeySets = []KeySet{{Issuer: tIssuer, Keys: []Key{k}}}
		return Verify(art, cfg, nil)
	}
	mustResult(t, run(func(k *Key) { k.HasStatus, k.Status = true, "active" }), 0, "")
	mustResult(t, run(func(k *Key) { k.HasStatus, k.Status = true, "revoked" }), 9, CodeKeyInactive)
	mustResult(t, run(func(k *Key) { k.HasStatus, k.Status = true, "retired" }), 9, CodeKeyInactive)
	mustResult(t, run(func(k *Key) { k.HasStatus, k.Status = true, "" }), 9, CodeKeyInactive)
	mustResult(t, run(func(k *Key) { k.HasNotAfter, k.NotAfter = true, tNow }), 0, "")
	mustResult(t, run(func(k *Key) { k.HasNotAfter, k.NotAfter = true, tNow-1 }), 9, CodeKeyInactive)
	mustResult(t, run(func(k *Key) { k.HasNotBefore, k.NotBefore = true, tNow }), 0, "")
	mustResult(t, run(func(k *Key) { k.HasNotBefore, k.NotBefore = true, tNow+1 }), 9, CodeKeyInactive)
	mustResult(t, run(func(k *Key) { k.HasNotBefore, k.NotBefore, k.HasNotAfter, k.NotAfter = true, tNow-5, true, tNow+5 }), 0, "")
}

func TestStep10Signature(t *testing.T) {
	good := signArtifact(t, baseFields(), shapeNestedTop)
	sigOf := func(a map[string]any) string { return a["signature"].(map[string]any)["sig"].(string) }
	withSig := func(sig string) []byte {
		a := copyMap(good)
		a["signature"] = map[string]any{"alg": "Ed25519", "kid": tKid, "sig": sig}
		return marshal(t, a)
	}
	g := sigOf(good)
	bad := map[string]string{
		"empty":                 "",
		"all A":                 strings.Repeat("A", 88),
		"truncated":             g[:len(g)-4],
		"unpadded":              strings.TrimRight(g, "="),
		"newline inside":        g[:10] + "\n" + g[10:],
		"carriage return":       g + "\r\n",
		"space":                 g[:10] + " " + g[10:],
		"url alphabet":          strings.NewReplacer("+", "-", "/", "_").Replace(g),
		"non canonical padding": g[:len(g)-3] + "B==",
		"wrong signature":       "Af5eRVCul7WkikwUdXybaEWgAYBmt3ILlpyPIF94+Y40eCWNdGZuTgWRC+jMfKQrZ9DSeBrsBrqMi6C7fiLnAw==",
	}
	for name, sig := range bad {
		r := Verify(withSig(sig), baseConfig(), nil)
		if r.Valid || r.Step != 10 || r.Code != CodeSignatureInvalid {
			t.Errorf("%s: got %+v", name, r)
		}
	}
	// Tampering any signed field breaks the signature.
	for _, field := range []string{"auth_id", "issuer", "audience", "decision", "intent_hash", "state_hash", "policy_id", "issued_at", "expiry"} {
		a := copyMap(good)
		switch v := a[field].(type) {
		case string:
			if field == "decision" || field == "issuer" || field == "audience" {
				continue // changing these fails an earlier step; covered elsewhere
			}
			if field == "auth_id" {
				a[field] = strings.Repeat("2", 64)
			} else {
				a[field] = strings.Repeat("d", 64)
			}
		case int64:
			a[field] = v + 1
		}
		r := Verify(marshal(t, a), baseConfig(), nil)
		if r.Valid || r.Step != 10 || r.Code != CodeSignatureInvalid {
			t.Errorf("tamper %s: got %+v", field, r)
		}
	}
	// Domain separation: a signature over the unprefixed preimage is not
	// accepted for Ed25519, and the prefixed one is not accepted for ed25519.
	sift := signArtifact(t, baseFields(), shapeSift)
	sift["signature"].(map[string]any)["alg"] = "Ed25519"
	sift["signature"].(map[string]any)["sig"] = base64Std(sift["signature"].(map[string]any)["sig"].(string))
	if r := Verify(marshal(t, sift), baseConfig(), nil); r.Valid || r.Code != CodeSignatureInvalid {
		t.Errorf("cross encoding: got %+v", r)
	}
	// A different key does not verify.
	cfg := baseConfig()
	cfg.KeySets[0].Keys[0].PublicKey = "MCowBQYDK2VwAyEAWiMMGTYK7zzHwZXLzDpCshxAH6Lgx8gVsJaixePuY7g="
	mustResult(t, Verify(marshal(t, good), cfg, nil), 10, CodeSignatureInvalid)
}

func TestPublicKeyFormats(t *testing.T) {
	good := marshal(t, signArtifact(t, baseFields(), shapeNestedTop))
	_, pemKey := testKey()
	bare := strings.NewReplacer("-----BEGIN PUBLIC KEY-----", "", "-----END PUBLIC KEY-----", "", "\n", "").Replace(pemKey)
	for name, key := range map[string]string{"pem": pemKey, "bare base64 spki": bare, "bare with spaces": " " + bare + "\n"} {
		cfg := baseConfig()
		cfg.KeySets[0].Keys[0].PublicKey = key
		if r := Verify(good, cfg, nil); !r.Valid {
			t.Errorf("%s: want ALLOW, got %+v", name, r)
		}
	}
	for name, key := range map[string]string{
		"empty":            "",
		"garbage":          "not a key",
		"raw 32 bytes b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"wrong pem type":   strings.Replace(pemKey, "PUBLIC KEY", "PRIVATE KEY", 2),
		"pem with trailer": pemKey + "extra",
		"truncated der":    bare[:len(bare)-8],
		"rsa style der":    "MAsGCSqGSIb3DQEBAQ==",
	} {
		cfg := baseConfig()
		cfg.KeySets[0].Keys[0].PublicKey = key
		r := Verify(good, cfg, nil)
		if r.Valid || r.Step != 10 || r.Code != CodeSignatureInvalid {
			t.Errorf("%s: got %+v, want step 10 AUTH_SIGNATURE_INVALID", name, r)
		}
	}
}

func TestStep11To14(t *testing.T) {
	art := marshal(t, signArtifact(t, baseFields(), shapeNestedTop))
	at := func(now int64) Result { c := baseConfig(); c.Now = now; return Verify(art, c, nil) }
	mustResult(t, at(1730000059), 0, "")
	mustResult(t, at(1730000060), 11, CodeExpired)
	mustResult(t, at(1730000061), 11, CodeExpired)
	mustResult(t, at(1729999999), 0, "") // verifier clock behind issued_at is fine

	// issued_at is 1730000000. now + 300 >= issued_at is allowed.
	mustResult(t, at(1730000000-300), 0, "")
	mustResult(t, at(1730000000-301), 12, CodeIssuedAtImplausible)
	cfg := baseConfig()
	cfg.MaxFutureSkewSet, cfg.MaxFutureIssuedAtSkewSeconds = true, 0
	cfg.Now = 1730000000
	mustResult(t, Verify(art, cfg, nil), 0, "")
	cfg.Now = 1729999999
	mustResult(t, Verify(art, cfg, nil), 12, CodeIssuedAtImplausible)

	cfg = baseConfig()
	cfg.ExpectedAudience = str("other")
	mustResult(t, Verify(art, cfg, nil), 13, CodeAudienceMismatch)
	cfg.ExpectedAudience = nil // no expected audience: fail closed
	mustResult(t, Verify(art, cfg, nil), 13, CodeAudienceMismatch)

	cfg = baseConfig()
	cfg.ExpectedPolicyID = str("other")
	mustResult(t, Verify(art, cfg, nil), 14, CodePolicyIDMismatch)
	cfg.ExpectedPolicyID = str(strings.Repeat("c", 64))
	mustResult(t, Verify(art, cfg, nil), 0, "")
}

func TestStep15And16(t *testing.T) {
	action := `{"tool":"payments.charge","type":"EXECUTE","params":{"amount":"500"}}`
	canonAction, _ := canonForTest(action)
	state := `{"spent":0}`
	canonState, _ := canonForTest(state)
	f := baseFields()
	f["intent_hash"] = sha(canonAction)
	f["state_hash"] = sha(canonState)
	art := marshal(t, signArtifact(t, f, shapeNestedTop))

	cfg := baseConfig()
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(action), State: []byte(state)}), 0, "")

	cfg = baseConfig()
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(`{"tool":"other"}`), State: []byte(state)}), 15, CodeIntentHashMismatch)
	if cfg.Replay.IsConsumed(tAuthID) {
		t.Fatal("a failed boundary binding must leave the auth_id unconsumed")
	}
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(action), State: []byte(`{"spent":1}`)}), 15, CodeStateHashMismatch)
	if cfg.Replay.IsConsumed(tAuthID) {
		t.Fatal("a failed state binding must leave the auth_id unconsumed")
	}
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(`{"x":1.5}`)}), 15, CodeIntentHashMismatch) // not canonicalizable
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(`not json`)}), 15, CodeIntentHashMismatch)
	// Intent is checked before state.
	mustResult(t, Verify(art, cfg, &Boundary{Action: []byte(`{"tool":"other"}`), State: []byte(`{"spent":1}`)}), 15, CodeIntentHashMismatch)
	// Only the action presented: the state is not checked.
	mustResult(t, Verify(art, baseConfig(), &Boundary{Action: []byte(action)}), 0, "")
	// Only the state presented: the action is not checked (the locked vectors sb-auth-allow-valid and sb-auth-state-mismatch do this).
	mustResult(t, Verify(art, baseConfig(), &Boundary{State: []byte(state)}), 0, "")
	// A boundary that presents neither binds nothing: fail closed at step 15, and nothing is consumed.
	cfg = baseConfig()
	mustResult(t, Verify(art, cfg, &Boundary{}), 15, CodeIntentHashMismatch)
	if cfg.Replay.IsConsumed(tAuthID) {
		t.Fatal("a boundary that presents nothing must leave the auth_id unconsumed")
	}
	mustResult(t, Verify(art, cfg, &Boundary{Action: nil, State: nil}), 15, CodeIntentHashMismatch)

	// Consumption: the first presentation spends the id, the second is a replay.
	cfg = baseConfig()
	b := &Boundary{Action: []byte(action), State: []byte(state)}
	mustResult(t, Verify(art, cfg, b), 0, "")
	mustResult(t, Verify(art, cfg, b), 16, CodeReplay)
	// Without a boundary the store is only read, never written.
	cfg = baseConfig()
	mustResult(t, Verify(art, cfg, nil), 0, "")
	mustResult(t, Verify(art, cfg, nil), 0, "")
	if cfg.Replay.IsConsumed(tAuthID) {
		t.Fatal("verification outside a boundary must not consume")
	}
	cfg.Replay = NewMemoryReplay(tAuthID)
	mustResult(t, Verify(art, cfg, nil), 16, CodeReplay)
	// No store configured: step 16 is skipped.
	cfg.Replay = nil
	mustResult(t, Verify(art, cfg, nil), 0, "")
}

func TestUnauthenticatedInputNeverConsumes(t *testing.T) {
	good := signArtifact(t, baseFields(), shapeNestedTop)
	bad := copyMap(good)
	bad["signature"] = map[string]any{"alg": "Ed25519", "kid": tKid, "sig": strings.Repeat("A", 86) + "=="}
	cfg := baseConfig()
	mustResult(t, Verify(marshal(t, bad), cfg, &Boundary{Action: []byte(`{}`)}), 10, CodeSignatureInvalid)
	if cfg.Replay.IsConsumed(tAuthID) {
		t.Fatal("an unauthenticated artifact must not consume the auth_id")
	}
}

func TestConcurrentConsumeAllowsExactlyOne(t *testing.T) {
	action := `{"a":1}`
	canonAction, _ := canonForTest(action)
	f := baseFields()
	f["intent_hash"] = sha(canonAction)
	art := marshal(t, signArtifact(t, f, shapeFlat))
	cfg := baseConfig()
	var wg sync.WaitGroup
	var allowed, replayed int32
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := Verify(art, cfg, &Boundary{Action: []byte(action)})
			switch {
			case r.Valid:
				atomic.AddInt32(&allowed, 1)
			case r.Code == CodeReplay:
				atomic.AddInt32(&replayed, 1)
			}
		}()
	}
	wg.Wait()
	if allowed != 1 || replayed != 63 {
		t.Fatalf("allowed=%d replayed=%d, want 1 and 63", allowed, replayed)
	}
}

// defect injects one failure at a known step into a scenario.
type scenario struct {
	fields map[string]any
	cfg    *Config
	b      *Boundary
	post   []func(a map[string]any)
}

type defect struct {
	step int
	code string
	pre  func(s *scenario)
}

func defects() []defect {
	return []defect{
		{2, CodeSignatureInvalid, func(s *scenario) { s.fields["memo"] = "x" }},
		{3, CodeIDNoncanonical, func(s *scenario) { s.fields["auth_id"] = "e" + string(rune(0x301)) }},
		{4, CodeDecisionInvalid, func(s *scenario) { s.fields["decision"] = "DENY" }},
		{5, CodeSignatureInvalid, func(s *scenario) { s.fields["expires_at"] = int64(1730000099) }},
		{6, CodeIssuerMismatch, func(s *scenario) { s.cfg.ExpectedIssuer = str("other") }},
		{7, CodeIssuerPolicyNotAuth, func(s *scenario) { s.cfg.AuthoritiesSupplied = true }},
		{8, CodeKidUnknown, func(s *scenario) { s.cfg.KeySets[0].Keys[0].Kid = "k-unknown" }},
		{9, CodeKeyInactive, func(s *scenario) {
			s.cfg.KeySets[0].Keys[0].HasStatus = true
			s.cfg.KeySets[0].Keys[0].Status = "revoked"
		}},
		{10, CodeSignatureInvalid, func(s *scenario) {
			s.post = append(s.post, func(a map[string]any) {
				a["signature"].(map[string]any)["sig"] = strings.Repeat("A", 86) + "=="
			})
		}},
		{11, CodeExpired, func(s *scenario) { s.fields["expiry"] = int64(tNow) }},
		{12, CodeIssuedAtImplausible, func(s *scenario) { s.fields["issued_at"] = int64(tNow + 301) }},
		{13, CodeAudienceMismatch, func(s *scenario) { s.cfg.ExpectedAudience = str("other") }},
		{14, CodePolicyIDMismatch, func(s *scenario) { s.cfg.ExpectedPolicyID = str("other") }},
		{15, CodeIntentHashMismatch, func(s *scenario) { s.b = &Boundary{Action: []byte(`{"tool":"other"}`)} }},
		{16, CodeReplay, func(s *scenario) { s.cfg.Replay = NewMemoryReplay(tAuthID) }},
	}
}

func runScenario(t *testing.T, ds ...defect) Result {
	t.Helper()
	s := &scenario{fields: baseFields(), cfg: baseConfig()}
	for _, d := range ds {
		d.pre(s)
	}
	// Defect 8 renames the configured kid, defect 3 changes auth_id: both are
	// applied before signing so the signature stays valid for later steps.
	art := signArtifact(t, s.fields, shapeNestedTop)
	for _, p := range s.post {
		p(art)
	}
	return Verify(marshal(t, art), s.cfg, s.b)
}

// TestEveryDefectAloneAndInPairs proves the step order of verification-v1
// section 5: each defect alone is reported at its own step, and when two
// defects are present the one at the earlier step is the determining code.
func TestEveryDefectAloneAndInPairs(t *testing.T) {
	ds := defects()
	for _, d := range ds {
		r := runScenario(t, d)
		if r.Valid || r.Step != d.step || r.Code != d.code {
			t.Fatalf("defect at step %d alone: got %+v", d.step, r)
		}
	}
	for i := range ds {
		for j := i + 1; j < len(ds); j++ {
			a, b := ds[i], ds[j]
			r := runScenario(t, b, a) // apply in reverse to show order does not matter
			if r.Valid || r.Step != a.step || r.Code != a.code {
				t.Errorf("defects at steps %d and %d: got %+v, want step %d %s", a.step, b.step, r, a.step, a.code)
			}
		}
	}
	if r := runScenario(t); !r.Valid {
		t.Fatalf("no defect must be ALLOW, got %+v", r)
	}
}
