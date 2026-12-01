package vectors

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/holistis/oxdeai-go-verifier/internal/verify"
)

// Row is one line of a corpus table.
type Row struct {
	ID       string
	Verdict  string // ALLOW, DENY, OK, ERROR, or NOT_SUPPORTED
	Code     string
	Step     int // 0 when the corpus has no step
	Expected string
	Result   string // match, mismatch or not_supported
	// StepDiffers is set when verdict and code match but the corpus names a
	// different deciding step. It is reported, not counted as a mismatch.
	StepDiffers bool
	Reason      string
}

// Result values of Row.Result.
const (
	ResMatch        = "match"
	ResMismatch     = "mismatch"
	ResNotSupported = "not_supported"
)

// Corpus is the table of one vector file.
type Corpus struct {
	Name string
	Rows []Row
}

type expected struct {
	Status          string   `json:"status"`
	Step            int      `json:"step"`
	DeterminingCode string   `json:"determining_code"`
	Codes           []string `json:"codes"`
}

func (e expected) verdict() string {
	if e.Status == "ok" {
		return "ALLOW"
	}
	return "DENY"
}

func (e expected) code() string {
	if e.DeterminingCode != "" {
		return e.DeterminingCode
	}
	if len(e.Codes) > 0 {
		return e.Codes[0]
	}
	return ""
}

type optionVector struct {
	ID       string                     `json:"id"`
	Artifact json.RawMessage            `json:"artifact"`
	Options  map[string]json.RawMessage `json:"options"`
	Expected expected                   `json:"expected"`
}

type optionCorpus struct {
	VerifierOptions map[string]json.RawMessage `json:"verifier_options"`
	Vectors         []optionVector             `json:"vectors"`
}

// mergeOptions overlays per-case options on the corpus options. A null value
// removes the option, as the corpus note says.
func mergeOptions(base, over map[string]json.RawMessage) ([]byte, error) {
	merged := map[string]json.RawMessage{}
	for k, v := range base {
		merged[k] = v
	}
	for k, v := range over {
		if string(v) == "null" {
			delete(merged, k)
			continue
		}
		merged[k] = v
	}
	return json.Marshal(merged)
}

func describe(r verify.Result) (verdict, code string, step int) {
	return r.Verdict(), r.Code, r.Step
}

// RunOptionCorpus runs a corpus that carries verifier_options, per-case
// options and an expected verdict (the precedence and wire-encoding files).
func RunOptionCorpus(path, name string) (Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Corpus{}, err
	}
	var c optionCorpus
	if err := json.Unmarshal(data, &c); err != nil {
		return Corpus{}, fmt.Errorf("%s: %w", name, err)
	}
	out := Corpus{Name: name}
	for _, v := range c.Vectors {
		row := Row{ID: v.ID}
		want := v.Expected
		row.Expected = fmt.Sprintf("%s %s", want.verdict(), want.code())
		if want.Step != 0 {
			row.Expected += fmt.Sprintf(" step %d", want.Step)
		}
		optBytes, err := mergeOptions(c.VerifierOptions, v.Options)
		if err != nil {
			return Corpus{}, err
		}
		cfg, err := verify.ParseOptions(optBytes)
		var nse *verify.NotSupportedError
		if errors.As(err, &nse) {
			row.Verdict, row.Result, row.Reason = "NOT_SUPPORTED", ResNotSupported, nse.Reason
			out.Rows = append(out.Rows, row)
			continue
		} else if err != nil {
			return Corpus{}, err
		}
		res := verify.Verify(v.Artifact, cfg, nil)
		fillRow(&row, res, want)
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

func fillRow(row *Row, res verify.Result, want expected) {
	if res.ConfigError != "" {
		row.Verdict, row.Code, row.Reason = "CONFIG_ERROR", "-", res.ConfigError
		row.Result = ResMismatch
		return
	}
	row.Verdict, row.Code, row.Step = describe(res)
	if row.Code == "" {
		row.Code = "-"
	}
	wantCode := want.code()
	if wantCode == "" {
		wantCode = "-"
	}
	if row.Verdict == want.verdict() && row.Code == wantCode {
		row.Result = ResMatch
		row.StepDiffers = want.Step != 0 && want.Step != row.Step
	} else {
		row.Result = ResMismatch
	}
}

// The authorization-v1 corpus has a flat key list and states its expectation
// in PEP vocabulary, with no verifier options (SG-013, SG-014). The values
// below are the choices recorded in SPEC-GAPS.md.
const (
	authCorpusNow      = 1712448050 // named in the description of auth-expiry-wins-over-expires-at
	authCorpusAudience = "pep-gateway.local"
	authCorpusIssuer   = "issuer-1" // the only issuer in the corpus
)

// pepToCode maps the PEP vocabulary of the corpus to verifier codes
// (authorization-v1.md section 14). The two binding rows have no AUTH_ code.
var pepToCode = map[string]string{
	"EXPIRED":              verify.CodeExpired,
	"UNKNOWN_KID":          verify.CodeKidUnknown,
	"INVALID_SIGNATURE":    verify.CodeSignatureInvalid,
	"STATE_HASH_MISSING":   verify.CodeMissingField,
	"INTENT_HASH_MISMATCH": verify.CodeIntentHashMismatch,
	"STATE_HASH_MISMATCH":  verify.CodeStateHashMismatch,
}

type authVector struct {
	ID             string          `json:"id"`
	Artifact       json.RawMessage `json:"artifact"`
	ProposedAction json.RawMessage `json:"proposed_action"`
	StateSnapshot  json.RawMessage `json:"state_snapshot"`
	Expected       struct {
		Decision string  `json:"decision"`
		Error    *string `json:"error"`
	} `json:"expected"`
}

type authCorpus struct {
	Keys []struct {
		Kid          string `json:"kid"`
		Alg          string `json:"alg"`
		PublicKeyPEM string `json:"public_key_pem"`
	} `json:"keys"`
	Vectors []authVector `json:"vectors"`
}

// RunAuthorizationCorpus runs authorization-v1.json.
func RunAuthorizationCorpus(path string) (Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Corpus{}, err
	}
	var c authCorpus
	if err := json.Unmarshal(data, &c); err != nil {
		return Corpus{}, fmt.Errorf("authorization-v1: %w", err)
	}
	type keyJSON struct {
		Kid       string `json:"kid"`
		Alg       string `json:"alg"`
		PublicKey string `json:"public_key"`
	}
	var keys []keyJSON
	for _, k := range c.Keys {
		keys = append(keys, keyJSON{k.Kid, k.Alg, k.PublicKeyPEM})
	}
	opts := map[string]any{
		"now":                          authCorpusNow,
		"mode":                         "strict",
		"requireSignatureVerification": true,
		"expectedAudience":             authCorpusAudience,
		"trustedKeySets": []any{map[string]any{
			"issuer": authCorpusIssuer, "version": "1", "keys": keys,
		}},
	}
	optBytes, err := json.Marshal(opts)
	if err != nil {
		return Corpus{}, err
	}
	out := Corpus{Name: filepath.Base(path)}
	for _, v := range c.Vectors {
		row := Row{ID: v.ID}
		wantVerdict, wantCode := v.Expected.Decision, "-"
		if v.Expected.Error != nil {
			if mapped, ok := pepToCode[*v.Expected.Error]; ok {
				wantCode = mapped
			} else {
				wantCode = "?" + *v.Expected.Error
			}
		}
		row.Expected = wantVerdict + " " + wantCode
		cfg, err := verify.ParseOptions(optBytes)
		if err != nil {
			return Corpus{}, err
		}
		var b *verify.Boundary
		if len(v.ProposedAction) > 0 || len(v.StateSnapshot) > 0 {
			b = &verify.Boundary{Action: v.ProposedAction, State: v.StateSnapshot}
		}
		res := verify.Verify(v.Artifact, cfg, b)
		fillRow(&row, res, expected{Status: statusOf(wantVerdict), DeterminingCode: wantCodeOrEmpty(wantCode)})
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

func statusOf(verdict string) string {
	if verdict == "ALLOW" {
		return "ok"
	}
	return "invalid"
}

func wantCodeOrEmpty(c string) string {
	if c == "-" {
		return ""
	}
	return c
}
