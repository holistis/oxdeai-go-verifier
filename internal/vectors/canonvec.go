package vectors

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/holistis/oxdeai-go-verifier/internal/canon"
)

type canonVector struct {
	ID                    string          `json:"id"`
	Status                string          `json:"status"`
	Input                 json.RawMessage `json:"input"`
	ExpectedCanonicalJSON string          `json:"expected_canonical_json"`
	ExpectedSHA256        string          `json:"expected_sha256"`
	ExpectedError         string          `json:"expected_error"`
}

// RunCanonicalizationCorpus runs canonicalization-v1.json. A case matches
// when the canonical bytes and their SHA-256 are equal, or when the error
// code is equal for an error case.
func RunCanonicalizationCorpus(path string) (Corpus, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Corpus{}, err
	}
	var vs []canonVector
	if err := json.Unmarshal(data, &vs); err != nil {
		return Corpus{}, fmt.Errorf("canonicalization-v1: %w", err)
	}
	out := Corpus{Name: "canonicalization-v1.json"}
	for _, v := range vs {
		row := Row{ID: v.ID}
		canonical, cerr := canon.CanonicalizeJSON(v.Input)
		switch v.Status {
		case "ok":
			row.Expected = "OK sha256 " + short(v.ExpectedSHA256)
			if cerr != nil {
				row.Verdict, row.Code, row.Result = "ERROR", errCode(cerr), ResMismatch
			} else {
				sum := canon.SHA256Hex(canonical)
				row.Verdict, row.Code = "OK", "sha256 "+short(sum)
				if string(canonical) == v.ExpectedCanonicalJSON && sum == v.ExpectedSHA256 {
					row.Result = ResMatch
				} else {
					row.Result = ResMismatch
				}
			}
		case "error":
			row.Expected = "ERROR " + v.ExpectedError
			if cerr == nil {
				row.Verdict, row.Code, row.Result = "OK", "sha256 "+short(canon.SHA256Hex(canonical)), ResMismatch
			} else {
				row.Verdict, row.Code = "ERROR", errCode(cerr)
				if row.Code == v.ExpectedError {
					row.Result = ResMatch
				} else {
					row.Result = ResMismatch
				}
			}
		default:
			row.Verdict, row.Result, row.Reason = "NOT_SUPPORTED", ResNotSupported, "unknown status "+v.Status
		}
		out.Rows = append(out.Rows, row)
	}
	return out, nil
}

func errCode(err error) string {
	if e, ok := err.(*canon.Error); ok {
		return e.Code
	}
	return "UNKNOWN"
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
