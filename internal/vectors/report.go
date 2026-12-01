package vectors

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Classification values of a mismatch (ISSUE-426, acceptance rule 1).
const (
	ClassImplementationBug = "implementation-bug"
	ClassReferenceBug      = "reference-bug"
	ClassSpecGap           = "spec-gap"
)

// Finding classifies one known mismatch. Every mismatch needs one.
type Finding struct {
	Corpus string `json:"corpus"`
	Case   string `json:"case"`
	Class  string `json:"class"`
	Gap    string `json:"gap"`
	Note   string `json:"note"`
}

// LoadFindings reads the known-findings file. A missing file means none.
func LoadFindings(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var fs []Finding
	if err := json.Unmarshal(data, &fs); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, f := range fs {
		switch f.Class {
		case ClassImplementationBug, ClassReferenceBug, ClassSpecGap:
		default:
			return nil, fmt.Errorf("%s: finding %s/%s has unknown class %q", path, f.Corpus, f.Case, f.Class)
		}
	}
	return fs, nil
}

// Totals counts the rows of one or more corpora.
type Totals struct {
	Cases, Match, Mismatch, NotSupported  int
	Classified, Unclassified, StepDiffers int
	ByClass                               map[string]int
}

func (t *Totals) add(o Totals) {
	t.Cases += o.Cases
	t.Match += o.Match
	t.Mismatch += o.Mismatch
	t.NotSupported += o.NotSupported
	t.Classified += o.Classified
	t.Unclassified += o.Unclassified
	t.StepDiffers += o.StepDiffers
	for k, v := range o.ByClass {
		t.ByClass[k] += v
	}
}

func pad(s string, n int) string {
	if len(s) >= n {
		return s
	}
	return s + strings.Repeat(" ", n-len(s))
}

// Report prints one table per corpus and a summary. It returns the totals
// and the list of problems that must fail the run: unclassified mismatches
// and findings that no longer correspond to a mismatch.
func Report(w io.Writer, corpora []Corpus, findings []Finding) (Totals, []string) {
	byKey := map[string]Finding{}
	for _, f := range findings {
		byKey[f.Corpus+"/"+f.Case] = f
	}
	used := map[string]bool{}
	grand := Totals{ByClass: map[string]int{}}
	var problems []string

	for _, c := range corpora {
		t := Totals{ByClass: map[string]int{}}
		idW, codeW, expW := 4, 4, 8
		for _, r := range c.Rows {
			idW, codeW, expW = max(idW, len(r.ID)), max(codeW, len(r.Code)), max(expW, len(r.Expected))
		}
		fmt.Fprintf(w, "\n== %s (%d cases) ==\n", c.Name, len(c.Rows))
		fmt.Fprintf(w, "%s  %s  %s  %s  %s  %s\n", pad("case", idW), pad("verdict", 13), pad("code", codeW), pad("step", 4), pad("expected", expW), "result")
		for _, r := range c.Rows {
			t.Cases++
			step := "-"
			if r.Step != 0 {
				step = fmt.Sprint(r.Step)
			}
			result := r.Result
			switch r.Result {
			case ResMatch:
				t.Match++
				if r.StepDiffers {
					t.StepDiffers++
					result = "match (step differs)"
				}
			case ResNotSupported:
				t.NotSupported++
				result = "NOT_SUPPORTED: " + r.Reason
			default:
				t.Mismatch++
				key := c.Name + "/" + r.ID
				if f, ok := byKey[key]; ok {
					used[key] = true
					t.Classified++
					t.ByClass[f.Class]++
					result = fmt.Sprintf("MISMATCH [%s %s]", f.Class, f.Gap)
				} else {
					t.Unclassified++
					result = "MISMATCH [unclassified]"
					problems = append(problems, "unclassified mismatch "+key)
				}
			}
			fmt.Fprintf(w, "%s  %s  %s  %s  %s  %s\n", pad(r.ID, idW), pad(r.Verdict, 13), pad(r.Code, codeW), pad(step, 4), pad(r.Expected, expW), result)
		}
		fmt.Fprintf(w, "-- %s: %d cases, %d match, %d mismatch (%d classified, %d unclassified), %d NOT_SUPPORTED\n",
			c.Name, t.Cases, t.Match, t.Mismatch, t.Classified, t.Unclassified, t.NotSupported)
		grand.add(t)
	}
	for _, f := range findings {
		if !used[f.Corpus+"/"+f.Case] {
			problems = append(problems, fmt.Sprintf("stale finding %s/%s: no such mismatch", f.Corpus, f.Case))
		}
	}
	return grand, problems
}

// RunAll runs the four corpora under dir in the order of ISSUE-426: the
// precedence and wire-encoding files first, then authorization-v1 and
// canonicalization-v1.
func RunAll(dir string) ([]Corpus, error) {
	var out []Corpus
	c, err := RunOptionCorpus(filepath.Join(dir, "authorization-precedence-v1.json"), "authorization-precedence-v1.json")
	if err != nil {
		return nil, err
	}
	out = append(out, c)
	c, err = RunOptionCorpus(filepath.Join(dir, "authorization-wire-encoding-v1.json"), "authorization-wire-encoding-v1.json")
	if err != nil {
		return nil, err
	}
	out = append(out, c)
	c, err = RunAuthorizationCorpus(filepath.Join(dir, "authorization-v1.json"))
	if err != nil {
		return nil, err
	}
	out = append(out, c)
	c, err = RunCanonicalizationCorpus(filepath.Join(dir, "canonicalization-v1.json"))
	if err != nil {
		return nil, err
	}
	return append(out, c), nil
}
