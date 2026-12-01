// Command verify-vectors runs every in-scope corpus and prints one table per
// corpus. It exits 0 when each case matches or is a classified known
// finding, 1 when a mismatch is unclassified, a finding is stale or an input
// hash differs, and 2 when it cannot run.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/holistis/oxdeai-go-verifier/internal/vectors"
)

// repoRoot walks up from the working directory to the directory with go.mod.
func repoRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found above the working directory")
		}
		dir = parent
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errOut io.Writer) int {
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	fs := flag.NewFlagSet("verify-vectors", flag.ContinueOnError)
	fs.SetOutput(errOut)
	input := fs.String("input", filepath.Join(root, "input"), "directory with the pinned spec inputs")
	manifest := fs.String("manifest", filepath.Join(root, "INPUT-MANIFEST.sha256"), "input hash manifest")
	findingsPath := fs.String("findings", filepath.Join(root, "KNOWN-FINDINGS.json"), "classified mismatches")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	m, err := vectors.CheckManifest(*manifest, *input)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	fmt.Fprintf(out, "input manifest: %d of %d files match their pinned sha256\n", m.OK, m.Total)
	for _, f := range m.Failed {
		fmt.Fprintf(out, "  input problem: %s\n", f)
	}

	corpora, err := vectors.RunAll(filepath.Join(*input, "docs", "spec", "test-vectors"))
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	findings, err := vectors.LoadFindings(*findingsPath)
	if err != nil {
		fmt.Fprintln(errOut, "error:", err)
		return 2
	}
	t, problems := vectors.Report(out, corpora, findings)

	fmt.Fprintf(out, "\nTOTAL: %d cases, %d match, %d mismatch (%d classified, %d unclassified), %d NOT_SUPPORTED, %d step differs\n",
		t.Cases, t.Match, t.Mismatch, t.Classified, t.Unclassified, t.NotSupported, t.StepDiffers)
	for _, class := range []string{vectors.ClassImplementationBug, vectors.ClassReferenceBug, vectors.ClassSpecGap} {
		if n := t.ByClass[class]; n > 0 {
			fmt.Fprintf(out, "  classified as %s: %d\n", class, n)
		}
	}
	if len(m.Failed) > 0 {
		problems = append(problems, "input files differ from the pinned manifest")
	}
	for _, p := range problems {
		fmt.Fprintln(out, "PROBLEM:", p)
	}
	if len(problems) > 0 {
		return 1
	}
	return 0
}
