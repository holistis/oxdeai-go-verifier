// Command verify-vectors runs every in-scope corpus and prints one table per
// corpus. It exits 0 when each case matches or is a classified known
// finding, 1 when a mismatch is unclassified or an input hash differs, and 2
// when it cannot run.
package main

import (
	"flag"
	"fmt"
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
	root, err := repoRoot()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	input := flag.String("input", filepath.Join(root, "input"), "directory with the pinned spec inputs")
	manifest := flag.String("manifest", filepath.Join(root, "INPUT-MANIFEST.sha256"), "input hash manifest")
	findingsPath := flag.String("findings", filepath.Join(root, "KNOWN-FINDINGS.json"), "classified mismatches")
	flag.Parse()

	m, err := vectors.CheckManifest(*manifest, *input)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	fmt.Printf("input manifest: %d of %d files match their pinned sha256\n", m.OK, m.Total)
	for _, f := range m.Failed {
		fmt.Printf("  input problem: %s\n", f)
	}

	corpora, err := vectors.RunAll(filepath.Join(*input, "docs", "spec", "test-vectors"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	findings, err := vectors.LoadFindings(*findingsPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(2)
	}
	t, problems := vectors.Report(os.Stdout, corpora, findings)

	fmt.Printf("\nTOTAL: %d cases, %d match, %d mismatch (%d classified, %d unclassified), %d NOT_SUPPORTED, %d step differs\n",
		t.Cases, t.Match, t.Mismatch, t.Classified, t.Unclassified, t.NotSupported, t.StepDiffers)
	for class, n := range t.ByClass {
		fmt.Printf("  classified as %s: %d\n", class, n)
	}
	if len(m.Failed) > 0 {
		problems = append(problems, "input files differ from the pinned manifest")
	}
	for _, p := range problems {
		fmt.Println("PROBLEM:", p)
	}
	if len(problems) > 0 {
		os.Exit(1)
	}
}
