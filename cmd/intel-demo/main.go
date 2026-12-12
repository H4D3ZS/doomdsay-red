// intel-demo: run one AI-sink pattern hunt and print the leads it produces.
// Usage: go run ./cmd/intel-demo [class]   (class filters the catalog; empty = first pattern)
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/intel"
)

func main() {
	c := intel.New()
	if !c.HasGitHub() {
		fmt.Println("no GitHub token (GITHUB_TOKEN or `gh auth login`)")
		os.Exit(1)
	}
	pats := intel.AICatalog
	if len(os.Args) > 1 {
		if f := intel.ByClass(os.Args[1]); len(f) > 0 {
			pats = f
		}
	}
	p := pats[0]
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	fmt.Printf("HUNT: %s  [class=%s]\n  query: %s\n\n", p.Name, p.Class, p.Query)
	leads, err := c.HuntPattern(ctx, p, 6)
	if err != nil {
		fmt.Println("error:", err)
		os.Exit(1)
	}
	fmt.Printf("%d LEADS (unproven — must clear verify before they are findings):\n", len(leads))
	for _, l := range leads {
		fmt.Printf("  [%s] %s\n      loc: %s\n      proof: %s (signal %q)\n",
			l.Confidence, l.Class, l.Location, l.Proof.Describe, l.Proof.ExpectSignal)
	}
}
