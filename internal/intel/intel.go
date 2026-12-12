// Package intel is the OSINT discovery stage of the VR pipeline. It mines
// PUBLIC sources — GitHub code search, OSV/GHSA advisory feeds, and (later)
// writeups — to surface under-audited attack surface, with a bias toward
// fast-moving AI/ML libraries where classic sinks (unsafe deserialization,
// SSRF, path traversal, eval/subprocess) are common and under-reviewed.
//
// Everything here is read-only research on public code and advisories. It emits
// LEADS only — unproven hypotheses with a pre-declared proof obligation. A lead
// becomes a finding solely through internal/verify against an authorized,
// in-scope target. Discovery is not exploitation.
package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
)

// Client queries public intel sources. GitHub code search needs a token; OSV is
// fully public.
type Client struct {
	http  *http.Client
	token string
}

// New builds a Client. Token comes from GITHUB_TOKEN, else `gh auth token`.
func New() *Client {
	tok := os.Getenv("GITHUB_TOKEN")
	if tok == "" {
		if out, err := exec.Command("gh", "auth", "token").Output(); err == nil {
			tok = strings.TrimSpace(string(out))
		}
	}
	return &Client{http: &http.Client{Timeout: 30 * time.Second}, token: tok}
}

// HasGitHub reports whether GitHub code search is available (token present).
func (c *Client) HasGitHub() bool { return c.token != "" }

// CodeHit is one GitHub code-search result.
type CodeHit struct {
	Repo string `json:"repo"`
	Path string `json:"path"`
	URL  string `json:"url"`
}

// SearchCode runs a GitHub code search. The query is a standard code-search
// expression, e.g. `torch.load weights_only=False language:python`.
func (c *Client) SearchCode(ctx context.Context, query string, limit int) ([]CodeHit, error) {
	if c.token == "" {
		return nil, fmt.Errorf("intel: no GitHub token (set GITHUB_TOKEN or `gh auth login`)")
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	u := "https://api.github.com/search/code?per_page=" + fmt.Sprint(limit) + "&q=" + url.QueryEscape(query)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("intel: github search: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("intel: github search HTTP %d", resp.StatusCode)
	}
	var out struct {
		Items []struct {
			Path       string `json:"path"`
			HTMLURL    string `json:"html_url"`
			Repository struct {
				FullName string `json:"full_name"`
			} `json:"repository"`
		} `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	hits := make([]CodeHit, 0, len(out.Items))
	for _, it := range out.Items {
		hits = append(hits, CodeHit{Repo: it.Repository.FullName, Path: it.Path, URL: it.HTMLURL})
	}
	return hits, nil
}

// Advisory is a known vulnerability pattern (OSV/GHSA) — fuel for variant hunts.
type Advisory struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
}

// Advisories pulls OSV advisories for a package (ecosystem e.g. "PyPI", "npm").
func (c *Client) Advisories(ctx context.Context, ecosystem, pkg string) ([]Advisory, error) {
	body := fmt.Sprintf(`{"package":{"ecosystem":%q,"name":%q}}`, ecosystem, pkg)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.osv.dev/v1/query", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("intel: osv: %w", err)
	}
	defer resp.Body.Close()
	var out struct {
		Vulns []Advisory `json:"vulns"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out.Vulns, nil
}

// HuntPattern searches GitHub for a fertile sink pattern and turns each hit into
// an unproven lead carrying the pattern's proof obligation.
func (c *Client) HuntPattern(ctx context.Context, p Pattern, limit int) ([]*finding.Lead, error) {
	hits, err := c.SearchCode(ctx, p.Query, limit)
	if err != nil {
		return nil, err
	}
	leads := make([]*finding.Lead, 0, len(hits))
	for i, h := range hits {
		id := fmt.Sprintf("intel-%s-%d-%d", p.Class, time.Now().Unix(), i)
		lead := finding.NewLead(
			id, p.Class, h.Repo, h.Repo+":"+h.Path,
			fmt.Sprintf("%s — %s (%s)", p.Name, p.Why, h.URL),
			finding.SourceIntel,
			finding.ProofObligation{Kind: p.ProofKind, ExpectSignal: p.ProofSignal, Describe: p.ProofHint},
		)
		leads = append(leads, lead)
	}
	return leads, nil
}
