// Package prove contains the executors (Provers) that the verify gate runs to
// turn a lead into a verified finding. A Prover is never the model: it sends
// real requests/inputs and reports the ground-truth bytes. The verify package
// decides pass/fail by checking the lead's expected signal against those bytes.
package prove

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
)

// HTTPCase is a concrete, replayable PoC request. A module (AUDIT/INTEL/HUNT)
// builds one per lead; the HTTP prover executes it verbatim.
type HTTPCase struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
}

// HTTP executes one HTTPCase and returns the response as evidence. It is the
// prover for reflection (XSS/SSTI), path-traversal file reads, auth-bypass
// state checks, and any other bug whose proof is "a marker appears in the
// response".
type HTTP struct {
	c    HTTPCase
	http *http.Client
}

// NewHTTP builds an HTTP prover for a single case.
func NewHTTP(c HTTPCase) *HTTP {
	if c.Method == "" {
		c.Method = http.MethodGet
	}
	return &HTTP{c: c, http: &http.Client{Timeout: 20 * time.Second}}
}

// Active: yes, it touches the target over the network (scope-gated).
func (h *HTTP) Active() bool { return true }

// Prove executes the request and captures the real response.
func (h *HTTP) Prove(ctx context.Context, _ *finding.Lead) (finding.Evidence, error) {
	var bodyReader io.Reader
	if h.c.Body != "" {
		bodyReader = strings.NewReader(h.c.Body)
	}
	req, err := http.NewRequestWithContext(ctx, h.c.Method, h.c.URL, bodyReader)
	if err != nil {
		return finding.Evidence{}, err
	}
	for k, v := range h.c.Headers {
		req.Header.Set(k, v)
	}
	resp, err := h.http.Do(req)
	if err != nil {
		return finding.Evidence{}, fmt.Errorf("prove/http: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	observed := fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, string(body))
	reqDump := fmt.Sprintf("%s %s", h.c.Method, h.c.URL)
	return finding.Evidence{
		Kind:       finding.EvHTTP,
		PoC:        reqDump,
		Observed:   observed,
		Request:    reqDump,
		Response:   observed,
		CapturedAt: time.Now(),
	}, nil
}
