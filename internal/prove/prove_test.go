package prove

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
	"github.com/H4D3ZS/doomdsay-red/internal/scope"
	"github.com/H4D3ZS/doomdsay-red/internal/verify"
)

func localScope(t *testing.T) *scope.Guard {
	g := scope.New()
	if err := g.Set(scope.Engagement{Name: "lab", Authorized: true, Allow: []scope.Rule{{CIDR: "127.0.0.0/8"}}}); err != nil {
		t.Fatal(err)
	}
	return g
}

func lead(target, expect string, kind finding.EvidenceKind) *finding.Lead {
	return finding.NewLead("L", "test", target, target, "hyp", finding.SourceManual,
		finding.ProofObligation{Kind: kind, ExpectSignal: expect})
}

// Full loop: a reflecting endpoint → HTTP prover → VERIFIED.
func TestHTTPReflection_Verified(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("echo: " + r.URL.Query().Get("q")))
	}))
	defer srv.Close()

	marker := "RFL-7a21f0"
	l := lead(srv.URL, marker, finding.EvHTTP)
	p := NewHTTP(HTTPCase{URL: srv.URL + "?q=" + marker})

	r, err := verify.New(localScope(t)).Verify(context.Background(), l, p)
	if err != nil || !r.Verified {
		t.Fatalf("expected verified, got verified=%v reason=%s err=%v", r.Verified, r.Reason, err)
	}
}

// Full loop: a target that actually calls back → OOB prover → VERIFIED.
func TestOOBCallback_Verified(t *testing.T) {
	coll := NewCollector("")
	collSrv := httptest.NewServer(coll)
	defer collSrv.Close()
	coll.base = collSrv.URL // callbacks now hit the test server

	// simulate a vulnerable target: the trigger makes the server-side request
	trigger := Trigger(func(ctx context.Context, cbURL string) error {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, cbURL, nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		return err
	})
	p := NewOOB(coll, trigger)
	l := lead("127.0.0.1", p.Token(), finding.EvOOB) // obligation = the exact callback token

	r, err := verify.New(localScope(t)).Verify(context.Background(), l, p)
	if err != nil || !r.Verified {
		t.Fatalf("expected verified via callback, got verified=%v reason=%s err=%v", r.Verified, r.Reason, err)
	}
}

// Full loop: a target that does NOT call back → refuted (no proof, no finding).
func TestOOBNoCallback_Refuted(t *testing.T) {
	coll := NewCollector("http://127.0.0.1:1") // unreachable callback
	silent := Trigger(func(context.Context, string) error { return nil })
	p := NewOOB(coll, silent)
	p.wait = 500 * time.Millisecond // don't wait the full timeout
	l := lead("127.0.0.1", p.Token(), finding.EvOOB)

	r, _ := verify.New(localScope(t)).Verify(context.Background(), l, p)
	if r.Verified || l.Confidence != finding.Refuted {
		t.Fatalf("no callback must refute, got verified=%v conf=%s", r.Verified, l.Confidence)
	}
}
