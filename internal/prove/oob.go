package prove

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/H4D3ZS/doomdsay-red/internal/finding"
)

// oobPrefix marks every callback token as ours, so a hit is unambiguous.
const oobPrefix = "AEGIS-OOB-"

// Collector is an out-of-band callback listener. A blind bug is proven when the
// target makes a request to a unique per-lead callback URL — the Collector
// records that hit as ground truth. Run it on an externally reachable base URL.
type Collector struct {
	base string
	mu   sync.Mutex
	hits map[string]time.Time
}

// NewCollector builds a collector whose callback URLs are rooted at base
// (e.g. "http://oob.example.net:9000"). Serve it with http.Server{Handler: c}.
func NewCollector(base string) *Collector {
	return &Collector{base: strings.TrimRight(base, "/"), hits: map[string]time.Time{}}
}

// Register mints a unique token and its callback URL for one proof attempt.
func (c *Collector) Register() (token, url string) {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	token = oobPrefix + hex.EncodeToString(b)
	return token, c.base + "/" + token
}

// ServeHTTP records any inbound request whose path carries a known-shaped token.
func (c *Collector) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := strings.Trim(r.URL.Path, "/")
	if strings.HasPrefix(path, oobPrefix) {
		c.mu.Lock()
		c.hits[path] = time.Now()
		c.mu.Unlock()
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// Hit reports whether a callback for token has arrived.
func (c *Collector) Hit(token string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, ok := c.hits[token]
	return ok
}

// WaitHit blocks until the callback arrives or ctx is done.
func (c *Collector) WaitHit(ctx context.Context, token string) bool {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	for {
		if c.Hit(token) {
			return true
		}
		select {
		case <-ctx.Done():
			return c.Hit(token)
		case <-t.C:
		}
	}
}

// Trigger sends the payload that should make the target call callbackURL. It is
// supplied per lead by the module (e.g. INTEL/HUNT builds the request/body that
// embeds the URL). It must NOT decide success — only deliver the payload.
type Trigger func(ctx context.Context, callbackURL string) error

// OOB is the prover for blind bugs: deliver a payload carrying a unique callback
// URL, then confirm the callback actually fired. Observed is the token iff a hit
// arrived — so the verifier's expected-signal check is a real network event,
// never an inference.
type OOB struct {
	coll    *Collector
	trigger Trigger
	token   string
	url     string
	wait    time.Duration
}

// NewOOB wires a collector + a per-lead trigger. Set the lead's
// ProofObligation.ExpectSignal to Token() before verifying.
func NewOOB(coll *Collector, trigger Trigger) *OOB {
	tok, url := coll.Register()
	return &OOB{coll: coll, trigger: trigger, token: tok, url: url, wait: 20 * time.Second}
}

// Token is the exact signal that proves this lead (set it as the obligation).
func (o *OOB) Token() string { return o.token }

// CallbackURL is the URL the payload must reach.
func (o *OOB) CallbackURL() string { return o.url }

// Active: yes — delivering the trigger touches the target.
func (o *OOB) Active() bool { return true }

// Prove delivers the trigger and waits for the out-of-band callback.
func (o *OOB) Prove(ctx context.Context, _ *finding.Lead) (finding.Evidence, error) {
	if err := o.trigger(ctx, o.url); err != nil {
		return finding.Evidence{}, err
	}
	wctx, cancel := context.WithTimeout(ctx, o.wait)
	defer cancel()
	observed := ""
	if o.coll.WaitHit(wctx, o.token) {
		observed = o.token // ground truth: the target really called back
	}
	return finding.Evidence{
		Kind:       finding.EvOOB,
		PoC:        "deliver payload with callback " + o.url,
		Observed:   observed,
		Signal:     o.token,
		CapturedAt: time.Now(),
	}, nil
}
