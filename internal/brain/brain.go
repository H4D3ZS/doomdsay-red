// Package brain is the AI core of the offensive console. It speaks the
// OpenAI-compatible /v1/chat/completions protocol, so it drives the local
// Mythologia model (Qwen4-35B-A3B, abliterated+finetuned, ~200 tok/s on the
// Ubuntu host) and falls back to any cloud endpoint sharing that API.
//
// Everything the brain does is in service of AUTHORIZED, scope-gated security
// work (bug-bounty engagements, CTFs, the operator's own lab). The default
// system prompt states that operating context; active modules still enforce
// scope independently via the scope package — the brain never fires tools on
// its own.
package brain

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// Config locates and tunes the model endpoint. All fields are env-overridable
// so the same binary works against Mythologia locally or a cloud fallback.
type Config struct {
	BaseURL string  // e.g. http://127.0.0.1:8080/v1  (no trailing slash needed)
	Model   string  // e.g. mythologia  / Qwen4-35B-A3B-OBLITERATED
	APIKey  string  // optional; many local servers ignore it
	Temp    float64 // default sampling temperature
	Timeout time.Duration
}

// ConfigFromEnv reads BRAIN_* (preferred) or MYTHOLOGIA_* env vars with sane
// local-first defaults. Nothing here is secret-by-default; a local llama.cpp /
// vLLM server typically needs no key.
func ConfigFromEnv() Config {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v := os.Getenv(k); v != "" {
				return v
			}
		}
		return ""
	}
	c := Config{
		BaseURL: get("BRAIN_BASE_URL", "MYTHOLOGIA_BASE_URL"),
		Model:   get("BRAIN_MODEL", "MYTHOLOGIA_MODEL"),
		APIKey:  get("BRAIN_API_KEY", "MYTHOLOGIA_API_KEY", "OPENAI_API_KEY"),
		Temp:    0.6,
		Timeout: 120 * time.Second,
	}
	if c.BaseURL == "" {
		c.BaseURL = "http://127.0.0.1:8080/v1" // llama.cpp default; override on deploy
	}
	if c.Model == "" {
		c.Model = "mythologia"
	}
	return c
}

// Message is one turn in the chat transcript.
type Message struct {
	Role    string `json:"role"` // system | user | assistant
	Content string `json:"content"`
}

// Options are per-call overrides.
type Options struct {
	Temperature float64
	MaxTokens   int
	Stop        []string
}

// Client talks to the model endpoint. Safe for concurrent use.
type Client struct {
	cfg  Config
	http *http.Client
}

// New builds a Client from Config (use ConfigFromEnv for the common path).
func New(cfg Config) *Client {
	if cfg.Timeout == 0 {
		cfg.Timeout = 120 * time.Second
	}
	return &Client{cfg: cfg, http: &http.Client{Timeout: cfg.Timeout}}
}

// Model returns the configured model id (handy for the OPS health panel).
func (c *Client) Model() string { return c.cfg.Model }

// Endpoint returns the base URL (for health display; never log the key).
func (c *Client) Endpoint() string { return c.cfg.BaseURL }

type chatReq struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Stop        []string  `json:"stop,omitempty"`
	Stream      bool      `json:"stream"`
}

type chatResp struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

// Chat runs a blocking completion and returns the assistant text.
func (c *Client) Chat(ctx context.Context, msgs []Message, opt *Options) (string, error) {
	body := chatReq{Model: c.cfg.Model, Messages: msgs, Temperature: c.cfg.Temp, Stream: false}
	if opt != nil {
		if opt.Temperature > 0 {
			body.Temperature = opt.Temperature
		}
		body.MaxTokens, body.Stop = opt.MaxTokens, opt.Stop
	}
	raw, err := c.do(ctx, body)
	if err != nil {
		return "", err
	}
	var out chatResp
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("brain: decode: %w", err)
	}
	if out.Error != nil {
		return "", fmt.Errorf("brain: endpoint error: %s", out.Error.Message)
	}
	if len(out.Choices) == 0 {
		return "", fmt.Errorf("brain: empty completion")
	}
	return strings.TrimSpace(out.Choices[0].Message.Content), nil
}

// Stream runs a streaming completion, invoking onToken for each delta. It
// returns the full concatenated text as well.
func (c *Client) Stream(ctx context.Context, msgs []Message, opt *Options, onToken func(string)) (string, error) {
	body := chatReq{Model: c.cfg.Model, Messages: msgs, Temperature: c.cfg.Temp, Stream: true}
	if opt != nil {
		if opt.Temperature > 0 {
			body.Temperature = opt.Temperature
		}
		body.MaxTokens, body.Stop = opt.MaxTokens, opt.Stop
	}
	req, err := c.request(ctx, body)
	if err != nil {
		return "", err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("brain: stream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("brain: stream HTTP %d", resp.StatusCode)
	}
	var sb strings.Builder
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "[DONE]" {
			break
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &ev) != nil || len(ev.Choices) == 0 {
			continue
		}
		if tok := ev.Choices[0].Delta.Content; tok != "" {
			sb.WriteString(tok)
			if onToken != nil {
				onToken(tok)
			}
		}
	}
	return sb.String(), sc.Err()
}

// Ask is the convenience path: a system+user pair, blocking.
func (c *Client) Ask(ctx context.Context, system, user string) (string, error) {
	msgs := []Message{}
	if system != "" {
		msgs = append(msgs, Message{Role: "system", Content: system})
	}
	msgs = append(msgs, Message{Role: "user", Content: user})
	return c.Chat(ctx, msgs, nil)
}

// Health does a tiny ping so the OPS panel can show the brain as up/down.
func (c *Client) Health(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, err := c.Chat(ctx, []Message{{Role: "user", Content: "ping"}}, &Options{MaxTokens: 1})
	return err
}

func (c *Client) request(ctx context.Context, body chatReq) (*http.Request, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	url := strings.TrimRight(c.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(buf))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	return req, nil
}

func (c *Client) do(ctx context.Context, body chatReq) ([]byte, error) {
	req, err := c.request(ctx, body)
	if err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("brain: request: %w", err)
	}
	defer resp.Body.Close()
	buf := new(bytes.Buffer)
	_, _ = buf.ReadFrom(resp.Body)
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("brain: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(buf.String()))
	}
	return buf.Bytes(), nil
}
