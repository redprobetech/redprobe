package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// LLM returns a JSON document (as text) for a system+user prompt pair.
type LLM interface {
	CompleteJSON(ctx context.Context, system, user string) (string, error)
}

// HTTPDoer is the subset of *http.Client used by this package.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// LLMConfig configures the OpenAI-compatible chat-completions client.
// The agent never reads environment variables; cmd/redprobe fills this in.
type LLMConfig struct {
	APIKey  string
	BaseURL string // default https://api.openai.com/v1
	Model   string // default gpt-4o-mini
	HTTP    HTTPDoer
}

// OpenAIClient implements LLM against any OpenAI-compatible /chat/completions endpoint.
type OpenAIClient struct{ cfg LLMConfig }

func NewOpenAIClient(cfg LLMConfig) *OpenAIClient {
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://api.openai.com/v1"
	}
	if cfg.Model == "" {
		cfg.Model = "gpt-4o-mini"
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 90 * time.Second}
	}
	return &OpenAIClient{cfg: cfg}
}

func (c *OpenAIClient) CompleteJSON(ctx context.Context, system, user string) (string, error) {
	payload := map[string]any{
		"model":           c.cfg.Model,
		"response_format": map[string]string{"type": "json_object"},
		"messages": []map[string]string{
			{"role": "system", "content": system},
			{"role": "user", "content": user},
		},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.cfg.BaseURL, "/")+"/chat/completions", bytes.NewReader(b))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.cfg.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 300 {
		errBody, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return "", fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(errBody)))
	}
	var res struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", fmt.Errorf("decode LLM response: %w", err)
	}
	if len(res.Choices) == 0 {
		return "", errors.New("empty LLM response")
	}
	return res.Choices[0].Message.Content, nil
}

// extractJSON strips markdown code fences / surrounding prose and returns the outermost JSON object.
func extractJSON(raw string) string {
	s := strings.TrimSpace(raw)
	start, end := strings.Index(s, "{"), strings.LastIndex(s, "}")
	if start >= 0 && end > start {
		return s[start : end+1]
	}
	return s
}
