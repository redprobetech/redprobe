package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// DefaultMaxTokens is the output-token cap sent on every chat completion when
// LLMConfig.MaxTokens is unset.
//
// Planner replies are a small JSON object. The verifier/report call returns a
// findings list, typically a few thousand tokens of JSON. Reasoning models
// count hidden thinking tokens toward the same cap, and a tight limit can
// consume the budget before any JSON is written. 16384 leaves room for that
// reasoning plus the report, while staying well below the 65536-token
// reservation many providers apply when the client omits a cap.
const DefaultMaxTokens = 16384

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
	APIKey    string
	BaseURL   string // default https://api.openai.com/v1
	Model     string // default gpt-4o-mini
	MaxTokens int    // default DefaultMaxTokens
	HTTP      HTTPDoer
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
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = DefaultMaxTokens
	}
	if cfg.HTTP == nil {
		cfg.HTTP = &http.Client{Timeout: 90 * time.Second}
	}
	return &OpenAIClient{cfg: cfg}
}

// ParseMaxTokens parses an LLM_MAX_TOKENS value. An empty string returns 0 so
// NewOpenAIClient can apply DefaultMaxTokens.
func ParseMaxTokens(s string) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid LLM_MAX_TOKENS %q: must be a positive integer", s)
	}
	return n, nil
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
	// Official OpenAI reasoning and GPT-5-class models reject max_tokens and
	// want max_completion_tokens. Other OpenAI-compatible servers, including
	// OpenRouter, honor max_tokens and use it for credit reservation.
	if usesMaxCompletionTokens(c.cfg.BaseURL) {
		payload["max_completion_tokens"] = c.cfg.MaxTokens
	} else {
		payload["max_tokens"] = c.cfg.MaxTokens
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
		msg := strings.TrimSpace(string(errBody))
		if tokenLimitRejected(resp.StatusCode, msg) {
			return "", fmt.Errorf("LLM HTTP %d: %s; lower LLM_MAX_TOKENS (currently %d) if the provider rejected this request for credits or output limits", resp.StatusCode, msg, c.cfg.MaxTokens)
		}
		return "", fmt.Errorf("LLM HTTP %d: %s", resp.StatusCode, msg)
	}
	var res struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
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
	choice := res.Choices[0]
	if strings.TrimSpace(choice.Message.Content) == "" && choice.FinishReason == "length" {
		return "", fmt.Errorf("LLM response truncated at %d tokens; raise LLM_MAX_TOKENS (reasoning models count thinking tokens toward this cap)", c.cfg.MaxTokens)
	}
	return choice.Message.Content, nil
}

func usesMaxCompletionTokens(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), "api.openai.com")
}

func tokenLimitRejected(status int, body string) bool {
	if status == http.StatusPaymentRequired {
		return true
	}
	lower := strings.ToLower(body)
	for _, needle := range []string{"max_tokens", "max_completion_tokens", "more credits", "can only afford"} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

// extractJSON strips markdown code fences / surrounding prose and returns the
// outermost JSON object or array, whichever starts first.
func extractJSON(raw string) string {
	s := strings.TrimSpace(raw)
	objStart, objEnd := strings.Index(s, "{"), strings.LastIndex(s, "}")
	arrStart, arrEnd := strings.Index(s, "["), strings.LastIndex(s, "]")
	objOK := objStart >= 0 && objEnd > objStart
	arrOK := arrStart >= 0 && arrEnd > arrStart
	switch {
	case objOK && arrOK:
		if arrStart < objStart {
			return s[arrStart : arrEnd+1]
		}
		return s[objStart : objEnd+1]
	case objOK:
		return s[objStart : objEnd+1]
	case arrOK:
		return s[arrStart : arrEnd+1]
	default:
		return s
	}
}
