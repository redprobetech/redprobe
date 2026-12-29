package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func chatBody(content string) string {
	b, _ := json.Marshal(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": content}}}})
	return string(b)
}

func TestExtractJSON(t *testing.T) {
	t.Parallel()
	tests := []struct{ name, in, want string }{
		{"plain", `{"a":1}`, `{"a":1}`},
		{"fenced json", "```json\n{\"a\":1}\n```", `{"a":1}`},
		{"fenced bare", "```\n{\"a\":1}\n```", `{"a":1}`},
		{"prose around", "Sure! Here you go: {\"a\":{\"b\":2}} hope it helps", `{"a":{"b":2}}`},
		{"array", `[{"a":1}]`, `[{"a":1}]`},
		{"fenced array", "```json\n[{\"a\":1}]\n```", `[{"a":1}]`},
		{"no json untouched", "  nope  ", "nope"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := extractJSON(tc.in); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestOpenAIClientRequestAndResponse(t *testing.T) {
	t.Parallel()
	var gotAuth, gotPath, gotModel, gotUser string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.Path
		var p struct {
			Model    string                           `json:"model"`
			Messages []struct{ Role, Content string } `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&p)
		gotModel = p.Model
		if len(p.Messages) == 2 {
			gotUser = p.Messages[1].Content
		}
		_, _ = w.Write([]byte(chatBody(`{"ok":true}`)))
	}))
	defer srv.Close()

	c := NewOpenAIClient(LLMConfig{APIKey: "k", BaseURL: srv.URL + "/v1/", Model: "m1"})
	out, err := c.CompleteJSON(context.Background(), "sys", "usr")
	if err != nil || out != `{"ok":true}` {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if gotAuth != "Bearer k" || gotPath != "/v1/chat/completions" || gotModel != "m1" || gotUser != "usr" {
		t.Fatalf("auth=%q path=%q model=%q user=%q", gotAuth, gotPath, gotModel, gotUser)
	}
}

func TestOpenAIClientDefaults(t *testing.T) {
	t.Parallel()
	c := NewOpenAIClient(LLMConfig{})
	if c.cfg.BaseURL != "https://api.openai.com/v1" || c.cfg.Model != "gpt-4o-mini" || c.cfg.HTTP == nil || c.cfg.MaxTokens != DefaultMaxTokens {
		t.Fatalf("defaults not applied: %+v", c.cfg)
	}
}

func TestParseMaxTokens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      string
		want    int
		wantErr string
	}{
		{"empty uses client default", "", 0, ""},
		{"spaces", "  2048  ", 2048, ""},
		{"positive", "4096", 4096, ""},
		{"zero", "0", 0, "positive integer"},
		{"negative", "-1", 0, "positive integer"},
		{"not a number", "many", 0, "positive integer"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseMaxTokens(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got=%d err=%v want %d", got, err, tc.want)
			}
		})
	}
}

func TestOpenAIClientSendsMaxTokens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name              string
		baseURL           string
		maxTokens         int
		wantMaxTokens     bool
		wantMaxCompletion bool
		wantValue         float64
	}{
		{"compatible default", "https://openrouter.ai/api/v1", 0, true, false, float64(DefaultMaxTokens)},
		{"compatible override", "https://llm.example/v1", 2048, true, false, 2048},
		{"official openai default", "https://api.openai.com/v1", 0, false, true, float64(DefaultMaxTokens)},
		{"official openai override", "https://api.openai.com/v1/", 8192, false, true, 8192},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var payload map[string]any
			doer := doerFunc(func(r *http.Request) (*http.Response, error) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					return nil, err
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					return nil, err
				}
				return resp(200, chatBody(`{"ok":true}`), nil), nil
			})
			c := NewOpenAIClient(LLMConfig{APIKey: "k", BaseURL: tc.baseURL, Model: "m1", MaxTokens: tc.maxTokens, HTTP: doer})
			out, err := c.CompleteJSON(context.Background(), "sys", "usr")
			if err != nil || out != `{"ok":true}` {
				t.Fatalf("out=%q err=%v", out, err)
			}
			_, hasMax := payload["max_tokens"]
			_, hasCompletion := payload["max_completion_tokens"]
			if hasMax != tc.wantMaxTokens || hasCompletion != tc.wantMaxCompletion {
				t.Fatalf("payload keys max_tokens=%v max_completion_tokens=%v body=%v", hasMax, hasCompletion, payload)
			}
			key := "max_tokens"
			if tc.wantMaxCompletion {
				key = "max_completion_tokens"
			}
			if payload[key] != tc.wantValue {
				t.Fatalf("%s=%v want %v", key, payload[key], tc.wantValue)
			}
		})
	}
}

func TestUsesMaxCompletionTokens(t *testing.T) {
	t.Parallel()
	tests := []struct {
		in   string
		want bool
	}{
		{"https://api.openai.com/v1", true},
		{"https://API.OPENAI.COM/v1", true},
		{"https://openrouter.ai/api/v1", false},
		{"http://127.0.0.1:8099/v1", false},
		{":not a url", false},
	}
	for _, tc := range tests {
		t.Run(tc.in, func(t *testing.T) {
			t.Parallel()
			if got := usesMaxCompletionTokens(tc.in); got != tc.want {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}
}

func TestOpenAIClientErrors(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		doer    HTTPDoer
		wantErr string
	}{
		{"http 401", doerFunc(func(*http.Request) (*http.Response, error) { return resp(401, `{"error":"bad key"}`, nil), nil }), "LLM HTTP 401"},
		{"http 500", doerFunc(func(*http.Request) (*http.Response, error) { return resp(500, "oops", nil), nil }), "LLM HTTP 500: oops"},
		{"http 402 credits", doerFunc(func(*http.Request) (*http.Response, error) {
			return resp(402, `"This request requires more credits, or fewer max_tokens. You requested up to 65536 tokens, but can only afford 33251."`, nil), nil
		}), "lower LLM_MAX_TOKENS (currently 16384)"},
		{"http 400 max_tokens", doerFunc(func(*http.Request) (*http.Response, error) {
			return resp(400, `{"error":"max_tokens is too large"}`, nil), nil
		}), "lower LLM_MAX_TOKENS"},
		{"truncated empty", doerFunc(func(*http.Request) (*http.Response, error) {
			return resp(200, `{"choices":[{"finish_reason":"length","message":{"content":""}}]}`, nil), nil
		}), "raise LLM_MAX_TOKENS"},
		{"transport error", doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("conn refused") }), "conn refused"},
		{"malformed body", doerFunc(func(*http.Request) (*http.Response, error) { return resp(200, "not json", nil), nil }), "decode LLM response"},
		{"no choices", doerFunc(func(*http.Request) (*http.Response, error) { return resp(200, `{"choices":[]}`, nil), nil }), "empty LLM response"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := NewOpenAIClient(LLMConfig{APIKey: "k", HTTP: tc.doer})
			_, err := c.CompleteJSON(context.Background(), "s", "u")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestOpenAIClientAuthErrorOmitsTokenHint(t *testing.T) {
	t.Parallel()
	c := NewOpenAIClient(LLMConfig{APIKey: "k", HTTP: doerFunc(func(*http.Request) (*http.Response, error) {
		return resp(401, `{"error":"bad key"}`, nil), nil
	})})
	_, err := c.CompleteJSON(context.Background(), "s", "u")
	if err == nil || strings.Contains(err.Error(), "LLM_MAX_TOKENS") {
		t.Fatalf("err=%v", err)
	}
}

func TestOpenAIClientCreditErrorUsesConfiguredCap(t *testing.T) {
	t.Parallel()
	c := NewOpenAIClient(LLMConfig{APIKey: "k", MaxTokens: 2048, HTTP: doerFunc(func(*http.Request) (*http.Response, error) {
		return resp(402, "can only afford 100", nil), nil
	})})
	_, err := c.CompleteJSON(context.Background(), "s", "u")
	if err == nil || !strings.Contains(err.Error(), "lower LLM_MAX_TOKENS (currently 2048)") {
		t.Fatalf("err=%v", err)
	}
}

func TestNextAction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		llm     *mockLLM
		want    PlanAction
		wantErr string
	}{
		{"plain", &mockLLM{responses: []string{`{"done":false,"reason":"r","tool":"nuclei","target":"https://example.com","tags":"exposure"}`}},
			PlanAction{Reason: "r", Tool: "nuclei", Target: "https://example.com", Tags: "exposure"}, ""},
		{"code fenced", &mockLLM{responses: []string{"```json\n{\"done\":true,\"reason\":\"enough\"}\n```"}},
			PlanAction{Done: true, Reason: "enough"}, ""},
		{"done as string", &mockLLM{responses: []string{`{"done":"true","reason":"enough"}`}},
			PlanAction{Done: true, Reason: "enough"}, ""},
		{"done as number", &mockLLM{responses: []string{`{"done":1,"reason":"enough"}`}},
			PlanAction{Done: true, Reason: "enough"}, ""},
		{"tags as array and mixed-case tool", &mockLLM{responses: []string{`{"done":false,"reason":"r","tool":"Nuclei","target":"https://example.com","tags":["exposure","misconfig"]}`}},
			PlanAction{Reason: "r", Tool: "nuclei", Target: "https://example.com", Tags: "exposure,misconfig"}, ""},
		{"invalid json", &mockLLM{responses: []string{"I cannot help"}}, PlanAction{}, "parse planner JSON"},
		{"llm error", &mockLLM{err: errors.New("rate limited")}, PlanAction{}, "rate limited"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := nextAction(context.Background(), tc.llm, "https://example.com", []string{"obs"})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got %+v err=%v want %+v", got, err, tc.want)
			}
		})
	}
}

func TestSynthesizeFindings(t *testing.T) {
	t.Parallel()
	one := `{"findings":[{"title":"Missing CSP","severity":"low","confidence":"confirmed","endpoint":"https://example.com","evidence":"no header","impact":"i","remediation":"r"}]}`
	tests := []struct {
		name    string
		llm     *mockLLM
		wantLen int
		wantErr string
	}{
		{"plain", &mockLLM{responses: []string{one}}, 1, ""},
		{"fenced", &mockLLM{responses: []string{"```json\n" + one + "\n```"}}, 1, ""},
		{"numeric confidence", &mockLLM{responses: []string{`{"findings":[{"title":"Missing CSP","severity":"low","confidence":0.95,"endpoint":"https://example.com","evidence":"no header","impact":"i","remediation":"r"}]}`}}, 1, ""},
		{"empty list", &mockLLM{responses: []string{`{"findings":[]}`}}, 0, ""},
		{"missing key yields empty non-nil", &mockLLM{responses: []string{`{}`}}, 0, ""},
		{"bad json", &mockLLM{responses: []string{"{nope"}}, 0, "parse findings JSON"},
		{"llm error", &mockLLM{err: errors.New("LLM HTTP 500")}, 0, "LLM HTTP 500"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := synthesizeFindings(context.Background(), tc.llm, "https://example.com", []string{"o"}, nil)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got == nil || len(got) != tc.wantLen {
				t.Fatalf("got=%#v err=%v", got, err)
			}
			if tc.wantLen == 1 && (got[0].Title != "Missing CSP" || got[0].Confidence != "confirmed" || got[0].Severity != "low") {
				t.Fatalf("unexpected finding %+v", got[0])
			}
		})
	}
}
