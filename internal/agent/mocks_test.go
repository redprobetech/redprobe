package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
)

// mockLLM returns scripted responses in order and records prompts.
type mockLLM struct {
	mu        sync.Mutex
	responses []string
	err       error
	users     []string
}

func (m *mockLLM) CompleteJSON(_ context.Context, _, user string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.users = append(m.users, user)
	if m.err != nil {
		return "", m.err
	}
	if len(m.responses) == 0 {
		return "", errors.New("mockLLM: no more scripted responses")
	}
	r := m.responses[0]
	m.responses = m.responses[1:]
	return r, nil
}

func (m *mockLLM) calls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users)
}

// mockVerifier allows everything unless configured otherwise.
type mockVerifier struct {
	ownershipErr error
	denyHosts    []string // substrings that make ValidateTargetURL fail
	mu           sync.Mutex
	ownership    int
	validated    []string
}

func (m *mockVerifier) CheckOwnership(context.Context, string, string) error {
	m.mu.Lock()
	m.ownership++
	m.mu.Unlock()
	return m.ownershipErr
}

func (m *mockVerifier) ValidateTargetURL(_ context.Context, u, _ string, _ bool) error {
	m.mu.Lock()
	m.validated = append(m.validated, u)
	m.mu.Unlock()
	for _, d := range m.denyHosts {
		if strings.Contains(u, d) {
			return errors.New("denied: " + u)
		}
	}
	return nil
}

// mockScanner records calls and returns canned output.
type mockScanner struct {
	mu          sync.Mutex
	subs        []string
	subErr      error
	httpxOut    string
	katanaOut   string
	nucleiOut   string
	nucleiErr   error
	dalfoxOut   string
	calls       []string
	nucleiTags  []string
	httpxInputs [][]string
}

func (m *mockScanner) rec(s string) {
	m.mu.Lock()
	m.calls = append(m.calls, s)
	m.mu.Unlock()
}

func (m *mockScanner) Subfinder(_ context.Context, d string) ([]string, error) {
	m.rec("subfinder")
	if m.subs == nil {
		return []string{d}, m.subErr
	}
	return m.subs, m.subErr
}

func (m *mockScanner) Httpx(_ context.Context, t []string) (string, error) {
	m.rec("httpx")
	m.mu.Lock()
	m.httpxInputs = append(m.httpxInputs, t)
	m.mu.Unlock()
	return m.httpxOut, nil
}

func (m *mockScanner) Katana(context.Context, string) (string, error) {
	m.rec("katana")
	return m.katanaOut, nil
}

func (m *mockScanner) Nuclei(_ context.Context, _, tags string) (string, error) {
	m.rec("nuclei")
	m.mu.Lock()
	m.nucleiTags = append(m.nucleiTags, tags)
	m.mu.Unlock()
	return m.nucleiOut, m.nucleiErr
}

func (m *mockScanner) Dalfox(context.Context, string) (string, error) {
	m.rec("dalfox")
	return m.dalfoxOut, nil
}

// roundTripFunc / doerFunc adapt functions to HTTPDoer.
type doerFunc func(*http.Request) (*http.Response, error)

func (f doerFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func resp(status int, body string, hdr map[string]string) *http.Response {
	h := http.Header{}
	for k, v := range hdr {
		h.Set(k, v)
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: h}
}

// mockTLS is a TLSProber that records handshakes and returns a canned state.
type mockTLS struct {
	mu    sync.Mutex
	state tls.ConnectionState
	err   error
	addrs []string
}

func (m *mockTLS) Handshake(_ context.Context, addr, serverName string) (tls.ConnectionState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.addrs = append(m.addrs, addr+" sni="+serverName)
	return m.state, m.err
}

func (m *mockTLS) calls() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.addrs...)
}

// secureHeaders passes every headers_tls rule.
func secureHeaders() map[string]string {
	return map[string]string{
		"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
		"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options":    "nosniff",
		"X-Frame-Options":           "DENY",
		"Referrer-Policy":           "strict-origin-when-cross-origin",
	}
}
