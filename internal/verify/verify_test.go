package verify

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// mockResolver is a hand-written Resolver; it never touches the network.
type mockResolver struct {
	txt    map[string][]string
	ips    map[string][]net.IP
	ipErr  error
	mu     sync.Mutex
	lookup []string
}

func (m *mockResolver) LookupTXT(_ context.Context, name string) ([]string, error) {
	m.mu.Lock()
	m.lookup = append(m.lookup, name)
	m.mu.Unlock()
	if v, ok := m.txt[name]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

func (m *mockResolver) LookupIP(_ context.Context, _ string, host string) ([]net.IP, error) {
	if m.ipErr != nil {
		return nil, m.ipErr
	}
	if v, ok := m.ips[host]; ok {
		return v, nil
	}
	return nil, errors.New("no such host")
}

// mockDoer is a hand-written HTTPDoer.
type mockDoer struct {
	status int
	body   string
	err    error
	mu     sync.Mutex
	urls   []string
}

func (m *mockDoer) Do(req *http.Request) (*http.Response, error) {
	m.mu.Lock()
	m.urls = append(m.urls, req.URL.String())
	m.mu.Unlock()
	if m.err != nil {
		return nil, m.err
	}
	return &http.Response{StatusCode: m.status, Body: io.NopCloser(strings.NewReader(m.body)), Header: http.Header{}}, nil
}

func ips(s ...string) []net.IP {
	var out []net.IP
	for _, x := range s {
		out = append(out, net.ParseIP(x))
	}
	return out
}

func TestValidateTargetURL(t *testing.T) {
	t.Parallel()
	res := &mockResolver{ips: map[string][]net.IP{
		"example.com":          ips("93.184.216.34"),
		"app.example.com":      ips("93.184.216.35"),
		"internal.example.com": ips("10.0.0.5"),
		"meta.example.com":     ips("169.254.169.254"),
		"loop.example.com":     ips("127.0.0.1"),
		"v6loop.example.com":   ips("::1"),
		"cgnat.example.com":    ips("100.64.1.1"),
		"mixed.example.com":    ips("93.184.216.34", "192.168.1.10"),
		"empty.example.com":    {},
		"localhost":            ips("127.0.0.1"),
		"evilexample.com":      ips("93.184.216.99"),
	}}
	v := &Verifier{Resolver: res}

	tests := []struct {
		name       string
		url        string
		root       string
		allowLocal bool
		wantErr    string // substring; empty = success
	}{
		{"apex in scope", "https://example.com/path?q=1", "example.com", false, ""},
		{"subdomain in scope", "https://app.example.com", "example.com", false, ""},
		{"uppercase host normalised", "https://APP.Example.COM/", "example.com", false, ""},
		{"port ignored for scope", "https://example.com:8443/x", "example.com", false, ""},
		{"out of scope", "https://other.org", "example.com", false, "out of scope"},
		{"lookalike suffix", "https://evilexample.com", "example.com", false, "out of scope"},
		{"root as path/query only", "https://other.org/example.com?h=example.com", "example.com", false, "out of scope"},
		{"userinfo trick", "https://example.com@other.org/", "example.com", false, "out of scope"},
		{"ftp scheme", "ftp://example.com", "example.com", false, "invalid target URL"},
		{"file scheme", "file:///etc/passwd", "example.com", false, "invalid target URL"},
		{"no scheme", "example.com", "example.com", false, "invalid target URL"},
		{"empty host", "http:///path", "example.com", false, "invalid target URL"},
		{"garbage", "://%%", "example.com", false, "invalid target URL"},
		{"private 10/8", "https://internal.example.com", "example.com", false, "blocked private"},
		{"cloud metadata", "https://meta.example.com", "example.com", false, "blocked private"},
		{"loopback v4", "https://loop.example.com", "example.com", false, "blocked private"},
		{"loopback v6", "https://v6loop.example.com", "example.com", false, "blocked private"},
		{"cgnat", "https://cgnat.example.com", "example.com", false, "blocked private"},
		{"one private among many", "https://mixed.example.com", "example.com", false, "blocked private"},
		{"no addresses", "https://empty.example.com", "example.com", false, "no addresses"},
		{"dns failure", "https://nx.example.com", "example.com", false, "DNS lookup failed"},
		{"localhost blocked by default", "http://localhost:3000", "localhost", false, "blocked private"},
		{"localhost allowed with allowLocal", "http://localhost:3000", "localhost", true, ""},
		{"ip literal allowed with allowLocal", "http://127.0.0.1:3000", "127.0.0.1", true, ""},
		{"allowLocal still enforces scope", "http://evil.test:3000", "localhost", true, "out of scope"},
		{"allowLocal still enforces scheme", "gopher://localhost", "localhost", true, "invalid target URL"},
		{"allowLocal skips private check", "https://internal.example.com", "example.com", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := v.ValidateTargetURL(context.Background(), tc.url, tc.root, tc.allowLocal)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckOwnership(t *testing.T) {
	t.Parallel()
	const tok = "abc123"
	want := "redprobe-verify=" + tok

	tests := []struct {
		name      string
		token     string
		txt       map[string][]string
		doer      *mockDoer
		wantErr   bool
		wantHTTP  bool // whether the well-known fallback should have been attempted
		wantInErr string
	}{
		{name: "txt on _redprobe-verify subdomain", token: tok,
			txt: map[string][]string{"_redprobe-verify.example.com": {"junk", want}}, doer: &mockDoer{status: 500}},
		{name: "txt on apex", token: tok,
			txt: map[string][]string{"example.com": {" " + want + " "}}, doer: &mockDoer{status: 500}},
		{name: "well-known file", token: tok, txt: nil,
			doer: &mockDoer{status: 200, body: want + "\n"}, wantHTTP: true},
		{name: "wrong txt token and wrong file", token: tok,
			txt:  map[string][]string{"example.com": {"redprobe-verify=nope"}},
			doer: &mockDoer{status: 200, body: "redprobe-verify=nope"}, wantErr: true, wantHTTP: true, wantInErr: want},
		{name: "well-known 404 with right body", token: tok, txt: nil,
			doer: &mockDoer{status: 404, body: want}, wantErr: true, wantHTTP: true},
		{name: "http transport error", token: tok, txt: nil,
			doer: &mockDoer{err: errors.New("boom")}, wantErr: true, wantHTTP: true},
		{name: "empty token rejected without lookups", token: "  ",
			txt: map[string][]string{"example.com": {"redprobe-verify="}}, doer: &mockDoer{status: 200, body: "redprobe-verify="}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			v := &Verifier{Resolver: &mockResolver{txt: tc.txt}, HTTP: tc.doer}
			err := v.CheckOwnership(context.Background(), " Example.COM ", tc.token)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantInErr != "" && !strings.Contains(err.Error(), tc.wantInErr) {
				t.Fatalf("error %q should mention expected record %q", err, tc.wantInErr)
			}
			tc.doer.mu.Lock()
			defer tc.doer.mu.Unlock()
			if got := len(tc.doer.urls) > 0; got != tc.wantHTTP {
				t.Fatalf("http fallback attempted = %v, want %v (urls=%v)", got, tc.wantHTTP, tc.doer.urls)
			}
			if tc.wantHTTP && tc.doer.urls[0] != "https://example.com/.well-known/redprobe-verify.txt" {
				t.Fatalf("unexpected well-known URL %q", tc.doer.urls[0])
			}
		})
	}
}

func TestCheckOwnershipLooksUpBothTXTNames(t *testing.T) {
	t.Parallel()
	res := &mockResolver{}
	v := &Verifier{Resolver: res, HTTP: &mockDoer{status: 404}}
	_ = v.CheckOwnership(context.Background(), "example.com", "t")
	res.mu.Lock()
	defer res.mu.Unlock()
	if len(res.lookup) != 2 || res.lookup[0] != "_redprobe-verify.example.com" || res.lookup[1] != "example.com" {
		t.Fatalf("lookups = %v", res.lookup)
	}
}

func TestCheckOwnershipContextCancelled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d := &mockDoer{err: context.Canceled}
	v := &Verifier{Resolver: &mockResolver{}, HTTP: d}
	if err := v.CheckOwnership(ctx, "example.com", "t"); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}
