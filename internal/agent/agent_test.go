package agent

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/redprobetech/redprobe/internal/verify"
)

const findingsJSON = `{"findings":[{"title":"Exposed /ftp","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"}]}`

type events struct {
	mu sync.Mutex
	l  []string
}

func (e *events) emit(stage, msg string) {
	e.mu.Lock()
	e.l = append(e.l, stage+": "+msg)
	e.mu.Unlock()
}

func (e *events) joined() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return strings.Join(e.l, "\n")
}

func baseCfg(ev *events, llm LLM, v Verifier, s Scanner) Config {
	return Config{
		Target: "https://example.com", RootDomain: "example.com", VerifyToken: "tok",
		Emit: ev.emit, LLM: llm, Verifier: v, Scanner: s,
		HTTP: doerFunc(func(r *http.Request) (*http.Response, error) {
			h := secureHeaders()
			h["Server"], h["X-A"] = "mock", "1"
			return resp(200, "hello from "+r.URL.Host, h), nil
		}),
		TLS: &mockTLS{state: tls.ConnectionState{Version: tls.VersionTLS13}},
		Now: func() time.Time { return time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC) },
	}
}

func TestRunHappyPath(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"done":false,"reason":"check exposure","tool":"nuclei","target":"https://example.com","tags":"exposure"}`,
		"```json\n{\"done\":false,\"reason\":\"headers\",\"tool\":\"http_probe\",\"target\":\"https://example.com/ftp\"}\n```",
		`{"done":true,"reason":"nothing else"}`,
		findingsJSON,
	}}
	sc := &mockScanner{subs: []string{"example.com", "app.example.com"}, httpxOut: "HTTPXDATA", katanaOut: "KATANADATA", nucleiOut: "NUCLEIHIT"}
	v := &mockVerifier{}

	got, err := Run(context.Background(), baseCfg(ev, llm, v, sc))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(got) != 1 || got[0].Title != "Exposed /ftp" {
		t.Fatalf("findings=%+v", got)
	}
	if v.ownership != 1 {
		t.Fatalf("ownership checks=%d want 1", v.ownership)
	}
	wantCalls := []string{"subfinder", "httpx", "katana", "nuclei"}
	if !reflect.DeepEqual(sc.calls, wantCalls) {
		t.Fatalf("scanner calls=%v want %v", sc.calls, wantCalls)
	}
	if !reflect.DeepEqual(sc.nucleiTags, []string{"exposure"}) {
		t.Fatalf("nuclei tags=%v", sc.nucleiTags)
	}
	if llm.calls() != 4 {
		t.Fatalf("llm calls=%d want 4 (3 planner + 1 verifier)", llm.calls())
	}
	// The verifier prompt must contain all observations, including the http_probe output.
	last := llm.users[3]
	for _, s := range []string{"HTTPXDATA", "KATANADATA", "NUCLEIHIT", "HTTP 200", "Server: mock", "hello from example.com"} {
		if !strings.Contains(last, s) {
			t.Errorf("final prompt missing %q", s)
		}
	}
	for _, s := range []string{"verify:", "recon:", "probe: Planner finished: nothing else", "report:"} {
		if !strings.Contains(ev.joined(), s) {
			t.Errorf("events missing %q:\n%s", s, ev.joined())
		}
	}
}

func TestRunSkipVerifyAndAllowLocalSkipsSubfinder(t *testing.T) {
	t.Parallel()
	ev := &events{}
	cfg := baseCfg(ev, &mockLLM{responses: []string{`{"done":true}`, `{"findings":[]}`}}, &mockVerifier{ownershipErr: errors.New("must not be called")}, &mockScanner{})
	cfg.SkipVerify, cfg.AllowLocal = true, true
	cfg.Target, cfg.RootDomain = "http://localhost:3000", "localhost"
	sc := cfg.Scanner.(*mockScanner)

	got, err := Run(context.Background(), cfg)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got=%#v err=%v", got, err)
	}
	if !reflect.DeepEqual(sc.calls, []string{"httpx", "katana"}) {
		t.Fatalf("calls=%v (subfinder must be skipped for local targets)", sc.calls)
	}
	if !reflect.DeepEqual(sc.httpxInputs, [][]string{{"http://localhost:3000"}}) {
		t.Fatalf("httpx inputs=%v", sc.httpxInputs)
	}
}

func TestRunFailureModes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		v         *mockVerifier
		llm       *mockLLM
		wantErr   string
		wantCalls []string // scanner calls expected
	}{
		{"ownership fails before any scanning", &mockVerifier{ownershipErr: errors.New("not verified")}, &mockLLM{}, "not verified", nil},
		{"target out of scope", &mockVerifier{denyHosts: []string{"https://example.com"}}, &mockLLM{}, "denied", nil},
		{"planner error aborts", &mockVerifier{}, &mockLLM{err: errors.New("boom")}, "planner error: boom", []string{"subfinder", "httpx", "katana"}},
		{"planner garbage aborts", &mockVerifier{}, &mockLLM{responses: []string{"lol"}}, "planner error", []string{"subfinder", "httpx", "katana"}},
		{"final LLM error surfaces", &mockVerifier{}, &mockLLM{responses: []string{`{"done":true}`}}, "no more scripted responses", []string{"subfinder", "httpx", "katana"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sc := &mockScanner{}
			_, err := Run(context.Background(), baseCfg(&events{}, tc.llm, tc.v, sc))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v want %q", err, tc.wantErr)
			}
			if !reflect.DeepEqual(sc.calls, tc.wantCalls) {
				t.Fatalf("scanner calls=%v want %v", sc.calls, tc.wantCalls)
			}
		})
	}
}

func TestRunRequiresLLM(t *testing.T) {
	t.Parallel()
	if _, err := Run(context.Background(), Config{Target: "https://example.com", RootDomain: "example.com"}); err == nil {
		t.Fatal("expected error without LLM")
	}
}

func TestRunBlocksOutOfScopePlannerTargetAndUnknownTool(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"tool":"nuclei","target":"http://169.254.169.254/latest","reason":"ssrf"}`,
		`{"tool":"rm -rf","target":"https://example.com","reason":"bad"}`,
		`{"done":true}`,
		`{"findings":[]}`,
	}}
	sc := &mockScanner{}
	v := &mockVerifier{denyHosts: []string{"169.254.169.254"}}
	if _, err := Run(context.Background(), baseCfg(ev, llm, v, sc)); err != nil {
		t.Fatal(err)
	}
	for _, c := range sc.calls {
		if c == "nuclei" || c == "dalfox" {
			t.Fatalf("blocked/unknown step must not run a scanner: %v", sc.calls)
		}
	}
	final := llm.users[3]
	if !strings.Contains(final, "blocked (scope)") || !strings.Contains(final, "unknown tool: rm -rf") {
		t.Fatalf("observations should record the blocked and unknown steps:\n%s", final)
	}
}

func TestRunRespectsMaxSteps(t *testing.T) {
	t.Parallel()
	script := []string{}
	for i := 0; i < 10; i++ {
		script = append(script, `{"tool":"dalfox","target":"https://example.com/?q=1"}`)
	}
	llm := &mockLLM{responses: append(script, "unused")}
	llm.responses[3] = `{"findings":[]}` // 3 planner steps (index 0-2) then verifier consumes index 3
	cfg := baseCfg(&events{}, llm, &mockVerifier{}, &mockScanner{dalfoxOut: "x"})
	cfg.MaxSteps = 3
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if n := llm.calls(); n != 4 {
		t.Fatalf("llm calls=%d want 3 steps + 1 verifier", n)
	}
	sc := cfg.Scanner.(*mockScanner)
	if got := strings.Count(strings.Join(sc.calls, ","), "dalfox"); got != 3 {
		t.Fatalf("dalfox ran %d times want 3", got)
	}
}

func TestRunToolErrorsAreReportedNotSwallowed(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{`{"tool":"nuclei","target":"https://example.com"}`, `{"done":true}`, `{"findings":[]}`}}
	sc := &mockScanner{nucleiErr: errors.New("nuclei: not found"), subErr: errors.New("subfinder: not found")}
	if _, err := Run(context.Background(), baseCfg(ev, llm, &mockVerifier{}, sc)); err != nil {
		t.Fatal(err)
	}
	j := ev.joined()
	if !strings.Contains(j, "nuclei failed: nuclei: not found") || !strings.Contains(j, "subfinder failed") {
		t.Fatalf("tool errors should be emitted:\n%s", j)
	}
	if !strings.Contains(llm.users[2], "ERROR: nuclei: not found") {
		t.Fatalf("tool error should be visible to the verifier prompt")
	}
}

func TestRunFiltersUnsafeSubdomainsBeforeHttpx(t *testing.T) {
	t.Parallel()
	sc := &mockScanner{subs: []string{"example.com", "internal.example.com", "www.example.com"}}
	v := &mockVerifier{denyHosts: []string{"https://internal.example.com"}}
	llm := &mockLLM{responses: []string{`{"done":true}`, `{"findings":[]}`}}
	if _, err := Run(context.Background(), baseCfg(&events{}, llm, v, sc)); err != nil {
		t.Fatal(err)
	}
	if want := []string{"example.com", "www.example.com"}; !reflect.DeepEqual(sc.httpxInputs[0], want) {
		t.Fatalf("httpx inputs=%v want %v", sc.httpxInputs[0], want)
	}
}

func TestRunTruncatesLargeToolOutput(t *testing.T) {
	t.Parallel()
	llm := &mockLLM{responses: []string{`{"tool":"nuclei","target":"https://example.com"}`, `{"done":true}`, `{"findings":[]}`}}
	sc := &mockScanner{nucleiOut: strings.Repeat("A", 50000)}
	if _, err := Run(context.Background(), baseCfg(&events{}, llm, &mockVerifier{}, sc)); err != nil {
		t.Fatal(err)
	}
	if n := len(llm.users[2]); n > 12000 {
		t.Fatalf("prompt too large: %d bytes", n)
	}
}

// Integration of the real verify.Verifier (with a mock resolver) and the agent.
func TestRunWithRealVerifierAndMockResolver(t *testing.T) {
	t.Parallel()
	res := dnsMock{"example.com": {"93.184.216.34"}, "evil.example.com": {"10.1.2.3"}}
	ver := &verify.Verifier{Resolver: res}
	llm := &mockLLM{responses: []string{`{"tool":"nuclei","target":"https://evil.example.com"}`, `{"done":true}`, `{"findings":[]}`}}
	cfg := baseCfg(&events{}, llm, ver, &mockScanner{})
	cfg.SkipVerify = true
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(llm.users[2], "blocked private/internal IP 10.1.2.3") {
		t.Fatalf("private-IP subdomain must be blocked:\n%s", llm.users[2])
	}
}

func TestSafeHTTPProbe(t *testing.T) {
	t.Parallel()
	d := doerFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet {
			t.Errorf("method=%s", r.Method)
		}
		return resp(200, "body!", map[string]string{"B-Hdr": "2", "A-Hdr": "1"}), nil
	})
	out, err := safeHTTPProbe(context.Background(), d, "https://example.com/")
	if err != nil {
		t.Fatal(err)
	}
	if want := "HTTP 200\nA-Hdr: 1\nB-Hdr: 2\n\nbody!"; out != want {
		t.Fatalf("got %q want %q", out, want)
	}
	_, err = safeHTTPProbe(context.Background(), doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("x") }), "https://example.com/")
	if err == nil {
		t.Fatal("expected transport error")
	}
}

// The default http_probe client must refuse redirects that leave scope.
// Uses only a local httptest server; the redirect target is never contacted.
func TestDefaultProbeClientBlocksOutOfScopeRedirect(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data", http.StatusFound)
	}))
	defer srv.Close()

	llm := &mockLLM{responses: []string{`{"tool":"http_probe","target":"` + srv.URL + `/"}`, `{"done":true}`, `{"findings":[]}`}}
	cfg := Config{
		Target: srv.URL, RootDomain: "127.0.0.1", SkipVerify: true, AllowLocal: true,
		Emit: func(string, string) {}, LLM: llm, Scanner: &mockScanner{}, // Verifier + HTTP default to the real ones
	}
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(llm.users[2], "out of scope") {
		t.Fatalf("redirect should have been refused:\n%s", llm.users[2])
	}
}
