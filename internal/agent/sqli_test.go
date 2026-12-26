package agent

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// fakeApp is a hand-written HTTPDoer that simulates a web app behind the sqli check.
type fakeApp struct {
	mu     sync.Mutex
	reqs   []*http.Request
	handle func(n int, q url.Values) (int, string)
}

func (a *fakeApp) Do(r *http.Request) (*http.Response, error) {
	a.mu.Lock()
	a.reqs = append(a.reqs, r)
	n := len(a.reqs)
	a.mu.Unlock()
	if a.handle == nil {
		return resp(200, page(40), nil), nil
	}
	st, body := a.handle(n, r.URL.Query())
	return resp(st, body, nil), nil
}

func (a *fakeApp) requests() []*http.Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*http.Request(nil), a.reqs...)
}

func page(rows int) string {
	return "<html>" + strings.Repeat("<li>product row</li>", rows) + "</html>"
}

var falseSuffixes = []string{" AND 1=2", " AND 2=3", "' AND '1'='2", "' AND 'a'='b"}

func isFalseCond(v string) bool {
	for _, s := range falseSuffixes {
		if strings.HasSuffix(v, s) {
			return true
		}
	}
	return false
}

// boolApp returns full results unless the injected condition is false.
func boolApp(falseStatus int, falseRows int) func(int, url.Values) (int, string) {
	return func(_ int, q url.Values) (int, string) {
		if isFalseCond(q.Get("id")) {
			return falseStatus, page(falseRows)
		}
		return 200, page(40)
	}
}

func TestSQLiCheck(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		url        string
		handle     func(int, url.Values) (int, string)
		wantTitles []string
		wantConf   string
		wantEv     string
	}{
		{"not vulnerable", "https://example.com/p?id=1", nil, nil, "", ""},
		{"no params sends nothing", "https://example.com/p", nil, nil, "", ""},
		{"error-based MySQL on single quote", "https://example.com/p?id=1&q=shoes", func(_ int, q url.Values) (int, string) {
			if strings.HasSuffix(q.Get("id"), "'") {
				return 500, "You have an error in your SQL syntax; check the manual near ''' at line 1"
			}
			return 200, page(40)
		}, []string{"SQL injection (error-based) in parameter id"}, "confirmed", "MySQL error"},
		{"error-based PostgreSQL on double quote", "https://example.com/p?name=bob", func(_ int, q url.Values) (int, string) {
			if strings.HasSuffix(q.Get("name"), "\"") {
				return 200, "ERROR: syntax error at or near \"bob\" LINE 1"
			}
			return 200, page(40)
		}, []string{"SQL injection (error-based) in parameter name"}, "confirmed", "PostgreSQL error"},
		{"error-based Oracle", "https://example.com/p?id=7", func(_ int, q url.Values) (int, string) {
			if strings.Contains(q.Get("id"), "'") {
				return 500, "ORA-01756: quoted string not properly terminated"
			}
			return 200, page(40)
		}, []string{"SQL injection (error-based) in parameter id"}, "confirmed", "Oracle error"},
		{"error already in baseline is ignored", "https://example.com/p?id=1", func(_ int, q url.Values) (int, string) {
			return 200, "Warning: mysql_fetch_array() expects parameter 1" + page(40)
		}, nil, "", ""},
		{"boolean-based numeric via length", "https://example.com/p?id=3", boolApp(200, 0),
			[]string{"SQL injection (boolean-based) in parameter id"}, "likely", "AND 2=3"},
		{"boolean-based via status code", "https://example.com/p?id=abc", boolApp(404, 40),
			[]string{"SQL injection (boolean-based) in parameter id"}, "likely", "HTTP 404"},
		{"false differs only once is not confirmed", "https://example.com/p?id=3", func(_ int, q url.Values) (int, string) {
			if strings.HasSuffix(q.Get("id"), " AND 1=2") || strings.HasSuffix(q.Get("id"), "'1'='2") {
				return 200, page(0)
			}
			return 200, page(40)
		}, nil, "", ""},
		{"noisy page gives no boolean finding", "https://example.com/p?id=3", func(n int, q url.Values) (int, string) {
			if isFalseCond(q.Get("id")) {
				return 200, page(0)
			}
			return 200, page(10 + (n*17)%50)
		}, nil, "", ""},
		{"reflected payload is not a difference", "https://example.com/p?q=shoes", func(_ int, q url.Values) (int, string) {
			return 200, page(40) + "<p>Results for " + q.Get("q") + "</p>"
		}, nil, "", ""},
		{"small jitter is tolerated", "https://example.com/p?q=1", func(n int, _ url.Values) (int, string) {
			return 200, page(40) + strings.Repeat("x", n%5)
		}, nil, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			app := &fakeApp{handle: tc.handle}
			got, summary, err := newSQLiProber(app, DefaultSQLiMaxURLs).check(context.Background(), tc.url)
			if err != nil {
				t.Fatalf("err=%v", err)
			}
			if gotT := titles(got); strings.Join(gotT, "|") != strings.Join(sorted(tc.wantTitles...), "|") {
				t.Fatalf("titles=%v want %v\n%s", gotT, tc.wantTitles, summary)
			}
			for _, f := range got {
				if f.Severity != "high" || f.Confidence != tc.wantConf || !strings.Contains(f.Evidence, tc.wantEv) {
					t.Errorf("finding=%+v", f)
				}
				if !strings.HasPrefix(f.Endpoint, "https://example.com/p?") {
					t.Errorf("endpoint=%q", f.Endpoint)
				}
				if !strings.Contains(summary, f.Title) {
					t.Errorf("summary missing %q", f.Title)
				}
			}
			reqs := app.requests()
			if !strings.Contains(tc.url, "?") && len(reqs) != 0 {
				t.Errorf("sent %d requests for a URL without params", len(reqs))
			}
			for _, r := range reqs {
				if r.Method != http.MethodGet {
					t.Errorf("method=%s", r.Method)
				}
				if r.URL.Host != "example.com" {
					t.Errorf("request left the target host: %s", r.URL)
				}
			}
		})
	}
}

func TestSQLiOneParamAtATime(t *testing.T) {
	t.Parallel()
	app := &fakeApp{}
	if _, _, err := newSQLiProber(app, DefaultSQLiMaxURLs).check(context.Background(), "https://example.com/p?a=1&b=x"); err != nil {
		t.Fatal(err)
	}
	for _, r := range app.requests() {
		q := r.URL.Query()
		changed := 0
		if q.Get("a") != "1" {
			changed++
		}
		if q.Get("b") != "x" {
			changed++
		}
		if changed > 1 {
			t.Errorf("more than one parameter modified: %s", r.URL.RawQuery)
		}
	}
}

func TestSQLiRequestCaps(t *testing.T) {
	t.Parallel()
	many := "https://example.com/p?a=1&b=2&c=3&d=4&e=5&f=6&g=7"
	app := &fakeApp{}
	_, summary, err := newSQLiProber(app, DefaultSQLiMaxURLs).check(context.Background(), many)
	if err != nil {
		t.Fatal(err)
	}
	reqs := app.requests()
	if len(reqs) > sqliMaxPerURL {
		t.Fatalf("requests=%d > per-URL cap %d", len(reqs), sqliMaxPerURL)
	}
	touched := map[string]bool{}
	for _, r := range reqs {
		for k, v := range r.URL.Query() {
			if v[0] != k2v(k) {
				touched[k] = true
			}
		}
	}
	if len(touched) > sqliMaxParams {
		t.Fatalf("tested %d params, cap %d: %v", len(touched), sqliMaxParams, touched)
	}
	if !strings.Contains(summary, "tested parameters: a, b, c, d") {
		t.Errorf("summary=%s", summary)
	}

	// The per-scan budget is shared across URLs.
	app2 := &fakeApp{}
	p := newSQLiProber(app2, DefaultSQLiMaxURLs)
	p.left = 5
	_, summary2, err := p.check(context.Background(), many)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = p.check(context.Background(), "https://example.com/other?id=1")
	if n := len(app2.requests()); n != 5 {
		t.Fatalf("requests=%d want 5 (scan budget)", n)
	}
	if !strings.Contains(summary2, "request cap reached") {
		t.Errorf("summary=%s", summary2)
	}
}

func k2v(k string) string {
	return map[string]string{"a": "1", "b": "2", "c": "3", "d": "4", "e": "5", "f": "6", "g": "7"}[k]
}

func TestSQLiBaselineError(t *testing.T) {
	t.Parallel()
	app := doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial failed") })
	if _, _, err := newSQLiProber(app, DefaultSQLiMaxURLs).check(context.Background(), "https://example.com/p?id=1"); err == nil {
		t.Fatal("want error when the baseline request fails")
	}
	if _, _, err := newSQLiProber(app, DefaultSQLiMaxURLs).check(context.Background(), "://bad"); err == nil {
		t.Fatal("want parse error")
	}
}

func TestSQLiPayloadsAreNonDestructive(t *testing.T) {
	t.Parallel()
	all := append([]string{}, sqliErrorPayloads...)
	for _, p := range append(append([]sqliPair{}, sqliNumericPairs...), sqliStringPairs...) {
		all = append(all, p.yes, p.no)
	}
	banned := []string{"drop", "update", "insert", "delete", "truncate", "alter", "create", "exec", "union", "sleep", "benchmark", "waitfor", "pg_sleep", ";", "--", "/*", "#"}
	for _, p := range all {
		for _, b := range banned {
			if strings.Contains(strings.ToLower(p), b) {
				t.Errorf("payload %q contains %q", p, b)
			}
		}
	}
}

func TestSQLiErrorMatch(t *testing.T) {
	t.Parallel()
	tests := []struct{ body, db string }{
		{"Unclosed quotation mark after the character string 'x'.", "MSSQL"},
		{"sqlite3.OperationalError: unrecognized token: \"'\"", "SQLite"},
		{"pg_query(): Query failed", "PostgreSQL"},
		{"Warning: mysqli_query(): ...", "MySQL"},
		{"java.sql.SQLException: ORA-00933: SQL command not properly ended", "Oracle"},
		{"All good, 12 results", ""},
		{"Laura from Oracle replied", ""},
	}
	for _, tc := range tests {
		db, snip := sqliErrorMatch(tc.body + strings.Repeat(" pad", 200))
		if db != tc.db {
			t.Errorf("%q: db=%q want %q", tc.body, db, tc.db)
		}
		if len(snip) > sqliMaxSnippet {
			t.Errorf("snippet too long: %d", len(snip))
		}
	}
}

func TestSQLiCandidates(t *testing.T) {
	t.Parallel()
	crawl := strings.Join([]string{
		"https://example.com/",
		"https://example.com/search?q=a",
		"https://example.com/search?q=b", // same path and params: skipped
		"https://example.com/item?id=1&ref=x",
		"not a url",
		"ftp://example.com/x?y=1",
		"https://example.com/js/app.js",
		"https://app.example.com/list?page=2",
		"https://example.com/late?x=1",
	}, "\n")
	got := sqliCandidates(crawl, 3)
	want := []string{"https://example.com/search?q=a", "https://example.com/item?id=1&ref=x", "https://app.example.com/list?page=2"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestRunSQLiDefaultAndPlanner(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"done":false,"reason":"db param","tool":"sqli","target":"https://example.com/shop?cat=2"}`,
		`{"done":false,"reason":"escape","tool":"sqli","target":"https://evil.com/?id=1"}`,
		`{"done":true,"reason":"done"}`,
		`{"findings":[]}`,
	}}
	sc := &mockScanner{katanaOut: "https://example.com/item?id=1\nhttps://blocked.example.com/x?id=1\nhttps://example.com/about"}
	v := &mockVerifier{denyHosts: []string{"evil.com", "blocked.example.com"}}
	cfg := baseCfg(ev, llm, v, sc)
	cfg.SQLiMaxURLs = DefaultSQLiMaxURLs
	app := &fakeApp{handle: func(_ int, q url.Values) (int, string) {
		if strings.HasSuffix(q.Get("id"), "'") {
			return 500, "You have an error in your SQL syntax"
		}
		if isFalseCond(q.Get("cat")) {
			return 200, page(0)
		}
		return 200, page(40)
	}}
	cfg.HTTP = app

	got, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	want := sorted("SQL injection (error-based) in parameter id", "SQL injection (boolean-based) in parameter cat")
	var sqliTitles []string
	for _, f := range got {
		if strings.HasPrefix(f.Title, "SQL injection") {
			sqliTitles = append(sqliTitles, f.Title)
		}
	}
	if strings.Join(sorted(sqliTitles...), "|") != strings.Join(want, "|") {
		t.Fatalf("sqli findings=%v want %v", sqliTitles, want)
	}
	for _, r := range app.requests() {
		if r.Method != http.MethodGet {
			t.Errorf("method=%s", r.Method)
		}
		if h := r.URL.Hostname(); h != "example.com" {
			t.Errorf("out-of-scope request to %s", r.URL)
		}
	}
	if !strings.Contains(llm.users[0], "SQLI https://example.com/item?id=1:") {
		t.Errorf("planner prompt missing default SQLI observation:\n%s", llm.users[0])
	}
	if !strings.Contains(llm.users[3], "Step 2 blocked (scope)") {
		t.Errorf("out-of-scope planner target was not blocked")
	}
}

func TestSQLiScanCap(t *testing.T) {
	t.Parallel()
	tests := []struct{ urls, want int }{{0, 150}, {1, 150}, {3, 150}, {4, 180}, {10, 360}}
	for _, tc := range tests {
		if got := sqliScanCap(tc.urls); got != tc.want {
			t.Errorf("sqliScanCap(%d)=%d want %d", tc.urls, got, tc.want)
		}
		if got := newSQLiProber(&fakeApp{}, tc.urls).left; got != tc.want {
			t.Errorf("prober budget for %d URLs=%d want %d", tc.urls, got, tc.want)
		}
	}
	if sqliCandidates("https://example.com/a?x=1", 0) != nil {
		t.Error("limit 0 must pick no URLs")
	}
}

func TestRunSQLiMaxURLs(t *testing.T) {
	t.Parallel()
	crawl := "https://example.com/a?id=1\nhttps://example.com/b?id=1\nhttps://example.com/c?id=1\nhttps://example.com/d?id=1"
	tests := []struct {
		name     string
		maxURLs  int
		wantSQLi int // SQLI observations in the planner prompt
		wantErr  string
	}{
		{"zero disables the default run", 0, 0, ""},
		{"one URL", 1, 1, ""},
		{"default", DefaultSQLiMaxURLs, 3, ""},
		{"more than crawled", 10, 4, ""},
		{"negative is an error", -1, 0, "SQLiMaxURLs must be 0 or greater"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			llm := &mockLLM{responses: []string{`{"done":true}`, `{"findings":[]}`}}
			cfg := baseCfg(&events{}, llm, &mockVerifier{}, &mockScanner{katanaOut: crawl})
			app := &fakeApp{}
			cfg.HTTP = app
			cfg.SQLiMaxURLs = tc.maxURLs
			_, err := Run(context.Background(), cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				if len(app.requests()) != 0 {
					t.Fatal("no requests expected on config error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Count(llm.users[0], "SQLI https://"); got != tc.wantSQLi {
				t.Fatalf("SQLI observations=%d want %d", got, tc.wantSQLi)
			}
			paths := map[string]bool{}
			for _, r := range app.requests() {
				if r.URL.RawQuery != "" {
					paths[r.URL.Path] = true
				}
			}
			if len(paths) != tc.wantSQLi {
				t.Fatalf("sqli-tested paths=%v want %d", paths, tc.wantSQLi)
			}
		})
	}
}
