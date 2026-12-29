package agent

import (
	"context"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

func TestConfirmFindingsMatchingRule(t *testing.T) {
	t.Parallel()
	probe := toolResult{
		target: "https://example.com/ftp",
		output: "HTTP 200\nContent-Type: text/html\n\nIndex of /ftp",
	}
	nuclei := toolResult{
		target: "https://example.com",
		output: `{"template-id":"exposed-panel","matched-at":"https://example.com/admin","info":{"name":"Admin panel"}}`,
	}
	results := []toolResult{probe, nuclei}

	verified := Finding{
		Title: "Directory listing", Severity: "medium", Confidence: "confirmed",
		Endpoint: "https://example.com/ftp", Evidence: "Index of /ftp",
		Impact: "i", Remediation: "r",
	}

	tests := []struct {
		name    string
		finding Finding
		want    bool
	}{
		{"evidence quoted from the probe of that URL", verified, true},
		{"whitespace and case are ignored", Finding{Title: "t", Endpoint: "https://example.com/ftp", Evidence: "  index   OF /ftp "}, true},
		{"trailing slash on the endpoint still matches the probe target", Finding{Title: "t", Endpoint: "https://example.com/ftp/", Evidence: "HTTP 200"}, true},
		{"nuclei hit whose URL appears in the output", Finding{Title: "t", Endpoint: "https://example.com/admin", Evidence: "exposed-panel"}, true},
		{"paraphrase that is not in the tool output", Finding{Title: "t", Endpoint: "https://example.com/ftp", Evidence: "HTTP 200 on /ftp"}, false},
		{"evidence from a different URL's tool output", Finding{Title: "t", Endpoint: "https://example.com/admin", Evidence: "Index of /ftp"}, false},
		{"URL the tools never touched", Finding{Title: "t", Endpoint: "https://example.com/secret", Evidence: "HTTP 200"}, false},
		{"empty evidence", Finding{Title: "t", Endpoint: "https://example.com/ftp", Evidence: "   "}, false},
		{"evidence shorter than the minimum", Finding{Title: "t", Endpoint: "https://example.com/ftp", Evidence: "HTTP"}, false},
		{"empty endpoint", Finding{Title: "t", Endpoint: "", Evidence: "HTTP 200"}, false},
		{"invented finding with plausible wording", Finding{Title: "RCE", Endpoint: "https://example.com/ftp", Evidence: "remote code execution confirmed"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := findingVerified(tc.finding, results); got != tc.want {
				t.Fatalf("verified=%v want %v for %+v", got, tc.want, tc.finding)
			}
		})
	}
}

func TestConfirmFindingsDedupAndDropCount(t *testing.T) {
	t.Parallel()
	results := []toolResult{{
		target: "https://example.com/ftp",
		output: "HTTP 200\n\nIndex of /ftp",
	}, {
		target:    "https://example.com",
		output:    "1 finding(s)\n- [low] Missing Content-Security-Policy header: Content-Security-Policy header is absent\n",
		endpoints: []string{"https://example.com/"},
	}}
	in := []Finding{
		{Title: "Directory listing", Endpoint: "https://example.com/ftp", Evidence: "Index of /ftp"},
		{Title: "Directory listing", Endpoint: "https://example.com/ftp", Evidence: "Index of /ftp"}, // duplicate
		{Title: "Made up", Endpoint: "https://example.com/ftp", Evidence: "definitely vulnerable"},
		{Title: "Missing Content-Security-Policy header", Endpoint: "https://example.com/", Evidence: "Content-Security-Policy header is absent"},
		{Title: "Missing Content-Security-Policy header", Endpoint: "https://example.com/", Evidence: "Content-Security-Policy header is absent"},
		{Title: "Other host", Endpoint: "https://evil.example/ftp", Evidence: "Index of /ftp"},
	}
	kept, dropped := confirmFindings(in, results)
	if dropped != 2 {
		t.Fatalf("dropped=%d want 2", dropped)
	}
	want := []string{"Directory listing", "Missing Content-Security-Policy header"}
	if got := titles(kept); !reflect.DeepEqual(got, sorted(want...)) {
		t.Fatalf("kept=%v want %v", got, want)
	}
}

func TestConfirmFindingsEmptyInput(t *testing.T) {
	t.Parallel()
	kept, dropped := confirmFindings(nil, nil)
	if kept == nil || len(kept) != 0 || dropped != 0 {
		t.Fatalf("kept=%#v dropped=%d", kept, dropped)
	}
}

func TestRunDropsUnverifiedLLMFindings(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"done":false,"reason":"inspect ftp","tool":"http_probe","target":"https://example.com/ftp"}`,
		`{"done":true,"reason":"done"}`,
		`{"findings":[
			{"title":"Exposed /ftp","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"},
			{"title":"Invented RCE","severity":"critical","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"remote code execution confirmed","impact":"i","remediation":"r"},
			{"title":"Wrong URL","severity":"high","confidence":"confirmed","endpoint":"https://example.com/secret","evidence":"HTTP 200","impact":"i","remediation":"r"},
			{"title":"Paraphrase","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"HTTP 200 on /ftp","impact":"i","remediation":"r"}
		]}`,
	}}
	got, err := Run(context.Background(), baseCfg(ev, llm, &mockVerifier{}, &mockScanner{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "Exposed /ftp" {
		t.Fatalf("findings=%+v", got)
	}
	if !strings.Contains(ev.joined(), "Dropped 3 unverified finding(s)") {
		t.Fatalf("drop count missing from CLI events:\n%s", ev.joined())
	}
}

func TestRunAcceptsNumericConfidenceAndKeepsEvidenceCheck(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"done":false,"reason":"inspect ftp","tool":"http_probe","target":"https://example.com/ftp"}`,
		`{"done":true,"reason":"done"}`,
		`{"findings":[
			{"title":"Exposed /ftp","severity":"MEDIUM","confidence":0.95,"endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"},
			{"title":"Invented RCE","severity":9.8,"confidence":90,"endpoint":"https://example.com/ftp","evidence":"remote code execution confirmed","impact":"i","remediation":"r"},
			{"title":"Broken","severity":"high","confidence":{"n":1},"endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"}
		]}`,
	}}
	got, err := Run(context.Background(), baseCfg(ev, llm, &mockVerifier{}, &mockScanner{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Title != "Exposed /ftp" {
		t.Fatalf("findings=%+v", got)
	}
	if got[0].Severity != "medium" || got[0].Confidence != "confirmed" {
		t.Fatalf("report fields were not canonical: %+v", got[0])
	}
	joined := ev.joined()
	if !strings.Contains(joined, "Skipped malformed finding: finding 2: confidence:") {
		t.Fatalf("skip reason missing:\n%s", joined)
	}
	if !strings.Contains(joined, "Dropped 1 unverified finding(s)") {
		t.Fatalf("evidence check should still drop the invented finding:\n%s", joined)
	}
}

func TestRunDoesNotReportDropCountWhenNoneDropped(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{
		`{"done":false,"reason":"inspect ftp","tool":"http_probe","target":"https://example.com/ftp"}`,
		`{"done":true}`,
		findingsJSON,
	}}
	if _, err := Run(context.Background(), baseCfg(ev, llm, &mockVerifier{}, &mockScanner{})); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ev.joined(), "Dropped") {
		t.Fatalf("drop line should be omitted when nothing was dropped:\n%s", ev.joined())
	}
}

func TestRunDedupsLLMFindingAgainstPassiveFinding(t *testing.T) {
	t.Parallel()
	llm := &mockLLM{responses: []string{
		`{"done":true}`,
		`{"findings":[{"title":"Missing Content-Security-Policy header","severity":"low","confidence":"confirmed","endpoint":"https://example.com","evidence":"Content-Security-Policy header is absent","impact":"i","remediation":"r"}]}`,
	}}
	cfg := baseCfg(&events{}, llm, &mockVerifier{}, &mockScanner{})
	cfg.HTTP = doerFunc(func(r *http.Request) (*http.Response, error) {
		h := secureHeaders()
		delete(h, "Content-Security-Policy")
		return resp(200, "hello from "+r.URL.Host, h), nil
	})
	got, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range got {
		if f.Title == "Missing Content-Security-Policy header" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("CSP finding count=%d want 1 (global dedup); findings=%v", n, titles(got))
	}
}

func TestSplitURLAndSameEndpoint(t *testing.T) {
	t.Parallel()
	host, path, ok := splitURL("HTTPS://Example.COM/ftp/")
	if !ok || host != "example.com" || path != "/ftp" {
		t.Fatalf("split=%s %s %v", host, path, ok)
	}
	if !sameEndpoint("https://example.com/ftp", "https://example.com/ftp/") {
		t.Fatal("trailing slash should not matter")
	}
	if sameEndpoint("https://example.com/ftp", "https://other.com/ftp") {
		t.Fatal("different hosts must not match")
	}
	if _, _, ok := splitURL("not a url"); ok {
		t.Fatal("hostname-less input should fail")
	}
}
