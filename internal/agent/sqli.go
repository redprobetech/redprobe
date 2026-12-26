package agent

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Limits for the sqli check. It sends GET requests only, changes one query
// parameter at a time, and never uses stacked queries, comments or time delays.
const (
	sqliMaxParams   = 4         // parameters tested per URL
	sqliMaxPerURL   = 30        // requests per URL
	sqliMinTotal    = 150       // minimum requests per scan
	sqliPlannerPool = 60        // extra requests per scan for planner-chosen URLs
	sqliMaxBody     = 256 << 10 // bytes read per response
	sqliMaxSnippet  = 200
)

// Error-based payloads: a lone quote breaks the query if the value is concatenated.
var sqliErrorPayloads = []string{"'", "\""}

// Boolean-based payload pairs: {true, false}. The second pair confirms the first.
type sqliPair struct{ yes, no string }

var (
	sqliNumericPairs = []sqliPair{{" AND 1=1", " AND 1=2"}, {" AND 2=2", " AND 2=3"}}
	sqliStringPairs  = []sqliPair{{"' AND '1'='1", "' AND '1'='2"}, {"' AND 'a'='a", "' AND 'a'='b"}}
)

// sqliErrors are database error signatures, matched case-insensitively.
var sqliErrors = []struct {
	db string
	re *regexp.Regexp
}{
	{"MySQL", regexp.MustCompile(`(?i)you have an error in your sql syntax|warning: mysqli?_|mysqlexception|com\.mysql\.jdbc`)},
	{"PostgreSQL", regexp.MustCompile(`(?i)pg_query\(\)|unterminated quoted string at or near|syntax error at or near|psqlexception|postgresql.{0,40}error`)},
	{"MSSQL", regexp.MustCompile(`(?i)unclosed quotation mark after the character string|microsoft ole db provider for sql server|\[sql server\]|system\.data\.sqlclient`)},
	{"Oracle", regexp.MustCompile(`(?i)\bora-\d{5}\b|quoted string not properly terminated`)},
	{"SQLite", regexp.MustCompile(`(?i)sqlite_error|sqlite3\.operationalerror|sqliteexception|unrecognized token:`)},
}

type sqliResp struct {
	status int
	body   string
}

// sqliProber runs the sqli check and enforces the per-scan request budget.
type sqliProber struct {
	client HTTPDoer
	left   int // requests left for the whole scan
}

// DefaultSQLiMaxURLs is how many crawled URLs the CLI tests for SQL injection by default.
const DefaultSQLiMaxURLs = 3

// sqliScanCap is the per-scan request cap: enough for every automatically tested URL
// plus room for planner-chosen ones, and never below sqliMinTotal.
func sqliScanCap(maxURLs int) int {
	return max(sqliMinTotal, maxURLs*sqliMaxPerURL+sqliPlannerPool)
}

func newSQLiProber(client HTTPDoer, maxURLs int) *sqliProber {
	return &sqliProber{client: client, left: sqliScanCap(maxURLs)}
}

// check tests up to sqliMaxParams query parameters of rawURL for SQL injection.
// rawURL must already be validated by the Verifier; redirects are checked by the client.
func (p *sqliProber) check(ctx context.Context, rawURL string) ([]Finding, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	q := u.Query()
	params := make([]string, 0, len(q))
	for k := range q {
		params = append(params, k)
	}
	sort.Strings(params)
	if len(params) == 0 {
		return nil, "URL has no query parameters; nothing to test.\n", nil
	}
	if len(params) > sqliMaxParams {
		params = params[:sqliMaxParams]
	}

	perURL := sqliMaxPerURL
	var notes []string
	get := func(param, value string) (sqliResp, bool, error) {
		if perURL <= 0 || p.left <= 0 {
			return sqliResp{}, false, nil
		}
		perURL--
		p.left--
		v := url.Values{}
		for k, vs := range q {
			v[k] = vs
		}
		if param != "" {
			v.Set(param, value)
		}
		m := *u
		m.RawQuery = v.Encode()
		r, err := p.fetch(ctx, m.String())
		if err == nil && param != "" {
			// Ignore the payload being echoed back so reflection does not look like a change.
			r.body = strings.ReplaceAll(r.body, value, "")
			r.body = strings.ReplaceAll(r.body, html.EscapeString(value), "")
		}
		return r, true, err
	}

	base, _, err := get("", "")
	if err != nil {
		return nil, "", err
	}
	base2, ok, err := get("", "")
	if err != nil {
		return nil, "", err
	}
	stable := ok && sqliSimilar(base, base2)
	if !stable {
		notes = append(notes, "page is not stable between two identical requests; boolean-based tests skipped")
	}
	endpoint := u.Scheme + "://" + u.Host + u.Path
	var findings []Finding
	budgetHit := false

params:
	for _, param := range params {
		orig := q.Get(param)
		for _, pl := range sqliErrorPayloads {
			r, ok, err := get(param, orig+pl)
			if !ok {
				budgetHit = true
				break params
			}
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s: request failed: %v", param, err))
				continue
			}
			if db, snip := sqliErrorMatch(r.body); db != "" && !sqliErrorIn(base.body, db) {
				findings = append(findings, sqliFinding(endpoint, param, "confirmed",
					"SQL injection (error-based) in parameter "+param,
					fmt.Sprintf("GET %s=%s returned a %s error not present in the baseline: %q", param, orig+pl, db, snip)))
				continue params
			}
		}
		if !stable {
			continue
		}
		forms := [][]sqliPair{sqliStringPairs}
		if _, err := strconv.Atoi(orig); err == nil {
			forms = [][]sqliPair{sqliNumericPairs, sqliStringPairs}
		}
		for _, pairs := range forms {
			var ev []string
			confirmed := true
			for _, pair := range pairs {
				yes, ok1, err1 := get(param, orig+pair.yes)
				if !ok1 {
					budgetHit = true
					break params
				}
				no, ok2, err2 := get(param, orig+pair.no)
				if !ok2 {
					budgetHit = true
					break params
				}
				if err1 != nil || err2 != nil || !sqliSimilar(yes, base) || !sqliDiffers(no, base) {
					confirmed = false
					break
				}
				ev = append(ev, fmt.Sprintf("true %q -> HTTP %d, %d bytes; false %q -> HTTP %d, %d bytes",
					orig+pair.yes, yes.status, len(yes.body), orig+pair.no, no.status, len(no.body)))
			}
			if confirmed {
				findings = append(findings, sqliFinding(endpoint, param, "likely",
					"SQL injection (boolean-based) in parameter "+param,
					fmt.Sprintf("GET param %s: baseline HTTP %d, %d bytes; %s", param, base.status, len(base.body), strings.Join(ev, "; "))))
				continue params
			}
		}
	}
	if budgetHit {
		notes = append(notes, "request cap reached; remaining parameters were not tested")
	}
	notes = append(notes, fmt.Sprintf("tested parameters: %s (%d requests)", strings.Join(params, ", "), sqliMaxPerURL-perURL))
	return findings, summarize(findings, notes), nil
}

func (p *sqliProber) fetch(ctx context.Context, rawURL string) (sqliResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return sqliResp{}, err
	}
	req.Header.Set("User-Agent", "redprobe/0.1")
	resp, err := p.client.Do(req)
	if err != nil {
		return sqliResp{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, sqliMaxBody))
	return sqliResp{status: resp.StatusCode, body: string(body)}, nil
}

func sqliFinding(endpoint, param, confidence, title, evidence string) Finding {
	return Finding{Title: title, Severity: "high", Confidence: confidence, Endpoint: endpoint + "?" + param + "=",
		Evidence:    evidence,
		Impact:      "An attacker may read or modify database data by injecting SQL through the " + param + " parameter.",
		Remediation: "Use parameterized queries (prepared statements) for every database call and validate input types; never build SQL by string concatenation."}
}

// sqliErrorMatch returns the database name and a capped snippet of the first error signature in body.
func sqliErrorMatch(body string) (string, string) {
	for _, s := range sqliErrors {
		if loc := s.re.FindStringIndex(body); loc != nil {
			start, end := max(loc[0]-60, 0), min(loc[1]+80, len(body))
			snip := strings.Join(strings.Fields(body[start:end]), " ")
			if len(snip) > sqliMaxSnippet {
				snip = snip[:sqliMaxSnippet]
			}
			return s.db, snip
		}
	}
	return "", ""
}

func sqliErrorIn(body, db string) bool {
	for _, s := range sqliErrors {
		if s.db == db {
			return s.re.MatchString(body)
		}
	}
	return false
}

// sqliTolerance is the body-length difference still treated as "the same page".
func sqliTolerance(a, b sqliResp) int {
	return max(16, max(len(a.body), len(b.body))/50) // 2%
}

func sqliSimilar(a, b sqliResp) bool {
	return a.status == b.status && abs(len(a.body)-len(b.body)) <= sqliTolerance(a, b)
}

// sqliDiffers requires a clear difference: another status, or a length change well beyond the tolerance.
func sqliDiffers(a, b sqliResp) bool {
	return a.status != b.status || abs(len(a.body)-len(b.body)) > 4*sqliTolerance(a, b)
}

func abs(n int) int {
	if n < 0 {
		return -n
	}
	return n
}

// sqliCandidates picks crawled URLs with query parameters, one per host+path+parameter set.
func sqliCandidates(crawl string, limit int) []string {
	var out []string
	if limit <= 0 {
		return nil
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(crawl, "\n") {
		u, err := url.Parse(strings.TrimSpace(line))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.RawQuery == "" {
			continue
		}
		q := u.Query()
		if len(q) == 0 {
			continue
		}
		keys := make([]string, 0, len(q))
		for k := range q {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		key := u.Host + u.Path + "?" + strings.Join(keys, "&")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, u.String())
		if len(out) == limit {
			break
		}
	}
	return out
}
