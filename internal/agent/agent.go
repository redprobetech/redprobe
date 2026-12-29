package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/redprobetech/redprobe/internal/scanner"
	"github.com/redprobetech/redprobe/internal/verify"
)

// Verifier checks ownership and scope. *verify.Verifier implements it.
type Verifier interface {
	CheckOwnership(ctx context.Context, domain, token string) error
	ValidateTargetURL(ctx context.Context, rawURL, rootDomain string, allowLocal bool) error
}

// Scanner runs recon and probe tools. *scanner.Tools implements it.
type Scanner interface {
	Subfinder(ctx context.Context, domain string) ([]string, error)
	Httpx(ctx context.Context, targets []string) (string, error)
	Katana(ctx context.Context, targetURL string) (string, error)
	Nuclei(ctx context.Context, targetURL, tags string) (string, error)
	Dalfox(ctx context.Context, targetURL string) (string, error)
}

var (
	_ Verifier = (*verify.Verifier)(nil)
	_ Scanner  = (*scanner.Tools)(nil)
)

type Config struct {
	Target      string // e.g. https://example.com
	RootDomain  string // e.g. example.com
	VerifyToken string
	SkipVerify  bool // ONLY for local Juice Shop benchmarks
	AllowLocal  bool // ONLY for local Juice Shop benchmarks
	MaxSteps    int
	// SQLiMaxURLs is how many crawled URLs with query parameters get the sqli check
	// automatically after recon. 0 disables that run (the planner can still pick sqli);
	// negative is an error. The CLI passes DefaultSQLiMaxURLs unless told otherwise.
	SQLiMaxURLs int
	Emit        func(stage, msg string)

	// Dependencies. LLM is required; the others default to the real implementations.
	LLM      LLM
	Verifier Verifier
	Scanner  Scanner
	HTTP     HTTPDoer         // used by the http_probe, headers_tls and sqli tools
	TLS      TLSProber        // used by the headers_tls tool
	Now      func() time.Time // clock for certificate expiry checks
}

type PlanAction struct {
	Done   bool   `json:"done"`
	Reason string `json:"reason"`
	Tool   string `json:"tool"`   // nuclei | dalfox | http_probe | headers_tls | sqli
	Target string `json:"target"` // URL inside scope
	Tags   string `json:"tags"`   // optional nuclei tags
}

type Finding struct {
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Confidence  string `json:"confidence"`
	Endpoint    string `json:"endpoint"`
	Evidence    string `json:"evidence"`
	Impact      string `json:"impact"`
	Remediation string `json:"remediation"`
}

const maxObservation = 6000

func Run(ctx context.Context, cfg Config) ([]Finding, error) {
	if cfg.LLM == nil {
		return nil, errors.New("agent: Config.LLM is required")
	}
	if cfg.SQLiMaxURLs < 0 {
		return nil, fmt.Errorf("agent: SQLiMaxURLs must be 0 or greater, got %d", cfg.SQLiMaxURLs)
	}
	if cfg.MaxSteps <= 0 {
		cfg.MaxSteps = 6
	}
	emit := cfg.Emit
	if emit == nil {
		emit = func(stage, msg string) { fmt.Printf("[%s] %s\n", stage, msg) }
	}
	ver := cfg.Verifier
	if ver == nil {
		ver = verify.New()
	}
	sc := cfg.Scanner
	if sc == nil {
		sc = scanner.New()
	}
	httpc := cfg.HTTP
	if httpc == nil {
		// http_probe must not follow redirects out of scope (SSRF / scope escape).
		httpc = &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				return ver.ValidateTargetURL(req.Context(), req.URL.String(), cfg.RootDomain, cfg.AllowLocal)
			},
		}
	}

	prober := cfg.TLS
	if prober == nil {
		prober = NetTLSProber{Timeout: 10 * time.Second}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	// Findings from the headers_tls and sqli checks, plus every raw tool result
	// used later to confirm that reported evidence actually came from a tool.
	var passive []Finding
	var results []toolResult
	addFindings := func(found []Finding) {
		passive = append(passive, found...)
	}
	runHeadersTLS := func(target string) (string, error) {
		found, summary, err := headersTLSCheck(ctx, httpc, prober, now(), target)
		addFindings(found)
		if err != nil {
			results = append(results, toolResult{target: target, output: "ERROR: " + err.Error()})
			return summary, err
		}
		results = append(results, checkResult(target, summary, found))
		return summary, err
	}
	sqli := newSQLiProber(httpc, cfg.SQLiMaxURLs)
	runSQLi := func(target string) (string, error) {
		found, summary, err := sqli.check(ctx, target)
		addFindings(found)
		if err != nil {
			results = append(results, toolResult{target: target, output: "ERROR: " + err.Error()})
			return summary, err
		}
		results = append(results, checkResult(target, summary, found))
		return summary, err
	}

	// Stage 1: Verify ownership + scope
	emit("verify", "Checking domain authorization...")
	if !cfg.SkipVerify {
		if err := ver.CheckOwnership(ctx, cfg.RootDomain, cfg.VerifyToken); err != nil {
			return nil, err
		}
	}
	if err := ver.ValidateTargetURL(ctx, cfg.Target, cfg.RootDomain, cfg.AllowLocal); err != nil {
		return nil, err
	}

	// Stage 2: Deterministic Recon
	emit("recon", "Discovering subdomains and live services...")
	subs := []string{cfg.Target}
	if !cfg.AllowLocal {
		found, err := sc.Subfinder(ctx, cfg.RootDomain)
		if err != nil {
			emit("recon", "subfinder failed, using root domain only: "+err.Error())
		}
		subs = subs[:0]
		for _, s := range found {
			// Never feed unvalidated hosts (e.g. subdomains pointing at private IPs) to active tools.
			if ver.ValidateTargetURL(ctx, "https://"+s, cfg.RootDomain, false) == nil {
				subs = append(subs, s)
			}
		}
		if len(subs) == 0 {
			subs = []string{cfg.Target}
		}
	}
	httpxOut, err := sc.Httpx(ctx, subs)
	if err != nil {
		emit("recon", "httpx failed: "+err.Error())
	}
	results = append(results, toolResult{target: cfg.Target, output: httpxOut})
	emit("recon", "Crawling endpoints with katana...")
	katanaOut, err := sc.Katana(ctx, cfg.Target)
	if err != nil {
		emit("recon", "katana failed: "+err.Error())
	}
	results = append(results, toolResult{target: cfg.Target, output: katanaOut})

	// Passive check on the (already validated) target: one GET plus one TLS handshake.
	emit("recon", "Checking security headers and TLS...")
	headersOut, err := runHeadersTLS(cfg.Target)
	if err != nil {
		emit("recon", "headers_tls failed: "+err.Error())
		headersOut = "ERROR: " + err.Error()
	}

	// Stage 3: Bounded LLM Planner Loop
	observations := []string{"HTTPX:\n" + httpxOut, "KATANA:\n" + katanaOut, "HEADERS_TLS " + cfg.Target + ":\n" + headersOut}

	// Non-destructive SQL injection check on the first few crawled URLs that have query parameters.
	for _, u := range sqliCandidates(katanaOut, cfg.SQLiMaxURLs) {
		if err := ver.ValidateTargetURL(ctx, u, cfg.RootDomain, cfg.AllowLocal); err != nil {
			continue
		}
		emit("recon", "Checking "+u+" for SQL injection...")
		out, err := runSQLi(u)
		if err != nil {
			emit("recon", "sqli failed: "+err.Error())
			out = "ERROR: " + err.Error()
		}
		observations = append(observations, "SQLI "+u+":\n"+clip(out, maxObservation))
	}

	for step := 1; step <= cfg.MaxSteps; step++ {
		emit("probe", fmt.Sprintf("Planning step %d/%d...", step, cfg.MaxSteps))
		action, err := nextAction(ctx, cfg.LLM, cfg.Target, observations)
		if err != nil {
			return nil, fmt.Errorf("planner error: %w", err)
		}
		if action.Done {
			emit("probe", "Planner finished: "+action.Reason)
			break
		}
		if err := ver.ValidateTargetURL(ctx, action.Target, cfg.RootDomain, cfg.AllowLocal); err != nil {
			emit("probe", fmt.Sprintf("Step %d blocked: %v", step, err))
			observations = append(observations, fmt.Sprintf("Step %d blocked (scope): %v", step, err))
			continue
		}

		emit("probe", fmt.Sprintf("Running %s on %s (%s)", action.Tool, action.Target, action.Reason))
		var out string
		var toolErr error
		switch action.Tool {
		case "nuclei":
			out, toolErr = sc.Nuclei(ctx, action.Target, action.Tags)
		case "dalfox":
			out, toolErr = sc.Dalfox(ctx, action.Target)
		case "http_probe":
			out, toolErr = safeHTTPProbe(ctx, httpc, action.Target)
		case "headers_tls":
			out, toolErr = runHeadersTLS(action.Target)
		case "sqli":
			out, toolErr = runSQLi(action.Target)
		default:
			out = "unknown tool: " + action.Tool
		}
		if toolErr != nil {
			emit("probe", fmt.Sprintf("%s failed: %v", action.Tool, toolErr))
			out = fmt.Sprintf("%s\nERROR: %v", out, toolErr)
		}
		results = append(results, toolResult{target: action.Target, output: out})
		observations = append(observations, fmt.Sprintf("STEP %d (%s %s):\n%s", step, action.Tool, action.Target, clip(out, maxObservation)))
	}

	// Stage 4: Confirm & Write Findings
	emit("report", "Confirming findings and drafting report...")
	findings, err := synthesizeFindings(ctx, cfg.LLM, cfg.Target, observations, emit)
	if err != nil {
		return nil, err
	}
	kept, dropped := confirmFindings(append(findings, passive...), results)
	if dropped > 0 {
		emit("report", fmt.Sprintf("Dropped %d unverified finding(s)", dropped))
	}
	return kept, nil
}

func safeHTTPProbe(ctx context.Context, client HTTPDoer, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "redprobe/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "HTTP %d\n", resp.StatusCode)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s: %s\n", k, strings.Join(resp.Header[k], ", "))
	}
	fmt.Fprintf(&b, "\n%s", string(body))
	return b.String(), nil
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n...[truncated]"
}

func nextAction(ctx context.Context, llm LLM, target string, obs []string) (PlanAction, error) {
	system := `You are Redprobe's security planner. Return ONLY valid JSON with these types: {"done": boolean, "reason": string, "tool": string, "target": string, "tags": string}.
done must be the JSON boolean true or false, not a string or number. tool must be one of nuclei, dalfox, http_probe, headers_tls, sqli. target must be a URL inside scope. tags must be a single comma-separated string of nuclei tags, not an array.
Pick the next focused, non-destructive check for the detected stack. headers_tls checks security headers and TLS of one URL (already run on the main target; use it for other in-scope hosts). sqli tests one in-scope URL with query parameters for SQL injection using GET requests only (may already have run on some crawled URLs with parameters, shown as SQLI observations; use it for other parameterized URLs, especially ones that look database-backed such as id=, search= or category=). Set done=true when no further high-signal checks remain.`
	user := fmt.Sprintf("Target: %s\n\nObservations so far:\n%s", target, strings.Join(obs, "\n---\n"))
	raw, err := llm.CompleteJSON(ctx, system, user)
	if err != nil {
		return PlanAction{}, err
	}
	return parsePlanAction(raw)
}

func synthesizeFindings(ctx context.Context, llm LLM, target string, obs []string, emit func(stage, msg string)) ([]Finding, error) {
	system := `You are Redprobe's finding verifier. Return ONLY valid JSON: {"findings": [finding, ...]}.
Each finding is an object whose fields are all JSON strings: title, severity, confidence, endpoint, evidence, impact, remediation.
severity must be one of the strings critical, high, medium, low, info. confidence must be one of the strings confirmed, likely. Do not use numbers, booleans or arrays for any finding field.
Drop unverified noise. Do not repeat HEADERS_TLS or SQLI findings, or sqli tool results; they are already in the report. Only include findings backed by concrete evidence in the observations. Copy the evidence text from the observations; do not paraphrase. The endpoint must be a URL the tools actually touched.`
	user := fmt.Sprintf("Target: %s\n\nAll scan observations:\n%s", target, strings.Join(obs, "\n---\n"))
	raw, err := llm.CompleteJSON(ctx, system, user)
	if err != nil {
		return nil, err
	}
	findings, skipped, err := parseFindingsJSON(raw)
	if err != nil {
		return nil, err
	}
	if emit != nil {
		for _, reason := range skipped {
			emit("report", "Skipped malformed finding: "+reason)
		}
	}
	if findings == nil {
		findings = []Finding{}
	}
	return findings, nil
}
