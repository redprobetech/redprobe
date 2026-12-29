package agent

import (
	"net/url"
	"strings"
)

// minEvidenceLen is the shortest evidence string that can confirm a finding.
// Shorter snippets (for example "ok") match too easily to count as proof.
const minEvidenceLen = 8

// toolResult is the raw output of one tool invocation, kept for the evidence check.
// Observations shown to the LLM may be clipped; this record is not.
type toolResult struct {
	target string
	output string
	// endpoints are additional URLs this invocation is known to have covered,
	// such as a headers_tls finding URL after a redirect.
	endpoints []string
}

// confirmFindings keeps findings whose evidence the tools actually returned,
// then deduplicates by endpoint and title. dropped is the number of findings
// that failed the evidence check (duplicates are not counted as dropped).
//
// Matching rule: after trimming, lowercasing and collapsing whitespace, the
// finding's evidence must be at least minEvidenceLen characters and must appear
// as a substring of one tool result. That same result must also cover the
// finding's endpoint: the tool was invoked on that URL (same host and path),
// the URL is listed on the result, or the host and path appear in the target
// or the raw output. The LLM cannot introduce a finding the tools did not produce.
func confirmFindings(findings []Finding, results []toolResult) (kept []Finding, dropped int) {
	kept = make([]Finding, 0, len(findings))
	seen := map[string]bool{}
	for _, f := range findings {
		if !findingVerified(f, results) {
			dropped++
			continue
		}
		key := f.Endpoint + "|" + f.Title
		if seen[key] {
			continue
		}
		seen[key] = true
		kept = append(kept, f)
	}
	return kept, dropped
}

func findingVerified(f Finding, results []toolResult) bool {
	ev := normalizeEvidence(f.Evidence)
	if len(ev) < minEvidenceLen || strings.TrimSpace(f.Endpoint) == "" {
		return false
	}
	for _, r := range results {
		if resultCovers(f.Endpoint, r) && strings.Contains(normalizeEvidence(r.output), ev) {
			return true
		}
	}
	return false
}

func normalizeEvidence(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func resultCovers(endpoint string, r toolResult) bool {
	if endpoint == "" {
		return false
	}
	if sameEndpoint(endpoint, r.target) || containsFold(r.target, endpoint) || containsFold(r.output, endpoint) {
		return true
	}
	for _, extra := range r.endpoints {
		if sameEndpoint(endpoint, extra) || containsFold(extra, endpoint) {
			return true
		}
	}
	epHost, epPath, epOK := splitURL(endpoint)
	if !epOK {
		return containsFold(r.output, endpoint) || containsFold(r.target, endpoint)
	}
	tHost, tPath, tOK := splitURL(r.target)
	if tOK && epHost == tHost && epPath == tPath {
		return true
	}
	// The host must appear in this result, and a non-root path must appear too.
	// That lets a nuclei hit on https://host/ftp confirm a finding for that URL
	// when the scan was invoked on https://host.
	if containsFold(r.output, epHost) || containsFold(r.target, epHost) {
		if epPath == "/" || containsFold(r.output, epPath) || containsFold(r.target, epPath) {
			return true
		}
	}
	return false
}

func sameEndpoint(a, b string) bool {
	ah, ap, aok := splitURL(a)
	bh, bp, bok := splitURL(b)
	return aok && bok && ah == bh && ap == bp
}

func splitURL(raw string) (host, path string, ok bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", "", false
	}
	path = u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if path != "/" {
		path = strings.TrimRight(path, "/")
	}
	return strings.ToLower(u.Hostname()), path, true
}

func containsFold(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	return strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}

func checkResult(target, summary string, found []Finding) toolResult {
	endpoints := make([]string, 0, len(found))
	for _, f := range found {
		if f.Endpoint != "" {
			endpoints = append(endpoints, f.Endpoint)
		}
	}
	return toolResult{target: target, output: summary, endpoints: endpoints}
}
