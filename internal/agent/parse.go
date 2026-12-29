package agent

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Canonical severity and confidence values written to the JSON report.
const (
	severityCritical = "critical"
	severityHigh     = "high"
	severityMedium   = "medium"
	severityLow      = "low"
	severityInfo     = "info"

	confidenceConfirmed = "confirmed"
	confidenceLikely    = "likely"
)

// parsePlanAction decodes a planner reply, accepting common type variants
// (done as a string or 0/1, tags as an array, mixed-case tool names).
// Invalid JSON is still an error: the scan cannot choose a tool without a plan.
func parsePlanAction(raw string) (PlanAction, error) {
	extracted := extractJSON(raw)
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(extracted), &obj); err != nil {
		return PlanAction{}, fmt.Errorf("parse planner JSON: %w", err)
	}
	obj = lowerKeys(obj)

	var a PlanAction
	if rawDone, ok := obj["done"]; ok {
		done, err := decodeFlexibleBool(rawDone)
		if err != nil {
			// An unreadable done flag is treated as false so a type mismatch
			// does not abort a scan that still named a tool and target.
			a.Done = false
		} else {
			a.Done = done
		}
	}
	a.Reason = strings.TrimSpace(decodeFlexibleStringDefault(obj["reason"]))
	a.Tool = normalizeTool(decodeFlexibleStringDefault(obj["tool"]))
	a.Target = strings.TrimSpace(decodeFlexibleStringDefault(obj["target"]))
	a.Tags = decodeTags(obj["tags"])
	return a, nil
}

// parseFindingsJSON decodes a verifier reply into findings.
// The outer document must be JSON; a single malformed finding is skipped with
// a reason and does not discard the rest. Severity and confidence are mapped
// onto the engine's canonical strings so the report format stays unchanged.
func parseFindingsJSON(raw string) ([]Finding, []string, error) {
	extracted := strings.TrimSpace(extractJSON(raw))
	if extracted == "" {
		return nil, nil, fmt.Errorf("parse findings JSON: empty response")
	}

	if strings.HasPrefix(extracted, "[") {
		var items []json.RawMessage
		if err := json.Unmarshal([]byte(extracted), &items); err != nil {
			return nil, nil, fmt.Errorf("parse findings JSON: %w", err)
		}
		findings, skipped := decodeFindingList(items)
		return findings, skipped, nil
	}

	var wrap map[string]json.RawMessage
	if err := json.Unmarshal([]byte(extracted), &wrap); err != nil {
		return nil, nil, fmt.Errorf("parse findings JSON: %w", err)
	}
	wrap = lowerKeys(wrap)
	rawFindings, ok := wrap["findings"]
	if !ok || isJSONNull(rawFindings) {
		return []Finding{}, nil, nil
	}

	var items []json.RawMessage
	if err := json.Unmarshal(rawFindings, &items); err == nil {
		findings, skipped := decodeFindingList(items)
		return findings, skipped, nil
	}

	var one map[string]json.RawMessage
	if err := json.Unmarshal(rawFindings, &one); err == nil {
		f, reason := decodeFinding(0, one)
		if reason != "" {
			return []Finding{}, []string{reason}, nil
		}
		return []Finding{f}, nil, nil
	}

	return []Finding{}, []string{"findings field is not a list of objects"}, nil
}

func decodeFindingList(items []json.RawMessage) ([]Finding, []string) {
	findings := make([]Finding, 0, len(items))
	var skipped []string
	for i, item := range items {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(item, &obj); err != nil {
			skipped = append(skipped, fmt.Sprintf("finding %d: not a JSON object", i))
			continue
		}
		f, reason := decodeFinding(i, obj)
		if reason != "" {
			skipped = append(skipped, reason)
			continue
		}
		findings = append(findings, f)
	}
	return findings, skipped
}

func decodeFinding(i int, obj map[string]json.RawMessage) (Finding, string) {
	obj = lowerKeys(obj)
	prefix := fmt.Sprintf("finding %d", i)

	title, err := decodeRequiredString(obj["title"])
	if err != nil {
		return Finding{}, prefix + ": title: " + err.Error()
	}
	endpoint, err := decodeRequiredString(obj["endpoint"])
	if err != nil {
		return Finding{}, prefix + ": endpoint: " + err.Error()
	}
	evidence, err := decodeRequiredString(obj["evidence"])
	if err != nil {
		return Finding{}, prefix + ": evidence: " + err.Error()
	}

	severity, err := normalizeSeverity(obj["severity"])
	if err != nil {
		return Finding{}, prefix + ": severity: " + err.Error()
	}
	confidence, err := normalizeConfidence(obj["confidence"])
	if err != nil {
		return Finding{}, prefix + ": confidence: " + err.Error()
	}

	return Finding{
		Title:       title,
		Severity:    severity,
		Confidence:  confidence,
		Endpoint:    endpoint,
		Evidence:    evidence,
		Impact:      decodeFlexibleStringDefault(obj["impact"]),
		Remediation: decodeFlexibleStringDefault(obj["remediation"]),
	}, ""
}

func decodeRequiredString(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return "", fmt.Errorf("missing")
	}
	s, ok := decodeFlexibleString(raw)
	if !ok {
		return "", fmt.Errorf("unsupported type")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("empty")
	}
	return s, nil
}

func normalizeSeverity(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return severityInfo, nil
	}
	if n, ok := rawNumber(raw); ok {
		return severityFromNumber(n), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("unsupported type")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return severityInfo, nil
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return severityFromNumber(n), nil
	}
	return severityFromString(s), nil
}

func severityFromString(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "crit", "severe":
		return severityCritical
	case "high":
		return severityHigh
	case "medium", "med", "moderate", "warning":
		return severityMedium
	case "low", "minor":
		return severityLow
	case "info", "informational", "informative", "none", "unknown":
		return severityInfo
	default:
		return severityInfo
	}
}

// severityFromNumber maps a numeric severity onto the canonical labels.
// Values in 0–10 are treated as CVSS scores; larger values are clamped.
func severityFromNumber(n float64) string {
	switch {
	case math.IsNaN(n) || n <= 0:
		return severityInfo
	case n < 4:
		return severityLow
	case n < 7:
		return severityMedium
	case n < 9:
		return severityHigh
	default:
		return severityCritical
	}
}

func normalizeConfidence(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return confidenceLikely, nil
	}
	if b, ok := rawBool(raw); ok {
		if b {
			return confidenceConfirmed, nil
		}
		return confidenceLikely, nil
	}
	if n, ok := rawNumber(raw); ok {
		return confidenceFromNumber(n), nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("unsupported type")
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return confidenceLikely, nil
	}
	if b, ok := parseBoolString(s); ok {
		if b {
			return confidenceConfirmed, nil
		}
		return confidenceLikely, nil
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil {
		return confidenceFromNumber(n), nil
	}
	return confidenceFromString(s), nil
}

func confidenceFromString(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "confirmed", "confirm", "certain", "sure", "definite", "high":
		return confidenceConfirmed
	default:
		// likely, probable, possible, medium, low, and unknown labels all
		// become likely. The evidence check is what keeps a finding.
		return confidenceLikely
	}
}

// confidenceFromNumber maps a numeric confidence onto confirmed or likely.
// Values in [0, 1] are probabilities; values in (1, 100] are percentages.
func confidenceFromNumber(n float64) string {
	if math.IsNaN(n) {
		return confidenceLikely
	}
	if n >= 0 && n <= 1 {
		if n >= 0.8 {
			return confidenceConfirmed
		}
		return confidenceLikely
	}
	if n >= 80 {
		return confidenceConfirmed
	}
	return confidenceLikely
}

func decodeTags(raw json.RawMessage) string {
	if len(raw) == 0 || isJSONNull(raw) {
		return ""
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err == nil {
		parts := make([]string, 0, len(arr))
		for _, item := range arr {
			part, ok := decodeFlexibleString(item)
			if !ok {
				continue
			}
			part = strings.TrimSpace(part)
			if part != "" {
				parts = append(parts, part)
			}
		}
		return strings.Join(parts, ",")
	}
	if s, ok := decodeFlexibleString(raw); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func normalizeTool(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "http-probe", "http probe", "httpprobe":
		return "http_probe"
	case "headers-tls", "headers tls", "headerstls":
		return "headers_tls"
	default:
		return s
	}
}

func decodeFlexibleStringDefault(raw json.RawMessage) string {
	s, ok := decodeFlexibleString(raw)
	if !ok {
		return ""
	}
	return s
}

func decodeFlexibleString(raw json.RawMessage) (string, bool) {
	if len(raw) == 0 || isJSONNull(raw) {
		return "", true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, true
	}
	if n, ok := rawNumber(raw); ok {
		return strconv.FormatFloat(n, 'f', -1, 64), true
	}
	if b, ok := rawBool(raw); ok {
		return strconv.FormatBool(b), true
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err == nil {
		parts := make([]string, 0, len(arr))
		for _, item := range arr {
			part, ok := decodeFlexibleString(item)
			if !ok {
				return "", false
			}
			part = strings.TrimSpace(part)
			if part != "" {
				parts = append(parts, part)
			}
		}
		return strings.Join(parts, ", "), true
	}
	return "", false
}

func decodeFlexibleBool(raw json.RawMessage) (bool, error) {
	if b, ok := rawBool(raw); ok {
		return b, nil
	}
	if n, ok := rawNumber(raw); ok {
		return n != 0, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if b, ok := parseBoolString(s); ok {
			return b, nil
		}
	}
	return false, fmt.Errorf("unsupported type")
}

func rawNumber(raw json.RawMessage) (float64, bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" || s == "true" || s == "false" {
		return 0, false
	}
	if strings.HasPrefix(s, `"`) {
		return 0, false
	}
	n, err := strconv.ParseFloat(s, 64)
	return n, err == nil
}

func rawBool(raw json.RawMessage) (bool, bool) {
	switch strings.TrimSpace(string(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func parseBoolString(s string) (bool, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "y", "1":
		return true, true
	case "false", "no", "n", "0":
		return false, true
	default:
		return false, false
	}
}

func isJSONNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

func lowerKeys(in map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(in))
	for k, v := range in {
		out[strings.ToLower(k)] = v
	}
	return out
}
