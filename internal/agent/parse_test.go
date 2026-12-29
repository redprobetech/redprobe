package agent

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseFindingsNumericConfidenceAndSeverity(t *testing.T) {
	t.Parallel()
	raw := `{"findings":[{"title":"Exposed /ftp","severity":7.5,"confidence":0.95,"endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"}]}`
	got, skipped, err := parseFindingsJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(skipped) != 0 {
		t.Fatalf("skipped=%v", skipped)
	}
	if len(got) != 1 {
		t.Fatalf("got=%+v", got)
	}
	if got[0].Severity != "high" || got[0].Confidence != "confirmed" {
		t.Fatalf("normalized finding=%+v", got[0])
	}
}

func TestParseFindingsCanonicalNormalization(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		severity       string
		confidence     string
		wantSeverity   string
		wantConfidence string
	}{
		{"uppercase labels", `"HIGH"`, `"Confirmed"`, "high", "confirmed"},
		{"severity alias", `"moderate"`, `"likely"`, "medium", "likely"},
		{"info alias", `"informational"`, `"probable"`, "info", "likely"},
		{"severity string number", `"9.1"`, `"90"`, "critical", "confirmed"},
		{"low cvss", `3.1`, `0.4`, "low", "likely"},
		{"percent confidence", `"medium"`, `85`, "medium", "confirmed"},
		{"boolean confidence true", `"low"`, `true`, "low", "confirmed"},
		{"boolean confidence false", `"low"`, `false`, "low", "likely"},
		{"missing labels default", `null`, `null`, "info", "likely"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := `{"findings":[{"title":"t","severity":` + tc.severity + `,"confidence":` + tc.confidence + `,"endpoint":"https://example.com","evidence":"HTTP 200","impact":"i","remediation":"r"}]}`
			got, skipped, err := parseFindingsJSON(raw)
			if err != nil || len(skipped) != 0 || len(got) != 1 {
				t.Fatalf("got=%+v skipped=%v err=%v", got, skipped, err)
			}
			if got[0].Severity != tc.wantSeverity || got[0].Confidence != tc.wantConfidence {
				t.Fatalf("got severity=%q confidence=%q want %q %q", got[0].Severity, got[0].Confidence, tc.wantSeverity, tc.wantConfidence)
			}
		})
	}
}

func TestParseFindingsSkipsMalformedKeepsOthers(t *testing.T) {
	t.Parallel()
	raw := `{"findings":[
		{"title":"Good","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"},
		{"title":"Bad confidence","severity":"high","confidence":{"score":1},"endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"},
		"not an object",
		{"title":"Also good","severity":"LOW","confidence":80,"endpoint":"https://example.com/ftp","evidence":"Index of /ftp","impact":"i","remediation":"r"}
	]}`
	got, skipped, err := parseFindingsJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Title != "Good" || got[1].Title != "Also good" {
		t.Fatalf("got=%+v", got)
	}
	if got[1].Severity != "low" || got[1].Confidence != "confirmed" {
		t.Fatalf("second finding not normalized: %+v", got[1])
	}
	if len(skipped) != 2 {
		t.Fatalf("skipped=%v", skipped)
	}
	joined := strings.Join(skipped, "\n")
	if !strings.Contains(joined, "finding 1: confidence:") || !strings.Contains(joined, "finding 2: not a JSON object") {
		t.Fatalf("skip reasons=%v", skipped)
	}
}

func TestParseFindingsAlternateShapes(t *testing.T) {
	t.Parallel()
	one := `{"title":"Exposed /ftp","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":"HTTP 200","impact":"i","remediation":"r"}`
	tests := []struct {
		name string
		raw  string
	}{
		{"top-level array", `[` + one + `]`},
		{"single object in findings", `{"findings":` + one + `}`},
		{"capitalized keys", `{"Findings":[{"Title":"Exposed /ftp","Severity":"medium","Confidence":"confirmed","Endpoint":"https://example.com/ftp","Evidence":"HTTP 200","Impact":"i","Remediation":"r"}]}`},
		{"fenced", "```json\n{\"findings\":[" + one + "]}\n```"},
		{"evidence as string array", `{"findings":[{"title":"Exposed /ftp","severity":"medium","confidence":"confirmed","endpoint":"https://example.com/ftp","evidence":["HTTP 200"],"impact":"i","remediation":"r"}]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, skipped, err := parseFindingsJSON(tc.raw)
			if err != nil || len(skipped) != 0 || len(got) != 1 {
				t.Fatalf("got=%+v skipped=%v err=%v", got, skipped, err)
			}
			if got[0].Title != "Exposed /ftp" || got[0].Evidence != "HTTP 200" {
				t.Fatalf("finding=%+v", got[0])
			}
		})
	}
}

func TestParseFindingsInvalidDocumentStillErrors(t *testing.T) {
	t.Parallel()
	if _, _, err := parseFindingsJSON("{nope"); err == nil || !strings.Contains(err.Error(), "parse findings JSON") {
		t.Fatalf("err=%v", err)
	}
}

func TestParseFindingsUnusableFindingsFieldYieldsEmpty(t *testing.T) {
	t.Parallel()
	got, skipped, err := parseFindingsJSON(`{"findings":"nope"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || len(got) != 0 {
		t.Fatalf("got=%#v", got)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "findings field") {
		t.Fatalf("skipped=%v", skipped)
	}
}

func TestParsePlanActionVariants(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		raw  string
		want PlanAction
	}{
		{"plain", `{"done":false,"reason":"r","tool":"nuclei","target":"https://example.com","tags":"exposure"}`,
			PlanAction{Reason: "r", Tool: "nuclei", Target: "https://example.com", Tags: "exposure"}},
		{"done string true", `{"done":"TRUE","reason":"enough"}`, PlanAction{Done: true, Reason: "enough"}},
		{"done string false", `{"done":"false","tool":"dalfox","target":"https://example.com"}`,
			PlanAction{Tool: "dalfox", Target: "https://example.com"}},
		{"done number", `{"done":1,"reason":"enough"}`, PlanAction{Done: true, Reason: "enough"}},
		{"tags array", `{"tool":"nuclei","target":"https://example.com","tags":["exposure","tech"]}`,
			PlanAction{Tool: "nuclei", Target: "https://example.com", Tags: "exposure,tech"}},
		{"hyphenated tool", `{"tool":"http-probe","target":"https://example.com"}`,
			PlanAction{Tool: "http_probe", Target: "https://example.com"}},
		{"unknown tool keeps original spelling", `{"tool":"rm -rf","target":"https://example.com"}`,
			PlanAction{Tool: "rm -rf", Target: "https://example.com"}},
		{"unreadable done defaults false", `{"done":{"x":1},"tool":"nuclei","target":"https://example.com"}`,
			PlanAction{Tool: "nuclei", Target: "https://example.com"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parsePlanAction(tc.raw)
			if err != nil || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %+v err=%v want %+v", got, err, tc.want)
			}
		})
	}
}

func TestParsePlanActionInvalidJSON(t *testing.T) {
	t.Parallel()
	if _, err := parsePlanAction("I cannot help"); err == nil || !strings.Contains(err.Error(), "parse planner JSON") {
		t.Fatalf("err=%v", err)
	}
}

func TestSeverityAndConfidenceHelpers(t *testing.T) {
	t.Parallel()
	if severityFromNumber(0) != "info" || severityFromNumber(3.9) != "low" || severityFromNumber(4) != "medium" ||
		severityFromNumber(7) != "high" || severityFromNumber(9) != "critical" {
		t.Fatal("cvss bands")
	}
	if confidenceFromNumber(0.8) != "confirmed" || confidenceFromNumber(0.79) != "likely" ||
		confidenceFromNumber(80) != "confirmed" || confidenceFromNumber(79) != "likely" {
		t.Fatal("confidence bands")
	}
}
