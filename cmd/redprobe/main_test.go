package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestParseFlags(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		args    []string
		want    int
		wantErr string
	}{
		{"default", []string{"-target", "https://example.com"}, 3, ""},
		{"custom", []string{"--sqli-max-urls", "10"}, 10, ""},
		{"single dash", []string{"-sqli-max-urls=5"}, 5, ""},
		{"zero disables", []string{"--sqli-max-urls", "0"}, 0, ""},
		{"negative", []string{"--sqli-max-urls", "-1"}, 0, "must be 0 or greater"},
		{"not a number", []string{"--sqli-max-urls", "many"}, 0, "invalid value"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var stderr bytes.Buffer
			o, err := parseFlags(tc.args, &stderr)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err=%v want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("err=%v", err)
			}
			if o.sqliMaxURLs != tc.want {
				t.Fatalf("sqliMaxURLs=%d want %d", o.sqliMaxURLs, tc.want)
			}
		})
	}
}

func TestParseFlagsKeepsOtherDefaults(t *testing.T) {
	t.Parallel()
	o, err := parseFlags(nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if o.maxSteps != 6 || o.severity != "medium,high,critical" || o.outFile != "report.json" || o.target != "" || o.skipVerify || o.allowLocal {
		t.Fatalf("defaults=%+v", o)
	}
}
