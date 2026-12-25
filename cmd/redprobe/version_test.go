package main

import (
	"bytes"
	"runtime/debug"
	"strings"
	"testing"
)

func TestIsVersionRequest(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"no args", nil, false},
		{"version", []string{"version"}, true},
		{"double dash", []string{"--version"}, true},
		{"single dash", []string{"-version"}, true},
		{"flags", []string{"-target", "https://example.com"}, false},
		{"version not first", []string{"-target", "version"}, false},
		{"unknown", []string{"versions"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isVersionRequest(tc.args); got != tc.want {
				t.Fatalf("isVersionRequest(%q) = %v, want %v", tc.args, got, tc.want)
			}
		})
	}
}

func TestVersionString(t *testing.T) {
	t.Parallel()
	vcs := &debug.BuildInfo{Settings: []debug.BuildSetting{
		{Key: "vcs.revision", Value: "0123456789abcdef0123"},
		{Key: "vcs.time", Value: "2026-12-22T00:00:00Z"},
	}}
	cases := []struct {
		name            string
		version, commit string
		date            string
		info            *debug.BuildInfo
		wantPrefix      string
	}{
		{"dev without build info", "dev", "", "", nil, "redprobe dev go"},
		{"release ldflags", "0.1.0", "abcdef1234567890", "2026-12-22T00:00:00Z", nil, "redprobe 0.1.0 (abcdef123456, 2026-12-22T00:00:00Z) go"},
		{"ldflags commit without date", "0.1.0", "abcdef1234567890", "", vcs, "redprobe 0.1.0 (abcdef123456) go"},
		{"fallback to vcs info", "dev", "", "", vcs, "redprobe dev (0123456789ab, 2026-12-22T00:00:00Z) go"},
		{"short commit", "0.1.0", "abc", "", nil, "redprobe 0.1.0 (abc) go"},
		{"go install module version", "dev", "", "", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.1"}}, "redprobe 0.1.1 go"},
		{"go install pseudo-version", "dev", "", "", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.2-0.20261225170000-4a1e19f53409"}}, "redprobe 0.1.2-0.20261225170000-4a1e19f53409 go"},
		{"local build reports devel", "dev", "", "", &debug.BuildInfo{Main: debug.Module{Version: "(devel)"}}, "redprobe dev go"},
		{"ldflags version wins over module version", "0.1.1", "", "", &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}, "redprobe 0.1.1 go"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := versionString(tc.version, tc.commit, tc.date, tc.info)
			if !strings.HasPrefix(got, tc.wantPrefix) {
				t.Fatalf("versionString() = %q, want prefix %q", got, tc.wantPrefix)
			}
		})
	}
}

func TestPrintVersion(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	printVersion(&buf)
	out := buf.String()
	if !strings.HasPrefix(out, "redprobe ") || !strings.HasSuffix(out, "\n") {
		t.Fatalf("printVersion() = %q", out)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("printVersion() wrote more than one line: %q", out)
	}
}
