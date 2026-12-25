package main

import (
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
)

// Build information. Release builds set these via -ldflags "-X main.version=...".
var (
	version = "dev"
	commit  = ""
	date    = ""
)

// isVersionRequest reports whether the CLI arguments ask for version output.
func isVersionRequest(args []string) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "version", "--version", "-version":
		return true
	}
	return false
}

// versionString returns the human-readable version line.
// When ldflags did not set a commit, it falls back to the VCS data embedded by the Go toolchain.
func versionString(version, commit, date string, info *debug.BuildInfo) string {
	if commit == "" && info != nil {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" {
				commit = s.Value
			}
			if s.Key == "vcs.time" && date == "" {
				date = s.Value
			}
		}
	}
	if len(commit) > 12 {
		commit = commit[:12]
	}
	out := "redprobe " + version
	if commit != "" {
		out += " (" + commit
		if date != "" {
			out += ", " + date
		}
		out += ")"
	}
	return out + " " + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH
}

// printVersion writes the version line to w.
func printVersion(w io.Writer) {
	info, _ := debug.ReadBuildInfo()
	_, _ = fmt.Fprintln(w, versionString(version, commit, date, info))
}
