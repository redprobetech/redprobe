package scanner

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// CommandRunner executes an external command and returns its stdout.
// A non-nil error with non-empty stdout means "partial output" and is tolerated by callers.
type CommandRunner interface {
	Run(ctx context.Context, stdin, name string, args ...string) (stdout string, err error)
}

// ExecRunner is the real CommandRunner backed by os/exec (no shell involved).
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, stdin, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	if err != nil {
		err = fmt.Errorf("%s: %w (%s)", name, err, truncate(strings.TrimSpace(stderr.String()), 300))
	}
	return out.String(), err
}

// Tools wraps the ProjectDiscovery / dalfox binaries.
type Tools struct {
	Runner CommandRunner
	// NucleiSeverity is passed to nuclei -severity. Defaults to "medium,high,critical".
	NucleiSeverity string
}

// New returns Tools that execute the real binaries.
func New() *Tools { return &Tools{Runner: ExecRunner{}} }

func (t *Tools) run(ctx context.Context, timeout time.Duration, stdin, name string, args ...string) (string, error) {
	r := t.Runner
	if r == nil {
		r = ExecRunner{}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := r.Run(cctx, stdin, name, args...)
	if err != nil && strings.TrimSpace(out) == "" {
		return "", err
	}
	return out, nil // tools often exit non-zero but still print useful output
}

func (t *Tools) Subfinder(ctx context.Context, domain string) ([]string, error) {
	out, err := t.run(ctx, 45*time.Second, "", "subfinder", "-d", domain, "-silent")
	if err != nil {
		return []string{domain}, err // fall back to root domain; caller may log err
	}
	lines := splitLines(out)
	if len(lines) == 0 {
		return []string{domain}, nil
	}
	return lines, nil
}

func (t *Tools) Httpx(ctx context.Context, targets []string) (string, error) {
	out, err := t.run(ctx, 60*time.Second, strings.Join(targets, "\n"),
		"httpx", "-silent", "-json", "-tech-detect", "-status-code", "-title", "-rl", "50")
	if err != nil {
		return "", err
	}
	return truncate(out, 6000), nil
}

func (t *Tools) Katana(ctx context.Context, targetURL string) (string, error) {
	out, err := t.run(ctx, 60*time.Second, "", "katana", "-u", targetURL, "-silent", "-d", "2", "-rl", "50", "-jc")
	if err != nil {
		return "", err
	}
	lines := splitLines(out)
	if len(lines) > 50 {
		lines = lines[:50]
	}
	return strings.Join(lines, "\n"), nil
}

func (t *Tools) Nuclei(ctx context.Context, targetURL, tags string) (string, error) {
	sev := t.NucleiSeverity
	if sev == "" {
		sev = "medium,high,critical"
	}
	args := []string{
		"-u", targetURL, "-silent", "-jsonl", "-duc",
		"-severity", sev,
		"-etags", "dos,fuzz,intrusive",
		"-rl", "50", "-timeout", "10",
	}
	if tags = strings.TrimSpace(tags); tags != "" {
		args = append(args, "-tags", tags)
	}
	out, err := t.run(ctx, 90*time.Second, "", "nuclei", args...)
	if err != nil {
		return "", err
	}
	return truncate(out, 6000), nil
}

func (t *Tools) Dalfox(ctx context.Context, targetURL string) (string, error) {
	out, err := t.run(ctx, 60*time.Second, "", "dalfox", "url", targetURL, "--silence", "--no-spinner", "--skip-bav", "--format", "json", "--worker", "10")
	if err != nil {
		return "", err
	}
	// With no findings dalfox prints an empty "[{}]" array; treat that as no output.
	if strings.Join(strings.Fields(out), "") == "[{}]" {
		return "", nil
	}
	return truncate(out, 4000), nil
}

func splitLines(s string) []string {
	var res []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			res = append(res, l)
		}
	}
	return res
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n...[truncated]"
}
