package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"

	"github.com/redprobetech/redprobe/internal/agent"
	"github.com/redprobetech/redprobe/internal/scanner"
)

func main() {
	if isVersionRequest(os.Args[1:]) {
		printVersion(os.Stdout)
		return
	}

	opts, err := parseFlags(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if opts.target == "" {
		fmt.Fprintln(os.Stderr, "usage: redprobe -target https://example.com -token <token>")
		os.Exit(1)
	}
	u, err := url.Parse(opts.target)
	if err != nil || u.Hostname() == "" {
		fmt.Fprintf(os.Stderr, "invalid target URL: %s\n", opts.target)
		os.Exit(1)
	}

	// Environment is read here only; the agent receives plain config.
	maxTokens, err := agent.ParseMaxTokens(os.Getenv("LLM_MAX_TOKENS"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	llmCfg := agent.LLMConfig{
		APIKey:    os.Getenv("LLM_API_KEY"),
		BaseURL:   os.Getenv("LLM_BASE_URL"),
		Model:     os.Getenv("LLM_MODEL"),
		MaxTokens: maxTokens,
	}
	if llmCfg.APIKey == "" && llmCfg.BaseURL == "" {
		fmt.Fprintln(os.Stderr, "LLM_API_KEY is not set (or set LLM_BASE_URL for a local OpenAI-compatible server)")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	tools := scanner.New()
	tools.NucleiSeverity = opts.severity
	findings, err := agent.Run(ctx, agent.Config{
		Target:      opts.target,
		RootDomain:  u.Hostname(),
		VerifyToken: opts.token,
		SkipVerify:  opts.skipVerify,
		AllowLocal:  opts.allowLocal,
		MaxSteps:    opts.maxSteps,
		SQLiMaxURLs: opts.sqliMaxURLs,
		LLM:         agent.NewOpenAIClient(llmCfg),
		Scanner:     tools,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan failed: %v\n", err)
		os.Exit(1)
	}

	data, err := json.MarshalIndent(findings, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "encode report failed: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(opts.outFile, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write report failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Done. %d confirmed findings saved to %s\n", len(findings), opts.outFile)
}

type options struct {
	target, token, severity, outFile string
	skipVerify, allowLocal           bool
	maxSteps, sqliMaxURLs            int
}

// parseFlags parses the command-line flags. Errors and usage go to stderr.
func parseFlags(args []string, stderr io.Writer) (options, error) {
	var o options
	fs := flag.NewFlagSet("redprobe", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&o.target, "target", "", "Target URL (e.g. https://example.com)")
	fs.StringVar(&o.token, "token", "", "Ownership verification token")
	fs.BoolVar(&o.skipVerify, "skip-verify", false, "Skip DNS/file check (local benchmarks only)")
	fs.BoolVar(&o.allowLocal, "allow-local", false, "Allow localhost/private IPs (local benchmarks only)")
	fs.StringVar(&o.severity, "severity", "medium,high,critical", "nuclei severities (e.g. low,medium,high,critical)")
	fs.IntVar(&o.maxSteps, "max-steps", 6, "max LLM planner steps")
	fs.IntVar(&o.sqliMaxURLs, "sqli-max-urls", agent.DefaultSQLiMaxURLs, "crawled URLs with query parameters to test for SQL injection (0 disables)")
	fs.StringVar(&o.outFile, "out", "report.json", "Output report path")
	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if o.sqliMaxURLs < 0 {
		return o, fmt.Errorf("invalid -sqli-max-urls %d: must be 0 or greater (0 disables the automatic SQL injection check)", o.sqliMaxURLs)
	}
	return o, nil
}
