package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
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

	target := flag.String("target", "", "Target URL (e.g. https://example.com)")
	token := flag.String("token", "", "Ownership verification token")
	skipVerify := flag.Bool("skip-verify", false, "Skip DNS/file check (local benchmarks only)")
	allowLocal := flag.Bool("allow-local", false, "Allow localhost/private IPs (local benchmarks only)")
	severity := flag.String("severity", "medium,high,critical", "nuclei severities (e.g. low,medium,high,critical)")
	maxSteps := flag.Int("max-steps", 6, "max LLM planner steps")
	outFile := flag.String("out", "report.json", "Output report path")
	flag.Parse()

	if *target == "" {
		fmt.Fprintln(os.Stderr, "usage: redprobe -target https://example.com -token <token>")
		os.Exit(1)
	}
	u, err := url.Parse(*target)
	if err != nil || u.Hostname() == "" {
		fmt.Fprintf(os.Stderr, "invalid target URL: %s\n", *target)
		os.Exit(1)
	}

	// Environment is read here only; the agent receives plain config.
	llmCfg := agent.LLMConfig{
		APIKey:  os.Getenv("LLM_API_KEY"),
		BaseURL: os.Getenv("LLM_BASE_URL"),
		Model:   os.Getenv("LLM_MODEL"),
	}
	if llmCfg.APIKey == "" && llmCfg.BaseURL == "" {
		fmt.Fprintln(os.Stderr, "LLM_API_KEY is not set (or set LLM_BASE_URL for a local OpenAI-compatible server)")
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	tools := scanner.New()
	tools.NucleiSeverity = *severity
	findings, err := agent.Run(ctx, agent.Config{
		Target:      *target,
		RootDomain:  u.Hostname(),
		VerifyToken: *token,
		SkipVerify:  *skipVerify,
		AllowLocal:  *allowLocal,
		MaxSteps:    *maxSteps,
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
	if err := os.WriteFile(*outFile, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write report failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Done. %d confirmed findings saved to %s\n", len(findings), *outFile)
}
