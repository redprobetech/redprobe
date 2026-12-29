// Command fakellm is a tiny OpenAI-compatible /chat/completions server used to
// exercise Redprobe end-to-end without a real LLM key (benchmarks / demos only).
//
//	go run ./benchmarks/fakellm -addr 127.0.0.1:8099 -target http://localhost:3000
//	LLM_BASE_URL=http://127.0.0.1:8099/v1 LLM_API_KEY=x redprobe -target ... -skip-verify -allow-local
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8099", "listen address")
	target := flag.String("target", "http://localhost:3000", "scan target the scripted plan should probe")
	flag.Parse()

	plan := []map[string]any{
		{"done": false, "reason": "template scan for exposed files/panels", "tool": "nuclei", "target": *target, "tags": "exposure,misconfig,tech"},
		{"done": false, "reason": "inspect headers", "tool": "http_probe", "target": *target + "/"},
		{"done": false, "reason": "check exposed ftp directory", "tool": "http_probe", "target": *target + "/ftp"},
		{"done": true, "reason": "no further high-signal checks"},
	}
	var step atomic.Int32

	http.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct{ Role, Content string } `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) < 2 {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		var content string
		if strings.Contains(req.Messages[0].Content, "finding verifier") {
			user := req.Messages[1].Content
			// Quote a snippet that the HTTP probe actually returned so the
			// evidence check can confirm it. A paraphrase would be dropped.
			ev := "HTTP 200"
			if !strings.Contains(user, "HTTP 200") {
				ev = "see observations"
			}
			b, _ := json.Marshal(map[string]any{"findings": []map[string]string{{
				"title": "Directory listing exposed at /ftp", "severity": "medium", "confidence": "confirmed",
				"endpoint": *target + "/ftp", "evidence": ev,
				"impact":      "Internal files are downloadable without authentication.",
				"remediation": "Disable directory listing and remove sensitive files from the web root.",
			}}})
			// Wrapped in a code fence on purpose: real models do this.
			content = "```json\n" + string(b) + "\n```"
		} else {
			i := int(step.Add(1)) - 1
			if i >= len(plan) {
				i = len(plan) - 1
			}
			b, _ := json.Marshal(plan[i])
			content = string(b)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []map[string]any{{"message": map[string]string{"content": content}}}})
	})
	fmt.Println("fakellm listening on", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil))
}
