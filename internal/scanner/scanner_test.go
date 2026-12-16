package scanner

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

type call struct {
	stdin string
	name  string
	args  []string
}

// mockRunner is a hand-written CommandRunner; nothing is executed.
type mockRunner struct {
	out string
	err error
	mu  sync.Mutex
	got []call
}

func (m *mockRunner) Run(_ context.Context, stdin, name string, args ...string) (string, error) {
	m.mu.Lock()
	m.got = append(m.got, call{stdin, name, args})
	m.mu.Unlock()
	return m.out, m.err
}

func (m *mockRunner) last(t *testing.T) call {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.got) != 1 {
		t.Fatalf("expected exactly 1 command, got %d", len(m.got))
	}
	return m.got[0]
}

func TestSplitLines(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in string
		want     []string
	}{
		{"empty", "", nil},
		{"only whitespace", " \n\t\n  ", nil},
		{"trims and drops blanks", " a \n\nb\r\n\n c", []string{"a", "b", "c"}},
		{"single no newline", "x", []string{"x"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := splitLines(tc.in); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %#v want %#v", got, tc.want)
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, in string
		max      int
		want     string
	}{
		{"shorter", "abc", 5, "abc"},
		{"exact", "abcde", 5, "abcde"},
		{"longer", "abcdef", 5, "abcde\n...[truncated]"},
		{"zero", "abc", 0, "\n...[truncated]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := truncate(tc.in, tc.max); got != tc.want {
				t.Fatalf("got %q want %q", got, tc.want)
			}
		})
	}
}

func TestSubfinder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		out     string
		err     error
		want    []string
		wantErr bool
	}{
		{"results", "a.example.com\nb.example.com\n", nil, []string{"a.example.com", "b.example.com"}, false},
		{"no results falls back to root", "\n", nil, []string{"example.com"}, false},
		{"failure falls back to root and reports", "", errors.New("not installed"), []string{"example.com"}, true},
		{"partial output despite exit error", "a.example.com\n", errors.New("exit 1"), []string{"a.example.com"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &mockRunner{out: tc.out, err: tc.err}
			got, err := (&Tools{Runner: r}).Subfinder(context.Background(), "example.com")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
			if c := r.last(t); c.name != "subfinder" || !reflect.DeepEqual(c.args, []string{"-d", "example.com", "-silent"}) {
				t.Fatalf("unexpected command %+v", c)
			}
		})
	}
}

func TestHttpxPassesTargetsOnStdinAndUsesJSONFlag(t *testing.T) {
	t.Parallel()
	r := &mockRunner{out: "{\"url\":\"x\"}\n"}
	out, err := (&Tools{Runner: r}).Httpx(context.Background(), []string{"a.example.com", "b.example.com"})
	if err != nil || !strings.Contains(out, "url") {
		t.Fatalf("out=%q err=%v", out, err)
	}
	c := r.last(t)
	if c.stdin != "a.example.com\nb.example.com" {
		t.Fatalf("stdin=%q", c.stdin)
	}
	joined := strings.Join(c.args, " ")
	if !strings.Contains(joined, "-json") || strings.Contains(joined, "-jsonl") {
		t.Fatalf("httpx must use -json (no -jsonl flag exists): %s", joined)
	}
}

func TestHttpxTruncatesAndReportsErrors(t *testing.T) {
	t.Parallel()
	r := &mockRunner{out: strings.Repeat("x", 7000)}
	out, _ := (&Tools{Runner: r}).Httpx(context.Background(), []string{"a"})
	if !strings.HasSuffix(out, "...[truncated]") || len(out) > 6100 {
		t.Fatalf("not truncated: len=%d", len(out))
	}
	r2 := &mockRunner{err: errors.New("missing binary")}
	if _, err := (&Tools{Runner: r2}).Httpx(context.Background(), []string{"a"}); err == nil {
		t.Fatal("expected error when tool fails with no output")
	}
}

func TestKatanaCapsLines(t *testing.T) {
	t.Parallel()
	var sb strings.Builder
	for i := 0; i < 80; i++ {
		sb.WriteString("https://example.com/p\n")
	}
	out, err := (&Tools{Runner: &mockRunner{out: sb.String()}}).Katana(context.Background(), "https://example.com")
	if err != nil {
		t.Fatal(err)
	}
	if n := len(strings.Split(out, "\n")); n != 50 {
		t.Fatalf("lines=%d want 50", n)
	}
}

func TestNucleiArgs(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		tools    Tools
		tags     string
		wantSev  string
		wantTags string
	}{
		{"default severity, no tags", Tools{}, "", "medium,high,critical", ""},
		{"custom severity and tags", Tools{NucleiSeverity: "low,medium"}, " nextjs,exposure ", "low,medium", "nextjs,exposure"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := &mockRunner{out: "{}"}
			tc.tools.Runner = r
			if _, err := tc.tools.Nuclei(context.Background(), "https://example.com", tc.tags); err != nil {
				t.Fatal(err)
			}
			args := r.last(t).args
			get := func(flag string) string {
				for i, a := range args {
					if a == flag && i+1 < len(args) {
						return args[i+1]
					}
				}
				return ""
			}
			if get("-severity") != tc.wantSev || get("-tags") != tc.wantTags || get("-u") != "https://example.com" {
				t.Fatalf("args=%v", args)
			}
			if get("-etags") != "dos,fuzz,intrusive" {
				t.Fatalf("destructive tags must stay excluded: %v", args)
			}
		})
	}
}

func TestDalfoxArgs(t *testing.T) {
	t.Parallel()
	r := &mockRunner{out: "[]"}
	if _, err := (&Tools{Runner: r}).Dalfox(context.Background(), "https://example.com/?q=1"); err != nil {
		t.Fatal(err)
	}
	c := r.last(t)
	if c.name != "dalfox" || c.args[0] != "url" || c.args[1] != "https://example.com/?q=1" {
		t.Fatalf("unexpected %+v", c)
	}
}

func TestToolsReturnErrorWhenNoOutput(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	tl := &Tools{Runner: &mockRunner{err: boom}}
	ctx := context.Background()
	if _, err := tl.Katana(ctx, "u"); !errors.Is(err, boom) {
		t.Fatalf("katana: %v", err)
	}
	if _, err := tl.Nuclei(ctx, "u", ""); !errors.Is(err, boom) {
		t.Fatalf("nuclei: %v", err)
	}
	if _, err := tl.Dalfox(ctx, "u"); !errors.Is(err, boom) {
		t.Fatalf("dalfox: %v", err)
	}
}

func TestDalfoxEmptyResultIsNoOutput(t *testing.T) {
	t.Parallel()
	for _, in := range []string{"[\n{}]", " [ { } ] \n"} {
		out, err := (&Tools{Runner: &mockRunner{out: in}}).Dalfox(context.Background(), "https://example.com/?q=1")
		if err != nil || out != "" {
			t.Fatalf("in=%q out=%q err=%v", in, out, err)
		}
	}
}
