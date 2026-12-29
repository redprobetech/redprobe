package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

func titles(fs []Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Title)
	}
	sort.Strings(out)
	return out
}

func sorted(s ...string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

func TestCheckHeaders(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		https bool
		set   map[string]string // overrides on top of secureHeaders(); "" deletes
		want  []string
	}{
		{"all secure", true, nil, nil},
		{"missing HSTS", true, map[string]string{"Strict-Transport-Security": ""}, []string{"Missing Strict-Transport-Security header"}},
		{"HSTS ignored on http", false, map[string]string{"Strict-Transport-Security": ""}, nil},
		{"short HSTS max-age", true, map[string]string{"Strict-Transport-Security": "max-age=300"}, []string{"Weak Strict-Transport-Security max-age"}},
		{"invalid HSTS max-age", true, map[string]string{"Strict-Transport-Security": "max-age=abc"}, []string{"Weak Strict-Transport-Security max-age"}},
		{"HSTS at threshold", true, map[string]string{"Strict-Transport-Security": "includeSubDomains; Max-Age=\"15552000\""}, nil},
		{"missing CSP with XFO", true, map[string]string{"Content-Security-Policy": ""}, []string{"Missing Content-Security-Policy header"}},
		{"CSP unsafe-inline in script-src", true, map[string]string{"Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'"}, []string{"Content-Security-Policy allows 'unsafe-inline'"}},
		{"CSP unsafe-eval via default-src", true, map[string]string{"Content-Security-Policy": "default-src 'self' 'unsafe-eval' 'unsafe-inline'"}, []string{"Content-Security-Policy allows 'unsafe-inline' and 'unsafe-eval'"}},
		{"CSP style-src unsafe-inline is fine", true, map[string]string{"Content-Security-Policy": "default-src 'self'; style-src 'unsafe-inline'"}, nil},
		{"CSP script-src overrides default-src", true, map[string]string{"Content-Security-Policy": "default-src 'unsafe-inline'; script-src 'self'"}, nil},
		{"X-Content-Type-Options missing", true, map[string]string{"X-Content-Type-Options": ""}, []string{"Missing X-Content-Type-Options: nosniff"}},
		{"X-Content-Type-Options wrong", true, map[string]string{"X-Content-Type-Options": "sniff"}, []string{"Missing X-Content-Type-Options: nosniff"}},
		{"X-Content-Type-Options case-insensitive", true, map[string]string{"X-Content-Type-Options": " NoSniff "}, nil},
		{"no XFO but CSP frame-ancestors", true, map[string]string{"X-Frame-Options": ""}, nil},
		{"XFO but no frame-ancestors", true, map[string]string{"Content-Security-Policy": "default-src 'self'"}, nil},
		{"no clickjacking protection", true, map[string]string{"X-Frame-Options": "", "Content-Security-Policy": "default-src 'self'"}, []string{"Missing clickjacking protection"}},
		{"missing Referrer-Policy", true, map[string]string{"Referrer-Policy": ""}, []string{"Missing Referrer-Policy header"}},
		{"Server version disclosed", true, map[string]string{"Server": "nginx/1.25.3"}, []string{"Server header discloses software version"}},
		{"Server without version", true, map[string]string{"Server": "cloudflare"}, nil},
		{"X-Powered-By version disclosed", true, map[string]string{"X-Powered-By": "PHP/8.1.2"}, []string{"X-Powered-By header discloses software version"}},
		{"nothing set", true, map[string]string{
			"Strict-Transport-Security": "", "Content-Security-Policy": "", "X-Content-Type-Options": "", "X-Frame-Options": "", "Referrer-Policy": "",
		}, []string{
			"Missing Strict-Transport-Security header", "Missing Content-Security-Policy header", "Missing X-Content-Type-Options: nosniff",
			"Missing clickjacking protection", "Missing Referrer-Policy header",
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			h := http.Header{}
			for k, v := range secureHeaders() {
				h.Set(k, v)
			}
			for k, v := range tc.set {
				if v == "" {
					h.Del(k)
				} else {
					h.Set(k, v)
				}
			}
			got := checkHeaders("https://example.com/", tc.https, h)
			if want := sorted(tc.want...); !reflect.DeepEqual(titles(got), want) {
				t.Fatalf("titles=%v want %v", titles(got), want)
			}
			for _, f := range got {
				if f.Endpoint != "https://example.com/" || f.Evidence == "" || f.Impact == "" || f.Remediation == "" || f.Confidence != "confirmed" {
					t.Errorf("incomplete finding: %+v", f)
				}
				if f.Severity != "low" && f.Severity != "info" {
					t.Errorf("header findings must be low/info: %+v", f)
				}
			}
		})
	}
}

func TestCheckHeadersEvidenceQuotesValue(t *testing.T) {
	t.Parallel()
	h := http.Header{}
	h.Set("Server", "Apache/2.4.1")
	got := checkHeaders("https://example.com/", false, h)
	for _, f := range got {
		if f.Title == "Server header discloses software version" {
			if f.Evidence != "Server: Apache/2.4.1" || f.Severity != "info" {
				t.Fatalf("finding=%+v", f)
			}
			return
		}
	}
	t.Fatalf("missing server finding in %v", titles(got))
}

// --- TLS ---

type certSpec struct {
	cn        string
	dns       []string
	notBefore time.Time
	notAfter  time.Time
	isCA      bool
}

func mkCert(t *testing.T, spec certSpec, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: spec.cn},
		DNSNames:              spec.dns,
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		IsCA:                  spec.isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func TestCheckTLS(t *testing.T) {
	t.Parallel()
	day := 24 * time.Hour
	year := 365 * day
	ca, caKey := mkCert(t, certSpec{cn: "Test Root", notBefore: testNow.Add(-year), notAfter: testNow.Add(10 * year), isCA: true}, nil, nil)
	otherCA, otherKey := mkCert(t, certSpec{cn: "Other Root", notBefore: testNow.Add(-year), notAfter: testNow.Add(10 * year), isCA: true}, nil, nil)
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	leaf := func(dns string, nb, na time.Time) *x509.Certificate {
		c, _ := mkCert(t, certSpec{cn: dns, dns: []string{dns}, notBefore: nb, notAfter: na}, ca, caKey)
		return c
	}
	good := leaf("example.com", testNow.Add(-30*day), testNow.Add(90*day))
	expired := leaf("example.com", testNow.Add(-90*day), testNow.Add(-day))
	soon := leaf("example.com", testNow.Add(-80*day), testNow.Add(10*day))
	month := leaf("example.com", testNow.Add(-60*day), testNow.Add(30*day))
	wrongHost := leaf("other.org", testNow.Add(-day), testNow.Add(90*day))
	wildcard := leaf("*.example.com", testNow.Add(-day), testNow.Add(90*day))
	selfSigned, _ := mkCert(t, certSpec{cn: "example.com", dns: []string{"example.com"}, notBefore: testNow.Add(-day), notAfter: testNow.Add(90 * day)}, nil, nil)
	selfExpired, _ := mkCert(t, certSpec{cn: "example.com", dns: []string{"example.com"}, notBefore: testNow.Add(-year), notAfter: testNow.Add(-day)}, nil, nil)
	untrusted, _ := mkCert(t, certSpec{cn: "example.com", dns: []string{"example.com"}, notBefore: testNow.Add(-day), notAfter: testNow.Add(90 * day)}, otherCA, otherKey)

	tests := []struct {
		name    string
		host    string
		version uint16
		certs   []*x509.Certificate
		want    []string
	}{
		{"valid TLS 1.3", "example.com", tls.VersionTLS13, []*x509.Certificate{good}, nil},
		{"valid TLS 1.2", "example.com", tls.VersionTLS12, []*x509.Certificate{good}, nil},
		{"TLS 1.1", "example.com", tls.VersionTLS11, []*x509.Certificate{good}, []string{"Outdated TLS version negotiated"}},
		{"TLS 1.0 without certs", "example.com", tls.VersionTLS10, nil, []string{"Outdated TLS version negotiated"}},
		{"expired", "example.com", tls.VersionTLS13, []*x509.Certificate{expired}, []string{"TLS certificate expired"}},
		{"expires in 10 days", "example.com", tls.VersionTLS13, []*x509.Certificate{soon}, []string{"TLS certificate expires within 14 days"}},
		{"expires in 30 days", "example.com", tls.VersionTLS13, []*x509.Certificate{month}, nil},
		{"hostname mismatch", "example.com", tls.VersionTLS13, []*x509.Certificate{wrongHost}, []string{"TLS certificate hostname mismatch"}},
		{"wildcard matches subdomain", "app.example.com", tls.VersionTLS13, []*x509.Certificate{wildcard}, nil},
		{"self-signed", "example.com", tls.VersionTLS13, []*x509.Certificate{selfSigned}, []string{"Self-signed TLS certificate"}},
		{"self-signed and expired", "example.com", tls.VersionTLS13, []*x509.Certificate{selfExpired}, []string{"Self-signed TLS certificate", "TLS certificate expired"}},
		{"untrusted CA", "example.com", tls.VersionTLS13, []*x509.Certificate{untrusted}, []string{"Untrusted TLS certificate chain"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cs := tls.ConnectionState{Version: tc.version, PeerCertificates: tc.certs}
			got := checkTLS("https://"+tc.host, tc.host, cs, roots, testNow)
			if want := sorted(tc.want...); !reflect.DeepEqual(titles(got), want) {
				t.Fatalf("titles=%v want %v (%+v)", titles(got), want, got)
			}
			for _, f := range got {
				if f.Evidence == "" || f.Impact == "" || f.Remediation == "" {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
		})
	}

	t.Run("evidence carries version and dates", func(t *testing.T) {
		t.Parallel()
		got := checkTLS("https://example.com", "example.com", tls.ConnectionState{Version: tls.VersionTLS10, PeerCertificates: []*x509.Certificate{expired}}, roots, testNow)
		joined := ""
		for _, f := range got {
			joined += f.Severity + " " + f.Evidence + "\n"
		}
		for _, s := range []string{"medium Server negotiated TLS 1.0", "medium NotBefore=", expired.NotAfter.UTC().Format(time.RFC3339), "checked at 2027-01-01T00:00:00Z"} {
			if !strings.Contains(joined, s) {
				t.Errorf("evidence missing %q:\n%s", s, joined)
			}
		}
	})
}

// --- headersTLSCheck ---

func TestHeadersTLSCheck(t *testing.T) {
	t.Parallel()
	okDoer := func(hdr map[string]string) doerFunc {
		return func(r *http.Request) (*http.Response, error) {
			if r.Method != http.MethodGet || r.Header.Get("User-Agent") == "" {
				t.Errorf("unexpected request %s %v", r.Method, r.Header)
			}
			return resp(200, "ok", hdr), nil
		}
	}
	tests := []struct {
		name       string
		target     string
		doer       HTTPDoer
		prober     *mockTLS
		wantErr    bool
		wantTitles []string
		wantAddrs  []string
		wantInSum  string
	}{
		{"https secure", "https://example.com", okDoer(secureHeaders()), &mockTLS{state: tls.ConnectionState{Version: tls.VersionTLS13}},
			false, nil, []string{"example.com:443 sni=example.com"}, "0 finding(s)"},
		{"custom port and old TLS", "https://app.example.com:8443/x", okDoer(secureHeaders()), &mockTLS{state: tls.ConnectionState{Version: tls.VersionTLS11}},
			false, []string{"Outdated TLS version negotiated"}, []string{"app.example.com:8443 sni=app.example.com"}, "[medium] Outdated TLS version negotiated"},
		{"http skips TLS and HSTS", "http://example.com", okDoer(map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}), &mockTLS{},
			false, []string{"Missing Content-Security-Policy header"}, nil, "1 finding(s)"},
		{"handshake failure is a note, not a finding", "https://example.com", okDoer(secureHeaders()), &mockTLS{err: errors.New("connection refused")},
			false, nil, []string{"example.com:443 sni=example.com"}, "NOTE: TLS handshake failed: connection refused"},
		{"HTTP error", "https://example.com", doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("timeout") }), &mockTLS{},
			true, nil, nil, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, sum, err := headersTLSCheck(context.Background(), tc.doer, tc.prober, testNow, tc.target)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, tc.wantErr)
			}
			if !reflect.DeepEqual(titles(got), sorted(tc.wantTitles...)) {
				t.Fatalf("titles=%v want %v", titles(got), tc.wantTitles)
			}
			if calls := tc.prober.calls(); len(calls) != len(tc.wantAddrs) || (len(calls) > 0 && !reflect.DeepEqual(calls, tc.wantAddrs)) {
				t.Fatalf("handshakes=%v want %v", calls, tc.wantAddrs)
			}
			if !strings.Contains(sum, tc.wantInSum) {
				t.Fatalf("summary %q missing %q", sum, tc.wantInSum)
			}
		})
	}
}

func TestHeadersTLSCheckUsesFinalURLForHeaders(t *testing.T) {
	t.Parallel()
	// Redirected to http: HSTS is not expected on the final response.
	final, _ := url.Parse("http://www.example.com/home")
	d := doerFunc(func(r *http.Request) (*http.Response, error) {
		h := secureHeaders()
		delete(h, "Strict-Transport-Security")
		rs := resp(200, "", h)
		rs.Request = &http.Request{URL: final}
		return rs, nil
	})
	got, _, err := headersTLSCheck(context.Background(), d, &mockTLS{state: tls.ConnectionState{Version: tls.VersionTLS13}}, testNow, "https://example.com")
	if err != nil || len(got) != 0 {
		t.Fatalf("got=%v err=%v", titles(got), err)
	}
}

// --- agent wiring ---

func TestRunHeadersTLSDefaultAndPlanner(t *testing.T) {
	t.Parallel()
	llm := &mockLLM{responses: []string{
		`{"tool":"headers_tls","target":"https://evil.internal","reason":"scope test"}`,
		`{"tool":"headers_tls","target":"https://app.example.com","reason":"subdomain"}`,
		`{"tool":"headers_tls","target":"https://example.com","reason":"repeat"}`,
		`{"done":true}`,
		findingsJSON,
	}}
	prober := &mockTLS{state: tls.ConnectionState{Version: tls.VersionTLS11}}
	cfg := baseCfg(&events{}, llm, &mockVerifier{denyHosts: []string{"evil.internal"}}, &mockScanner{})
	cfg.TLS = prober
	cfg.HTTP = doerFunc(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Host, "evil") {
			t.Errorf("out-of-scope target was requested: %s", r.URL)
		}
		h := secureHeaders()
		h["Server"] = "nginx/1.25.3"
		return resp(200, "", h), nil
	})

	got, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	wantAddrs := []string{"example.com:443 sni=example.com", "app.example.com:443 sni=app.example.com", "example.com:443 sni=example.com"}
	if !reflect.DeepEqual(prober.calls(), wantAddrs) {
		t.Fatalf("handshakes=%v want %v (out-of-scope must be skipped)", prober.calls(), wantAddrs)
	}
	// The LLM finding quotes evidence and a URL that no tool returned, so it is dropped.
	// Remaining: 2 passive findings per host (example.com, app.example.com); repeats are deduplicated.
	if len(got) != 4 {
		t.Fatalf("findings=%v", titles(got))
	}
	for _, f := range got {
		if f.Title == "Exposed /ftp" {
			t.Fatalf("unverified LLM finding was kept: %+v", f)
		}
	}
	first := llm.users[0]
	if !strings.Contains(first, "HEADERS_TLS https://example.com:") || !strings.Contains(first, "[medium] Outdated TLS version negotiated: Server negotiated TLS 1.1") {
		t.Fatalf("planner should see the default headers_tls result:\n%s", first)
	}
	if !strings.Contains(llm.users[4], "blocked (scope)") {
		t.Fatalf("out-of-scope headers_tls step should be blocked:\n%s", llm.users[4])
	}
}

func TestRunHeadersTLSFailureIsObserved(t *testing.T) {
	t.Parallel()
	ev := &events{}
	llm := &mockLLM{responses: []string{`{"done":true}`, `{"findings":[]}`}}
	cfg := baseCfg(ev, llm, &mockVerifier{}, &mockScanner{})
	cfg.HTTP = doerFunc(func(*http.Request) (*http.Response, error) { return nil, errors.New("dial timeout") })
	got, err := Run(context.Background(), cfg)
	if err != nil || len(got) != 0 {
		t.Fatalf("got=%v err=%v", got, err)
	}
	if !strings.Contains(ev.joined(), "headers_tls failed: dial timeout") || !strings.Contains(llm.users[0], "ERROR: dial timeout") {
		t.Fatalf("failure should be emitted and observed:\n%s", ev.joined())
	}
}
