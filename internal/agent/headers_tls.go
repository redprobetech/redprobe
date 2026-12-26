package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TLSProber performs a TLS handshake and returns the negotiated connection state.
type TLSProber interface {
	Handshake(ctx context.Context, addr, serverName string) (tls.ConnectionState, error)
}

// NetTLSProber is the real TLSProber. It does not verify the chain itself;
// checkTLS does that so the report can say why verification failed.
type NetTLSProber struct{ Timeout time.Duration }

func (p NetTLSProber) Handshake(ctx context.Context, addr, serverName string) (tls.ConnectionState, error) {
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,             // verified in checkTLS
			MinVersion:         tls.VersionTLS10, // so legacy versions can be observed and reported
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, errors.New("not a TLS connection")
	}
	return tc.ConnectionState(), nil
}

const (
	minHSTSMaxAge   = 15552000 // 180 days
	certExpiryAlert = 14 * 24 * time.Hour
)

// headersTLSCheck runs the passive headers_tls check: one GET to rawURL plus, for https,
// one TLS handshake to the same host. rawURL must already be validated by the Verifier.
// It returns evidence-backed findings and a short summary for the planner.
func headersTLSCheck(ctx context.Context, client HTTPDoer, prober TLSProber, now time.Time, rawURL string) ([]Finding, string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("User-Agent", "redprobe/0.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
	_ = resp.Body.Close()

	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL
	}
	findings := checkHeaders(final.String(), final.Scheme == "https", resp.Header)

	var notes []string
	if u.Scheme == "https" {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		cs, err := prober.Handshake(ctx, net.JoinHostPort(u.Hostname(), port), u.Hostname())
		if err != nil {
			notes = append(notes, "TLS handshake failed: "+err.Error())
		} else {
			findings = append(findings, checkTLS(rawURL, u.Hostname(), cs, nil, now)...)
		}
	}
	return findings, summarize(findings, notes), nil
}

func summarize(findings []Finding, notes []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d finding(s), already added to the report (do not repeat them):\n", len(findings))
	for _, f := range findings {
		fmt.Fprintf(&b, "- [%s] %s: %s\n", f.Severity, f.Title, f.Evidence)
	}
	for _, n := range notes {
		fmt.Fprintf(&b, "NOTE: %s\n", n)
	}
	return b.String()
}

func newFinding(endpoint, severity, title, evidence, impact, remediation string) Finding {
	return Finding{Title: title, Severity: severity, Confidence: "confirmed", Endpoint: endpoint,
		Evidence: evidence, Impact: impact, Remediation: remediation}
}

// checkHeaders reports missing or weak security headers in a single response.
func checkHeaders(endpoint string, https bool, h http.Header) []Finding {
	var out []Finding
	add := func(sev, title, ev, impact, fix string) {
		out = append(out, newFinding(endpoint, sev, title, ev, impact, fix))
	}

	if https {
		hsts := h.Get("Strict-Transport-Security")
		if hsts == "" {
			add("low", "Missing Strict-Transport-Security header",
				"Strict-Transport-Security header is absent",
				"Browsers may connect over plain HTTP first, allowing SSL-stripping attacks on the first request.",
				"Send Strict-Transport-Security: max-age=31536000; includeSubDomains")
		} else if age, ok := hstsMaxAge(hsts); !ok || age < minHSTSMaxAge {
			add("low", "Weak Strict-Transport-Security max-age",
				"Strict-Transport-Security: "+hsts,
				"A short or invalid max-age lets the HSTS policy expire quickly, reopening the SSL-stripping window.",
				"Set max-age to at least 15552000 (180 days); 31536000 is recommended.")
		}
	}

	csp := h.Get("Content-Security-Policy")
	if csp == "" {
		add("low", "Missing Content-Security-Policy header",
			"Content-Security-Policy header is absent",
			"Without a CSP, any injected script runs with full page privileges, making XSS easier to exploit.",
			"Define a Content-Security-Policy that restricts script sources (e.g. default-src 'self').")
	} else if bad := unsafeScriptSources(csp); len(bad) > 0 {
		add("low", "Content-Security-Policy allows "+strings.Join(bad, " and "),
			"Content-Security-Policy: "+csp,
			"Allowing "+strings.Join(bad, "/")+" for scripts largely removes CSP's protection against XSS.",
			"Remove 'unsafe-inline' and 'unsafe-eval' from script-src/default-src; use nonces or hashes.")
	}

	if xcto := strings.TrimSpace(h.Get("X-Content-Type-Options")); !strings.EqualFold(xcto, "nosniff") {
		ev := "X-Content-Type-Options header is absent"
		if xcto != "" {
			ev = "X-Content-Type-Options: " + xcto
		}
		add("low", "Missing X-Content-Type-Options: nosniff", ev,
			"Browsers may MIME-sniff responses and execute content as script or HTML.",
			"Send X-Content-Type-Options: nosniff")
	}

	if h.Get("X-Frame-Options") == "" && !cspHasDirective(csp, "frame-ancestors") {
		add("low", "Missing clickjacking protection",
			"No X-Frame-Options header and no CSP frame-ancestors directive",
			"The page can be framed by other sites, enabling clickjacking.",
			"Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY).")
	}

	if h.Get("Referrer-Policy") == "" {
		add("info", "Missing Referrer-Policy header",
			"Referrer-Policy header is absent",
			"Full URLs (including paths and query strings) may leak to third parties depending on browser defaults.",
			"Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).")
	}

	for _, name := range []string{"Server", "X-Powered-By"} {
		if v := h.Get(name); strings.ContainsAny(v, "0123456789") {
			add("info", name+" header discloses software version",
				name+": "+v,
				"Version details help attackers pick known exploits for the exact software in use.",
				"Remove the "+name+" header or strip the version number from it.")
		}
	}
	return out
}

func hstsMaxAge(v string) (int64, bool) {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			n, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(val), "\""), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

func cspDirectives(csp string) map[string]string {
	d := map[string]string{}
	for _, part := range strings.Split(csp, ";") {
		fields := strings.Fields(strings.ToLower(part))
		if len(fields) > 0 {
			if _, seen := d[fields[0]]; !seen {
				d[fields[0]] = strings.Join(fields[1:], " ")
			}
		}
	}
	return d
}

func cspHasDirective(csp, name string) bool {
	_, ok := cspDirectives(csp)[name]
	return ok
}

// unsafeScriptSources returns 'unsafe-inline'/'unsafe-eval' if the effective script policy allows them.
func unsafeScriptSources(csp string) []string {
	d := cspDirectives(csp)
	src, ok := d["script-src"]
	if !ok {
		src = d["default-src"]
	}
	var bad []string
	for _, kw := range []string{"'unsafe-inline'", "'unsafe-eval'"} {
		if strings.Contains(src, kw) {
			bad = append(bad, kw)
		}
	}
	return bad
}

// checkTLS reports problems in a negotiated TLS connection. roots nil means the system pool.
func checkTLS(endpoint, host string, cs tls.ConnectionState, roots *x509.CertPool, now time.Time) []Finding {
	var out []Finding
	add := func(sev, title, ev, impact, fix string) {
		out = append(out, newFinding(endpoint, sev, title, ev, impact, fix))
	}

	if cs.Version != 0 && cs.Version < tls.VersionTLS12 {
		add("medium", "Outdated TLS version negotiated",
			"Server negotiated "+tls.VersionName(cs.Version),
			"TLS 1.0/1.1 have known weaknesses and are deprecated (RFC 8996).",
			"Disable TLS 1.0 and 1.1; support TLS 1.2 and 1.3 only.")
	}
	if len(cs.PeerCertificates) == 0 {
		return out
	}
	leaf := cs.PeerCertificates[0]
	dates := fmt.Sprintf("NotBefore=%s NotAfter=%s (checked at %s)",
		leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))

	switch {
	case now.After(leaf.NotAfter):
		add("medium", "TLS certificate expired", dates,
			"Browsers show a full-page warning; users may learn to click through certificate errors.",
			"Renew the certificate and automate renewal (e.g. ACME).")
	case leaf.NotAfter.Sub(now) <= certExpiryAlert:
		add("low", "TLS certificate expires within 14 days", dates,
			"The site will break with certificate errors if renewal does not happen in time.",
			"Renew the certificate now and automate renewal (e.g. ACME).")
	}

	if err := leaf.VerifyHostname(host); err != nil {
		add("medium", "TLS certificate hostname mismatch",
			fmt.Sprintf("Certificate (CN=%s, SANs: %s) does not match %s", leaf.Subject.CommonName, strings.Join(leaf.DNSNames, ", "), host),
			"Browsers reject the connection, and users may learn to ignore certificate warnings.",
			"Serve a certificate whose Subject Alternative Names include "+host+".")
	}

	// Verify the chain at a time inside the leaf's validity so expiry (reported above)
	// does not hide an untrusted or self-signed chain.
	at := now
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		at = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	}
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: at}); err != nil {
		title := "Untrusted TLS certificate chain"
		if isSelfSigned(leaf) {
			title = "Self-signed TLS certificate"
		}
		add("medium", title, "Chain verification failed: "+err.Error(),
			"Clients cannot authenticate the server, exposing users to man-in-the-middle attacks.",
			"Use a certificate from a publicly trusted CA and serve the full intermediate chain.")
	}
	return out
}

func isSelfSigned(c *x509.Certificate) bool {
	return string(c.RawIssuer) == string(c.RawSubject) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}
