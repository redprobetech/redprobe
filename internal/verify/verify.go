package verify

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Resolver is the subset of *net.Resolver used by this package.
// *net.Resolver (e.g. net.DefaultResolver) satisfies it.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
}

// HTTPDoer is the subset of *http.Client used by this package.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Verifier checks domain ownership and target scope. Zero-value fields fall back
// to the real DNS resolver and an HTTP client with an 8s timeout.
type Verifier struct {
	Resolver Resolver
	HTTP     HTTPDoer
}

// New returns a Verifier backed by the system resolver and a real HTTP client.
func New() *Verifier { return &Verifier{} }

func (v *Verifier) resolver() Resolver {
	if v != nil && v.Resolver != nil {
		return v.Resolver
	}
	return net.DefaultResolver
}

func (v *Verifier) httpDoer() HTTPDoer {
	if v != nil && v.HTTP != nil {
		return v.HTTP
	}
	return &http.Client{Timeout: 8 * time.Second}
}

// CheckOwnership verifies the user controls domain via DNS TXT or /.well-known/redprobe-verify.txt.
func (v *Verifier) CheckOwnership(ctx context.Context, domain, expectedToken string) error {
	domain = strings.TrimSpace(strings.ToLower(domain))
	expectedToken = strings.TrimSpace(expectedToken)
	if expectedToken == "" {
		return errors.New("ownership verification requires a non-empty -token")
	}
	expected := "redprobe-verify=" + expectedToken

	// 1. Check DNS TXT record on _redprobe-verify.<domain> or apex
	for _, host := range []string{"_redprobe-verify." + domain, domain} {
		txts, err := v.resolver().LookupTXT(ctx, host)
		if err != nil {
			continue
		}
		for _, t := range txts {
			if strings.TrimSpace(t) == expected {
				return nil
			}
		}
	}

	// 2. Fallback: HTTP /.well-known/redprobe-verify.txt
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/.well-known/redprobe-verify.txt", nil)
	if err == nil {
		if resp, err := v.httpDoer().Do(req); err == nil {
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
			if resp.StatusCode == http.StatusOK && strings.TrimSpace(string(body)) == expected {
				return nil
			}
		}
	}

	return fmt.Errorf("ownership verification failed for %s: add TXT record %q or serve it at /.well-known/redprobe-verify.txt", domain, expected)
}

// ValidateTargetURL ensures rawURL stays inside rootDomain and does not resolve to private/metadata IPs.
func (v *Verifier) ValidateTargetURL(ctx context.Context, rawURL, rootDomain string, allowLocal bool) error {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("invalid target URL: %s", rawURL)
	}
	host := strings.ToLower(u.Hostname())
	root := strings.ToLower(rootDomain)
	if host != root && !strings.HasSuffix(host, "."+root) {
		return fmt.Errorf("out of scope: %s is not under %s", host, root)
	}
	if allowLocal {
		return nil
	}
	ips, err := v.resolver().LookupIP(ctx, "ip", host)
	if err != nil {
		return fmt.Errorf("DNS lookup failed for %s: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("DNS lookup for %s returned no addresses", host)
	}
	for _, ip := range ips {
		if blockedIP(ip) {
			return fmt.Errorf("blocked private/internal IP %s for %s", ip.String(), host)
		}
	}
	return nil
}

var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

func blockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() || cgnat.Contains(ip)
}

// CheckOwnership is a convenience wrapper using the default Verifier.
func CheckOwnership(ctx context.Context, domain, expectedToken string) error {
	return New().CheckOwnership(ctx, domain, expectedToken)
}

// ValidateTargetURL is a convenience wrapper using the default Verifier.
func ValidateTargetURL(ctx context.Context, rawURL, rootDomain string, allowLocal bool) error {
	return New().ValidateTargetURL(ctx, rawURL, rootDomain, allowLocal)
}
