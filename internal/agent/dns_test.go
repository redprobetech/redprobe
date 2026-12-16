package agent

import (
	"context"
	"errors"
	"net"
)

// dnsMock is a verify.Resolver backed by a map.
type dnsMock map[string][]string

func (d dnsMock) LookupTXT(context.Context, string) ([]string, error) {
	return nil, errors.New("no txt")
}

func (d dnsMock) LookupIP(_ context.Context, _, host string) ([]net.IP, error) {
	v, ok := d[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []net.IP
	for _, s := range v {
		out = append(out, net.ParseIP(s))
	}
	return out, nil
}
