package netproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ErrProxyDisallowedForRestrictedTarget is returned when an outbound request
// with target IP restrictions would be sent through an HTTP/SOCKS proxy whose
// remote DNS resolution and destination IP cannot be verified by the host.
var ErrProxyDisallowedForRestrictedTarget = errors.New("proxy cannot enforce target IP restrictions")

var (
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix   = netip.MustParsePrefix("198.18.0.0/15")
	testNet1Prefix    = netip.MustParsePrefix("192.0.2.0/24")
	testNet2Prefix    = netip.MustParsePrefix("198.51.100.0/24")
	testNet3Prefix    = netip.MustParsePrefix("203.0.113.0/24")
	ietfProtoPrefix   = netip.MustParsePrefix("192.0.0.0/24")
	ipv4Reserved      = netip.MustParsePrefix("240.0.0.0/4")
	ipv6DocPrefix     = netip.MustParsePrefix("2001:db8::/32")
	ipv6DiscardPrefix = netip.MustParsePrefix("100::/64")
)

// IsDisallowedPublicIP reports whether ip targets a non-public, internal,
// loopback, link-local, multicast, unspecified, CGNAT, or reserved address
// (including IPv4-mapped IPv6 forms such as ::ffff:127.0.0.1).
func IsDisallowedPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() ||
		addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() || addr.IsMulticast() ||
		addr.IsUnspecified() {
		return true
	}
	if addr.Is4() {
		return cgnatPrefix.Contains(addr) ||
			benchmarkPrefix.Contains(addr) ||
			testNet1Prefix.Contains(addr) ||
			testNet2Prefix.Contains(addr) ||
			testNet3Prefix.Contains(addr) ||
			ietfProtoPrefix.Contains(addr) ||
			ipv4Reserved.Contains(addr)
	}
	return ipv6DocPrefix.Contains(addr) || ipv6DiscardPrefix.Contains(addr)
}

// LookupHostFunc resolves hostnames to IP addresses for SafeDialContext.
type LookupHostFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// SafeDialContext returns a DialContext that resolves the target host and
// validates every resolved IP at dial time before connecting directly to a
// validated literal IP, preventing DNS rebinding TOCTOU between redirect/policy
// checks and TCP connect. When allowLoopback is false, an optional
// allowedExactAddr ("ip:port" from an explicitly user-confirmed loopback URL)
// may still be dialed while every other internal/private address is blocked.
func SafeDialContext(base *net.Dialer, allowLoopback bool, allowedExactAddr string, lookup LookupHostFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if base == nil {
		base = &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		exactAllowed := func(ip net.IP) bool {
			return allowedExactAddr != "" && net.JoinHostPort(ip.String(), port) == allowedExactAddr
		}
		if ip := net.ParseIP(host); ip != nil {
			if !allowLoopback && !exactAllowed(ip) && IsDisallowedPublicIP(ip) {
				return nil, fmt.Errorf("connection to internal address %s is not allowed", ip)
			}
			return base.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve host %q: no addresses returned", host)
		}
		for _, ipAddr := range ips {
			if !allowLoopback && !exactAllowed(ipAddr.IP) && IsDisallowedPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("connection to internal address %s (%s) is not allowed", ipAddr.IP, host)
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := base.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
}

// SafeTransport returns an http.Transport that enforces dial-time public IP
// validation when allowLoopback is false. If a proxy would be used for a
// restricted request, the request fails closed because an upstream proxy
// resolves DNS independently and bypasses local dial-time IP checks.
func SafeTransport(connectTimeout time.Duration, allowLoopback bool) *http.Transport {
	return safeTransportWith(connectTimeout, allowLoopback, "", ProxyFromEnvOrSystem, nil)
}

// SafeTransportAllowingExactLoopback is like SafeTransport(connectTimeout, false)
// except it allows dialing one explicitly user-confirmed loopback "ip:port"
// while still blocking all other internal/private addresses and redirects.
func SafeTransportAllowingExactLoopback(connectTimeout time.Duration, allowedExactAddr string) *http.Transport {
	return safeTransportWith(connectTimeout, false, allowedExactAddr, ProxyFromEnvOrSystem, nil)
}

func safeTransportWith(
	connectTimeout time.Duration,
	allowLoopback bool,
	allowedExactAddr string,
	proxyFn func(*http.Request) (*url.URL, error),
	lookup LookupHostFunc,
) *http.Transport {
	tr := NewTransport()
	dialer := &net.Dialer{
		Timeout:   20 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if connectTimeout > 0 {
		dialer.Timeout = connectTimeout
		tr.TLSHandshakeTimeout = connectTimeout
		if connectTimeout < tr.ResponseHeaderTimeout {
			tr.ResponseHeaderTimeout = connectTimeout * 2
		}
	}
	tr.DialContext = SafeDialContext(dialer, allowLoopback, allowedExactAddr, lookup)
	if proxyFn == nil {
		proxyFn = ProxyFromEnvOrSystem
	}
	if allowLoopback {
		tr.Proxy = proxyFn
	} else {
		tr.Proxy = func(req *http.Request) (*url.URL, error) {
			if allowedExactAddr != "" && req != nil && req.URL != nil {
				port := req.URL.Port()
				if port == "" {
					if strings.EqualFold(req.URL.Scheme, "https") {
						port = "443"
					} else {
						port = "80"
					}
				}
				if ip := net.ParseIP(req.URL.Hostname()); ip != nil && net.JoinHostPort(ip.String(), port) == allowedExactAddr {
					return nil, nil
				}
			}
			u, err := proxyFn(req)
			if err != nil {
				return nil, err
			}
			if u != nil && strings.TrimSpace(u.Host) != "" {
				return nil, fmt.Errorf("%w (%s)", ErrProxyDisallowedForRestrictedTarget, u.Host)
			}
			return nil, nil
		}
	}
	return tr
}
