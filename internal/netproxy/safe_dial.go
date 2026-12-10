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
	ipv4CurrentNet    = netip.MustParsePrefix("0.0.0.0/8")
	cgnatPrefix       = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix   = netip.MustParsePrefix("198.18.0.0/15")
	testNet1Prefix    = netip.MustParsePrefix("192.0.2.0/24")
	testNet2Prefix    = netip.MustParsePrefix("198.51.100.0/24")
	testNet3Prefix    = netip.MustParsePrefix("203.0.113.0/24")
	ietfProtoPrefix   = netip.MustParsePrefix("192.0.0.0/24")
	ipv4Reserved      = netip.MustParsePrefix("240.0.0.0/4")
	ipv6SiteLocal     = netip.MustParsePrefix("fec0::/10")
	ipv6DocPrefix     = netip.MustParsePrefix("2001:db8::/32")
	ipv6DiscardPrefix = netip.MustParsePrefix("100::/64")
)

// LoopbackEndpoint pins one explicitly authorized or user-confirmed loopback
// endpoint (host literal or verified "localhost", exact port, and pinned
// loopback IP addresses). No other hostname, IP, or port receives exemption.
type LoopbackEndpoint struct {
	Host  string
	Port  string
	Addrs []netip.Addr
}

// MatchesHostPort reports whether (host, port) matches this pinned loopback
// endpoint.
func (e *LoopbackEndpoint) MatchesHostPort(host, port string) bool {
	if e == nil || len(e.Addrs) == 0 {
		return false
	}
	if port != e.Port {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addr = addr.Unmap()
			if eip := net.ParseIP(e.Host); eip != nil {
				if eAddr, ok := netip.AddrFromSlice(eip); ok {
					return addr == eAddr.Unmap()
				}
			}
		}
	}
	return strings.EqualFold(strings.TrimSpace(host), e.Host)
}

// MatchesURL reports whether u targets this pinned loopback endpoint.
func (e *LoopbackEndpoint) MatchesURL(u *url.URL) bool {
	if e == nil || u == nil {
		return false
	}
	return e.MatchesHostPort(u.Hostname(), effectivePort(u))
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

// ResolveLoopbackEndpoint builds a pinned LoopbackEndpoint for rawURL when its
// host is a loopback IP literal or "localhost". For "localhost", it resolves
// with lookup and verifies every resolved address is loopback. Returns (nil, nil)
// when rawURL does not target a loopback host.
func ResolveLoopbackEndpoint(ctx context.Context, rawURL string, lookup LookupHostFunc) (*LoopbackEndpoint, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return nil, nil
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	port := effectivePort(u)
	if ip := net.ParseIP(host); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, nil
		}
		addr = addr.Unmap()
		if !addr.IsLoopback() {
			return nil, nil
		}
		return &LoopbackEndpoint{
			Host:  addr.String(),
			Port:  port,
			Addrs: []netip.Addr{addr},
		}, nil
	}
	if host != "localhost" {
		return nil, nil
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookup(resolveCtx, host)
	if err != nil {
		return nil, fmt.Errorf("resolve loopback host %q: %w", host, err)
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("resolve loopback host %q: no addresses returned", host)
	}
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ipAddr := range ips {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok {
			return nil, fmt.Errorf("loopback host %q resolved to invalid address %v", host, ipAddr.IP)
		}
		addr = addr.Unmap()
		if !addr.IsLoopback() {
			return nil, fmt.Errorf("loopback host %q resolved to non-loopback address %s", host, addr)
		}
		addrs = append(addrs, addr)
	}
	return &LoopbackEndpoint{
		Host:  "localhost",
		Port:  port,
		Addrs: addrs,
	}, nil
}

// IsDisallowedPublicIP reports whether ip targets a non-public, internal,
// loopback, link-local, site-local, multicast, unspecified, CGNAT, current-
// network (0.0.0.0/8), or reserved address (including IPv4-mapped IPv6 forms
// such as ::ffff:127.0.0.1).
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
		return ipv4CurrentNet.Contains(addr) ||
			cgnatPrefix.Contains(addr) ||
			benchmarkPrefix.Contains(addr) ||
			testNet1Prefix.Contains(addr) ||
			testNet2Prefix.Contains(addr) ||
			testNet3Prefix.Contains(addr) ||
			ietfProtoPrefix.Contains(addr) ||
			ipv4Reserved.Contains(addr)
	}
	return ipv6SiteLocal.Contains(addr) ||
		ipv6DocPrefix.Contains(addr) ||
		ipv6DiscardPrefix.Contains(addr)
}

// LookupHostFunc resolves hostnames to IP addresses for SafeDialContext.
type LookupHostFunc func(ctx context.Context, host string) ([]net.IPAddr, error)

// SafeDialContext returns a DialContext that shares one overall deadline across
// DNS resolution and candidate IP dials, validates every resolved IP at dial
// time, and dials validated literal IPs directly to prevent DNS rebinding
// TOCTOU. When allowedLoopback is non-nil, only that exact pinned loopback
// host:port may dial its pinned loopback addresses; every other host, IP, or
// port must resolve exclusively to public IPs.
func SafeDialContext(base *net.Dialer, allowedLoopback *LoopbackEndpoint, lookup LookupHostFunc) func(ctx context.Context, network, addr string) (net.Conn, error) {
	totalTimeout := 20 * time.Second
	keepAlive := 30 * time.Second
	if base != nil {
		if base.Timeout > 0 {
			totalTimeout = base.Timeout
		}
		if base.KeepAlive != 0 {
			keepAlive = base.KeepAlive
		}
	}
	// Use a dialer with no per-attempt Timeout so dialCtx enforces one shared
	// deadline across DNS lookup and all candidate address dials.
	stepDialer := &net.Dialer{KeepAlive: keepAlive}
	return safeDialContextWith(totalTimeout, allowedLoopback, lookup, stepDialer.DialContext)
}

func safeDialContextWith(
	totalTimeout time.Duration,
	allowedLoopback *LoopbackEndpoint,
	lookup LookupHostFunc,
	dialStep func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		dialCtx, cancel := context.WithTimeout(ctx, totalTimeout)
		defer cancel()

		if allowedLoopback != nil && allowedLoopback.MatchesHostPort(host, port) {
			var lastErr error
			for _, pinned := range allowedLoopback.Addrs {
				conn, dialErr := dialStep(dialCtx, network, net.JoinHostPort(pinned.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
				if dialCtx.Err() != nil {
					return nil, dialCtx.Err()
				}
			}
			return nil, lastErr
		}

		if ip := net.ParseIP(host); ip != nil {
			if IsDisallowedPublicIP(ip) {
				return nil, fmt.Errorf("connection to internal address %s is not allowed", ip)
			}
			return dialStep(dialCtx, network, net.JoinHostPort(ip.String(), port))
		}
		ips, err := lookup(dialCtx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve host %q: no addresses returned", host)
		}
		for _, ipAddr := range ips {
			if IsDisallowedPublicIP(ipAddr.IP) {
				return nil, fmt.Errorf("connection to internal address %s (%s) is not allowed", ipAddr.IP, host)
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, dialErr := dialStep(dialCtx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
			if dialCtx.Err() != nil {
				return nil, dialCtx.Err()
			}
		}
		return nil, lastErr
	}
}

// SafeTransport returns an http.Transport that enforces dial-time public IP
// validation and fails closed when a proxy would handle a restricted target.
// If allowedLoopback is non-nil, only that pinned loopback endpoint bypasses
// the proxy and internal-IP restriction.
func SafeTransport(connectTimeout time.Duration, allowedLoopback *LoopbackEndpoint) *http.Transport {
	return safeTransportWith(connectTimeout, allowedLoopback, ProxyFromEnvOrSystem, nil)
}

func safeTransportWith(
	connectTimeout time.Duration,
	allowedLoopback *LoopbackEndpoint,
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
	tr.DialContext = SafeDialContext(dialer, allowedLoopback, lookup)
	if proxyFn == nil {
		proxyFn = ProxyFromEnvOrSystem
	}
	tr.Proxy = func(req *http.Request) (*url.URL, error) {
		if allowedLoopback != nil && req != nil && allowedLoopback.MatchesURL(req.URL) {
			return nil, nil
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
	return tr
}

// RejectInternalHost fails when host is or resolves to a non-public address.
func RejectInternalHost(ctx context.Context, host string, lookup LookupHostFunc) error {
	check := func(ip net.IP) error {
		if IsDisallowedPublicIP(ip) {
			return fmt.Errorf("redirect to the internal address %s is not allowed", ip)
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil {
		return check(ip)
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ips, err := lookup(resolveCtx, host)
	if err != nil {
		return fmt.Errorf("resolve redirect host %q: %w", host, err)
	}
	for _, ip := range ips {
		if err := check(ip.IP); err != nil {
			return err
		}
	}
	return nil
}

// RedirectPolicy returns an http.Client CheckRedirect hook that bounds redirect
// hops, blocks userinfo / non-HTTP(S) schemes / HTTPS->HTTP downgrades, and
// validates redirect targets against allowedLoopback and public-IP rules.
func RedirectPolicy(maxRedirects int, allowLoopbackRedirect bool, allowedLoopback *LoopbackEndpoint) func(req *http.Request, via []*http.Request) error {
	if maxRedirects <= 0 {
		maxRedirects = 10
	}
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return errors.New("too many redirects")
		}
		if req.URL.User != nil {
			return errors.New("redirect with user info is not allowed")
		}
		if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
			return fmt.Errorf("redirect to scheme %q is not allowed", req.URL.Scheme)
		}
		if prev := via[len(via)-1]; prev.URL.Scheme == "https" && req.URL.Scheme != "https" {
			return errors.New("redirect from HTTPS to plain HTTP is not allowed")
		}
		if allowedLoopback != nil && allowedLoopback.MatchesURL(req.URL) {
			if allowLoopbackRedirect {
				return nil
			}
			return errors.New("redirect to pinned loopback custom mirror is not allowed")
		}
		return RejectInternalHost(req.Context(), req.URL.Hostname(), nil)
	}
}

// idleTimeoutConn resets the socket read deadline before every Read so a slow
// but steadily progressing transfer is not terminated by a fixed total timeout.
type idleTimeoutConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleTimeoutConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

// NewIdleHTTPClient returns an HTTP client honoring proxy/mirror configuration
// with a per-read socket idle timeout instead of a fixed total transfer budget.
func NewIdleHTTPClient(idle time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	tr := &http.Transport{
		Proxy: ProxyFromEnvOrSystem,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			return &idleTimeoutConn{Conn: conn, idle: idle}, nil
		},
		TLSHandshakeTimeout:   30 * time.Second,
		ResponseHeaderTimeout: idle,
	}
	return &http.Client{Transport: WrapRoundTripper(tr)}
}
