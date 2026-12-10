package netproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestIsDisallowedPublicIP(t *testing.T) {
	disallowed := []string{
		"0.0.0.0",
		"0.0.0.1",
		"0.255.255.255",
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:0.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"fec0::1",
		"feff::ffff",
		"fc00::1",
		"fd12:3456:789a::1",
		"100.64.0.1",
		"::",
		"224.0.0.1",
		"ff02::1",
		"198.18.0.1",
		"192.0.2.1",
		"2001:db8::1",
		"240.0.0.1",
	}
	for _, raw := range disallowed {
		ip := net.ParseIP(raw)
		if !IsDisallowedPublicIP(ip) {
			t.Errorf("IsDisallowedPublicIP(%s) = false, want true", raw)
		}
	}
	if !IsDisallowedPublicIP(nil) {
		t.Error("IsDisallowedPublicIP(nil) = false, want true")
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"93.184.216.34",
		"2606:4700:4700::1111",
		"2001:4860:4860::8888",
	}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if IsDisallowedPublicIP(ip) {
			t.Errorf("IsDisallowedPublicIP(%s) = true, want false", raw)
		}
	}
}

func TestSafeDialContextBlocksDNSRebindingAndScopedLoopbackExemption(t *testing.T) {
	pinned := &LoopbackEndpoint{
		Host:  "127.0.0.1",
		Port:  "8080",
		Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	dial := SafeDialContext(&net.Dialer{}, pinned, func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind.example":
			// Even when resolving to the exact pinned loopback IP, another
			// hostname must NOT inherit the literal loopback exemption.
			return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}}, nil
		case "mixed.example":
			return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}, {IP: net.ParseIP("10.0.0.5")}}, nil
		case "mapped.example":
			return []net.IPAddr{{IP: net.ParseIP("::ffff:169.254.169.254")}}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	})
	for _, target := range []string{
		"127.0.0.1:443",
		"127.0.0.1:9999",
		"[::1]:8080",
		"rebind.example:8080",
		"mixed.example:443",
		"mapped.example:443",
	} {
		conn, err := dial(context.Background(), "tcp", target)
		if conn != nil {
			conn.Close()
		}
		if err == nil || !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("dial(%s) = (%v, %v), want internal-address rejection", target, conn, err)
		}
	}
}

func TestResolveLoopbackEndpointValidatesLocalhost(t *testing.T) {
	ep, err := ResolveLoopbackEndpoint(context.Background(), "http://localhost:8080/f", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("::1")}}, nil
	})
	if err != nil || ep == nil || ep.Host != "localhost" || ep.Port != "8080" || len(ep.Addrs) != 2 {
		t.Fatalf("ResolveLoopbackEndpoint(localhost) = (%+v, %v)", ep, err)
	}

	if _, err := ResolveLoopbackEndpoint(context.Background(), "http://localhost:8080/f", func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("127.0.0.1")}, {IP: net.ParseIP("192.168.1.10")}}, nil
	}); err == nil {
		t.Fatal("localhost resolving to private LAN IP must be rejected")
	}
}

func TestSafeDialContextSharesOverallDeadlineAcrossDNS(t *testing.T) {
	// 1. Slow DNS alone expires the shared deadline.
	dial := SafeDialContext(&net.Dialer{Timeout: 40 * time.Millisecond}, nil, func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	start := time.Now()
	_, err := dial(context.Background(), "tcp", "slow.example:443")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("shared dial deadline took %v, expected ~40ms", elapsed)
	}

	// 2. Time spent in DNS lookup reduces the remaining budget for subsequent dial attempts.
	var remainingAtDial time.Duration
	dialWithBudget := safeDialContextWith(120*time.Millisecond, nil, func(ctx context.Context, _ string) ([]net.IPAddr, error) {
		time.Sleep(60 * time.Millisecond)
		return []net.IPAddr{{IP: net.ParseIP("1.1.1.1")}, {IP: net.ParseIP("8.8.8.8")}}, nil
	}, func(ctx context.Context, _, _ string) (net.Conn, error) {
		if dl, ok := ctx.Deadline(); ok {
			remainingAtDial = time.Until(dl)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	_, err = dialWithBudget(context.Background(), "tcp", "budget.example:443")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("budget dial err = %v, want context.DeadlineExceeded", err)
	}
	if remainingAtDial <= 0 || remainingAtDial > 80*time.Millisecond {
		t.Fatalf("remaining budget at dial = %v, want (0, 80ms] after 60ms DNS lookup out of 120ms total", remainingAtDial)
	}
}

func TestSafeTransportFailsClosedWhenProxyConfigured(t *testing.T) {
	proxyURL, _ := url.Parse("http://127.0.0.1:7890")
	pinned := &LoopbackEndpoint{
		Host:  "127.0.0.1",
		Port:  "8080",
		Addrs: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	}
	tr := safeTransportWith(0, pinned, func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	}, nil)
	reqPublic, _ := http.NewRequest(http.MethodGet, "https://example.com/data", nil)
	if _, err := tr.Proxy(reqPublic); !errors.Is(err, ErrProxyDisallowedForRestrictedTarget) {
		t.Fatalf("Proxy(public) err = %v, want ErrProxyDisallowedForRestrictedTarget", err)
	}
	// Only the pinned loopback endpoint bypasses proxy; other loopback ports still fail closed.
	reqPinned, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:8080/file", nil)
	if u, err := tr.Proxy(reqPinned); err != nil || u != nil {
		t.Fatalf("Proxy(pinned) = (%v, %v), want (nil, nil)", u, err)
	}
	reqOtherPort, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:9999/file", nil)
	if _, err := tr.Proxy(reqOtherPort); !errors.Is(err, ErrProxyDisallowedForRestrictedTarget) {
		t.Fatalf("Proxy(other loopback port) err = %v, want ErrProxyDisallowedForRestrictedTarget", err)
	}

	// When no proxy is configured, Proxy returns nil, nil.
	trNoProxy := safeTransportWith(0, nil, func(*http.Request) (*url.URL, error) {
		return nil, nil
	}, nil)
	if u, err := trNoProxy.Proxy(reqPublic); err != nil || u != nil {
		t.Fatalf("no-proxy result = (%v, %v), want (nil, nil)", u, err)
	}
}
