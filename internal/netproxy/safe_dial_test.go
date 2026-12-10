package netproxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestIsDisallowedPublicIP(t *testing.T) {
	disallowed := []string{
		"127.0.0.1",
		"127.0.0.2",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"fe80::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"100.64.0.1",
		"0.0.0.0",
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
	}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if IsDisallowedPublicIP(ip) {
			t.Errorf("IsDisallowedPublicIP(%s) = true, want false", raw)
		}
	}
}

func TestSafeDialContextBlocksDNSRebindingAndPrivateIPs(t *testing.T) {
	dial := SafeDialContext(&net.Dialer{}, false, "", func(_ context.Context, host string) ([]net.IPAddr, error) {
		switch host {
		case "rebind.example":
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
		"[::1]:443",
		"rebind.example:443",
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

func TestSafeTransportFailsClosedWhenProxyConfigured(t *testing.T) {
	proxyURL, _ := url.Parse("http://127.0.0.1:7890")
	tr := safeTransportWith(0, false, "", func(*http.Request) (*url.URL, error) {
		return proxyURL, nil
	}, nil)
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/data", nil)
	_, err := tr.Proxy(req)
	if !errors.Is(err, ErrProxyDisallowedForRestrictedTarget) {
		t.Fatalf("Proxy err = %v, want ErrProxyDisallowedForRestrictedTarget", err)
	}

	// When no proxy is configured, Proxy returns nil, nil.
	trNoProxy := safeTransportWith(0, false, "", func(*http.Request) (*url.URL, error) {
		return nil, nil
	}, nil)
	u, err := trNoProxy.Proxy(req)
	if err != nil || u != nil {
		t.Fatalf("no-proxy result = (%v, %v), want (nil, nil)", u, err)
	}
}
