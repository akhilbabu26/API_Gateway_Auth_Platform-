package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// ErrSSRFBlocked is returned when a dial attempt resolves to a disallowed private, loopback, or metadata IP.
var ErrSSRFBlocked = errors.New("ssrf: destination IP address is not allowed")

var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved
}

// IsPublicIP validates that an IP address (after unmapping IPv4-mapped IPv6) is publicly routable.
func IsPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// Unwrap IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1 -> 127.0.0.1).
	addr = addr.Unmap()

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}

	for _, p := range blockedPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// NewSSRFSafeDialer returns a net.Dialer that validates the resolved destination IP at connect time,
// mitigating DNS rebinding and IPv4-mapped IPv6 SSRF bypasses.
func NewSSRFSafeDialer(timeout time.Duration) *net.Dialer {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return ErrSSRFBlocked
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || !IsPublicIP(addr) {
				return ErrSSRFBlocked
			}
			return nil
		},
	}
}

// NewSSRFSafeTransport returns an http.Transport with connection-time SSRF validation and no ambient proxy.
func NewSSRFSafeTransport(responseHeaderTimeout time.Duration) *http.Transport {
	if responseHeaderTimeout <= 0 {
		responseHeaderTimeout = 15 * time.Second
	}
	return &http.Transport{
		Proxy:                 nil, // Never route untrusted tenant traffic through ambient HTTP_PROXY.
		DialContext:           NewSSRFSafeDialer(5 * time.Second).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		ExpectContinueTimeout: 1 * time.Second,
	}
}
