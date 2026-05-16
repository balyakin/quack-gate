package gateway

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func clientIPFromRequest(r *http.Request, trusted []netip.Prefix) (netip.Addr, string) {
	remote, _, warning := splitRemoteAddr(r.RemoteAddr)
	if !remote.IsValid() {
		return netip.IPv4Unspecified(), warning
	}
	if !containsPrefix(remote, trusted) {
		return remote, warning
	}

	xff := r.Header.Get("X-Forwarded-For")
	if strings.TrimSpace(xff) == "" {
		return remote, warning
	}
	parts := strings.Split(xff, ",")
	candidates := make([]netip.Addr, 0, len(parts))
	for _, part := range parts {
		addr, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil {
			return remote, fmt.Sprintf("invalid X-Forwarded-For value %q", part)
		}
		candidates = append(candidates, addr.Unmap())
	}
	for _, addr := range candidates {
		if isPublicAddr(addr) {
			return addr, warning
		}
	}
	if len(candidates) > 0 {
		return candidates[0], warning
	}
	return remote, warning
}

func splitRemoteAddr(raw string) (netip.Addr, string, string) {
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	addr, parseErr := netip.ParseAddr(strings.Trim(host, "[]"))
	if parseErr != nil {
		return netip.Addr{}, port, fmt.Sprintf("invalid remote addr %q", raw)
	}
	return addr.Unmap(), port, ""
}

func containsPrefix(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func isPublicAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsValid() &&
		!addr.IsPrivate() &&
		!addr.IsLoopback() &&
		!addr.IsLinkLocalUnicast() &&
		!addr.IsLinkLocalMulticast() &&
		!addr.IsMulticast() &&
		!addr.IsUnspecified() &&
		!cgnatPrefix.Contains(addr)
}
