// Package sentinel recognizes an automated attack from what a caller does across requests: it
// scores each request, serves decoys, plants fake keys, and refuses a quarantined caller. It is
// the Go counterpart of the Java SentinelFilter and its helpers.
package sentinel

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
)

// CallerKey is the key a network address is scored under. An IPv4 address is kept. An IPv6
// address is reduced to its /64: one customer usually owns a whole /64, so counting single
// addresses would be easy to escape. Same format as the Java CallerKey.
func CallerKey(address string) string {
	if strings.TrimSpace(address) == "" {
		return "unknown"
	}
	if !strings.Contains(address, ":") {
		return address
	}
	host := strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return "unknown"
	}
	addr = addr.Unmap()
	if addr.Is4() {
		return addr.String()
	}
	b := addr.As16()
	var sb strings.Builder
	for i := 0; i < 8; i += 2 {
		sb.WriteString(strconv.FormatUint(uint64(b[i])<<8|uint64(b[i+1]), 16))
		sb.WriteByte(':')
	}
	return sb.String() + ":/64"
}

// Proxies is the set of reverse proxies whose X-Forwarded-For is believed. Empty, the default,
// believes nobody: the address is the one of the connection, as in Java, since a caller chooses
// its own headers. Behind our own proxy every request comes from the proxy address, so the proxy
// must be listed here or every caller shares one score.
type Proxies []netip.Prefix

// ParseProxies reads addresses or CIDR ranges.
func ParseProxies(values []string) (Proxies, error) {
	var out Proxies
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if !strings.Contains(v, "/") {
			addr, err := netip.ParseAddr(v)
			if err != nil {
				return nil, err
			}
			out = append(out, netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()))
			continue
		}
		prefix, err := netip.ParsePrefix(v)
		if err != nil {
			return nil, err
		}
		out = append(out, prefix.Masked())
	}
	return out, nil
}

func (p Proxies) trusts(address string) bool {
	addr, err := netip.ParseAddr(address)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, prefix := range p {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientAddress is the address a request is attributed to. It is the peer of the connection,
// unless that peer is a listed proxy: then it is the last address in X-Forwarded-For that is not
// itself a listed proxy. An entry a client wrote sits left of the one our proxy added, so it is
// never the one picked.
func (p Proxies) ClientAddress(r *http.Request) string {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		peer = r.RemoteAddr
	}
	if len(p) == 0 || !p.trusts(peer) {
		return peer
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		hop := strings.TrimSpace(hops[i])
		if hop == "" {
			continue
		}
		if !p.trusts(hop) {
			return hop
		}
	}
	return peer
}
