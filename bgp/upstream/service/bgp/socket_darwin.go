//go:build with_bgp && (darwin || freebsd || openbsd || netbsd)

package bgp

import (
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/sys/unix"
)

const (
	platformSupportsMD5 = false
	platformSupportsTTL = true
)

func setSocketTTL(fd int, isV4 bool, ttl uint8) error {
	if isV4 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(ttl))
}

func setSocketMD5(_ int, _ netip.Addr, _ string) error {
	return E.New("`md5_password` is only supported on Linux")
}
