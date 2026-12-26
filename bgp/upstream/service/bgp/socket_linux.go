//go:build with_bgp && linux

package bgp

import (
	"net/netip"

	"github.com/jwhited/corebgp"
	"golang.org/x/sys/unix"
)

const (
	platformSupportsMD5 = true
	platformSupportsTTL = true
)

func setSocketTTL(fd int, isV4 bool, ttl uint8) error {
	if isV4 {
		return unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, int(ttl))
	}
	return unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, int(ttl))
}

func setSocketMD5(fd int, peerAddr netip.Addr, password string) error {
	prefixLen := uint8(32)
	if peerAddr.Is6() {
		prefixLen = 128
	}
	return corebgp.SetTCPMD5Signature(fd, peerAddr, prefixLen, password)
}
