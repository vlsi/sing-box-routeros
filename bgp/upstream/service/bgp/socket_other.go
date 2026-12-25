//go:build with_bgp && !linux && !darwin && !freebsd && !openbsd && !netbsd

package bgp

import (
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	platformSupportsMD5 = false
	platformSupportsTTL = false
)

func setSocketTTL(_ int, _ bool, _ uint8) error {
	return E.New("`ttl` is not supported on this platform")
}

func setSocketMD5(_ int, _ netip.Addr, _ string) error {
	return E.New("`md5_password` is only supported on Linux")
}
