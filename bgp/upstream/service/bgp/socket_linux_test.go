//go:build with_bgp && linux

package bgp

import (
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTCPMD5GatewayConnection(t *testing.T) {
	addr := netip.MustParseAddr("127.0.0.1")
	cfg := resolvedPeerConfig{remoteAddr: addr, md5Password: "test"}
	peers := []*peerController{{cfg: cfg}}
	lc := net.ListenConfig{Control: buildListenerControl(addr, "", 0, peers, nil)}
	require.NotNil(t, lc.Control)
	listener, err := lc.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if errors.Is(err, syscall.ENOPROTOOPT) {
		t.Skipf("kernel lacks TCP MD5 support: %v", err)
	}
	require.NoError(t, err)
	defer listener.Close()

	dialer := net.Dialer{Control: buildDialerControl(cfg, nil), Timeout: 3 * time.Second}
	require.NotNil(t, dialer.Control)
	conn, err := dialer.DialContext(t.Context(), "tcp4", listener.Addr().String())
	require.NoError(t, err)
	conn.Close()
}
