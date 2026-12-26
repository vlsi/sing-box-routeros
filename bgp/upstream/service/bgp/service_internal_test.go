//go:build with_bgp

package bgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"golang.org/x/sys/unix"
)

type scriptedAcceptListener struct {
	net.Listener
	mu     sync.Mutex
	errors []error
}

func (l *scriptedAcceptListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errors) > 0 {
		err := l.errors[0]
		l.errors = l.errors[1:]
		l.mu.Unlock()
		return nil, err
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func TestRetryingListener(t *testing.T) {
	t.Run("retries transient EMFILE without killing corebgp.Server or active peers", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := rawLis.Addr().(*net.TCPAddr).Port

		scripted := &scriptedAcceptListener{
			Listener: rawLis,
			errors:   []error{syscall.EMFILE, syscall.ECONNABORTED},
		}
		wrapped := newRetryingListener(scripted, nil)

		srv, err := corebgp.NewServer(netip.MustParseAddr("192.0.2.1"))
		require.NoError(t, err)

		establishedCh := make(chan struct{}, 1)
		err = srv.AddPeer(corebgp.PeerConfig{
			RemoteAddress: netip.MustParseAddr("127.0.0.1"),
			LocalAS:       65001,
			RemoteAS:      65002,
		}, &notifyPlugin{establishedCh: establishedCh}, corebgp.WithPassive(), corebgp.WithHoldTime(30))
		require.NoError(t, err)

		serveErrCh := make(chan error, 1)
		go func() {
			serveErrCh <- srv.Serve([]net.Listener{wrapped})
		}()
		t.Cleanup(func() {
			srv.Close()
			<-serveErrCh
		})

		// Active peer dials after the transient errors have been retried.
		clientSrv, err := corebgp.NewServer(netip.MustParseAddr("192.0.2.2"))
		require.NoError(t, err)
		require.NoError(t, clientSrv.AddPeer(corebgp.PeerConfig{
			RemoteAddress: netip.MustParseAddr("127.0.0.1"),
			LocalAS:       65002,
			RemoteAS:      65001,
		}, &notifyPlugin{}, corebgp.WithPort(port), corebgp.WithHoldTime(30),
			corebgp.WithConnectRetryTime(100*time.Millisecond), corebgp.WithIdleHoldTime(20*time.Millisecond)))
		clientDone := make(chan struct{})
		go func() {
			defer close(clientDone)
			_ = clientSrv.Serve(nil)
		}()
		t.Cleanup(func() {
			clientSrv.Close()
			<-clientDone
		})

		select {
		case <-establishedCh:
		case err := <-serveErrCh:
			t.Fatalf("Serve exited prematurely on transient Accept error: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("passive peer did not establish after transient EMFILE errors")
		}
	})

	t.Run("permanent accept error is returned without retrying", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawLis.Close() })

		permErr := errors.New("permanent listener failure")
		wrapped := newRetryingListener(&scriptedAcceptListener{
			Listener: rawLis,
			errors:   []error{permErr},
		}, nil)

		_, err = wrapped.Accept()
		assert.ErrorIs(t, err, permErr)
	})

	t.Run("Close aborts retry backoff promptly", func(t *testing.T) {
		rawLis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawLis.Close() })

		errs := make([]error, 20)
		for i := range errs {
			errs[i] = syscall.EMFILE
		}
		wrapped := newRetryingListener(&scriptedAcceptListener{
			Listener: rawLis,
			errors:   errs,
		}, nil)

		acceptDone := make(chan error, 1)
		go func() {
			_, acceptErr := wrapped.Accept()
			acceptDone <- acceptErr
		}()
		time.Sleep(30 * time.Millisecond)
		require.NoError(t, wrapped.Close())

		select {
		case err := <-acceptDone:
			assert.Error(t, err)
		case <-time.After(time.Second):
			t.Fatal("Accept() did not abort backoff promptly on Close()")
		}
	})
}

type notifyPlugin struct {
	establishedCh chan struct{}
}

func (p *notifyPlugin) GetCapabilities(_ corebgp.PeerConfig) []corebgp.Capability {
	return []corebgp.Capability{corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, corebgp.SAFI_UNICAST)}
}
func (p *notifyPlugin) OnOpenMessage(_ corebgp.PeerConfig, _ netip.Addr, _ []corebgp.Capability) *corebgp.Notification {
	return nil
}
func (p *notifyPlugin) OnEstablished(_ corebgp.PeerConfig, _ corebgp.UpdateMessageWriter) corebgp.UpdateMessageHandler {
	if p.establishedCh != nil {
		select {
		case p.establishedCh <- struct{}{}:
		default:
		}
	}
	return nil
}
func (p *notifyPlugin) OnClose(_ corebgp.PeerConfig) {}

func TestValidateMD5PasswordLength(t *testing.T) {
	t.Run("empty password is accepted regardless of platform", func(t *testing.T) {
		assert.NoError(t, validateMD5Password("", false))
		assert.NoError(t, validateMD5Password("", true))
	})
	t.Run("non-linux rejects non-empty password", func(t *testing.T) {
		err := validateMD5Password("secret", false)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "only supported on Linux")
	})
	t.Run("80-byte password is accepted on Linux", func(t *testing.T) {
		assert.NoError(t, validateMD5Password(strings.Repeat("a", 80), true))
	})
	t.Run("81-byte password is rejected on Linux", func(t *testing.T) {
		err := validateMD5Password(strings.Repeat("a", 81), true)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "80")
	})
}

func TestAnnouncementGroupDeduplicationAndTagCollisionSafety(t *testing.T) {
	newSvc := func(t *testing.T, peers []option.BGPPeerOptions) *Service {
		t.Helper()
		rid := badoption.Addr(netip.MustParseAddr("192.0.2.1"))
		svc, err := NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-test", option.BGPServiceOptions{
			RouterID: &rid,
			LocalAS:  65001,
			Peers:    peers,
		})
		require.NoError(t, err)
		return svc.(*Service)
	}
	peerAddr := func(s string) *badoption.Addr {
		a := badoption.Addr(netip.MustParseAddr(s))
		return &a
	}

	t.Run("comma in include rule_set tag does not collide with two tags", func(t *testing.T) {
		svc := newSvc(t, []option.BGPPeerOptions{
			{
				RemoteAddress:          peerAddr("192.0.2.10"),
				RemoteAS:               65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{RuleSet: badoption.Listable[string]{"a,b"}},
			},
			{
				RemoteAddress:          peerAddr("192.0.2.11"),
				RemoteAS:               65003,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{RuleSet: badoption.Listable[string]{"a", "b"}},
			},
		})
		assert.Len(t, svc.groups, 2)
		assert.Equal(t, []string{"a", "a,b", "b"}, svc.ruleSetTags)
	})

	t.Run("comma in exclude_rule_set tag does not collide with two tags", func(t *testing.T) {
		svc := newSvc(t, []option.BGPPeerOptions{
			{
				RemoteAddress: peerAddr("192.0.2.10"),
				RemoteAS:      65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					RuleSet:        badoption.Listable[string]{"inc"},
					ExcludeRuleSet: badoption.Listable[string]{"x,y"},
				},
			},
			{
				RemoteAddress: peerAddr("192.0.2.11"),
				RemoteAS:      65003,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					RuleSet:        badoption.Listable[string]{"inc"},
					ExcludeRuleSet: badoption.Listable[string]{"x", "y"},
				},
			},
		})
		assert.Len(t, svc.groups, 2)
		assert.Equal(t, []string{"inc", "x", "x,y", "y"}, svc.ruleSetTags)
	})

	t.Run("delimiter in include tag does not collide with include plus exclude", func(t *testing.T) {
		svc := newSvc(t, []option.BGPPeerOptions{
			{
				RemoteAddress:          peerAddr("192.0.2.10"),
				RemoteAS:               65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{RuleSet: badoption.Listable[string]{"a;exc=b"}},
			},
			{
				RemoteAddress: peerAddr("192.0.2.11"),
				RemoteAS:      65003,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					RuleSet:        badoption.Listable[string]{"a"},
					ExcludeRuleSet: badoption.Listable[string]{"b"},
				},
			},
		})
		assert.Len(t, svc.groups, 2)
		assert.Equal(t, []string{"a", "a;exc=b", "b"}, svc.ruleSetTags)
	})

	t.Run("matching peers with reordered tags share one announcementGroup", func(t *testing.T) {
		svc := newSvc(t, []option.BGPPeerOptions{
			{
				RemoteAddress:          peerAddr("192.0.2.10"),
				RemoteAS:               65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{RuleSet: badoption.Listable[string]{"b", "a"}},
			},
			{
				RemoteAddress:          peerAddr("192.0.2.11"),
				RemoteAS:               65003,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{RuleSet: badoption.Listable[string]{"a", "b"}},
			},
		})
		require.Len(t, svc.groups, 1)
		assert.Len(t, svc.groups[0].peers, 2)
	})

	t.Run("distinct policy dimensions produce distinct groups", func(t *testing.T) {
		allowDef := true
		max10 := uint32(10)
		base := option.BGPAnnouncementOptions{
			Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
		}
		peers := []option.BGPPeerOptions{
			{RemoteAddress: peerAddr("192.0.2.10"), RemoteAS: 65002, BGPAnnouncementOptions: base},
			{
				RemoteAddress: peerAddr("192.0.2.11"), RemoteAS: 65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:        base.Prefixes,
					ExcludePrefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/25")},
				},
			},
			{
				RemoteAddress: peerAddr("192.0.2.12"), RemoteAS: 65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:          base.Prefixes,
					AllowDefaultRoute: &allowDef,
				},
			},
			{
				RemoteAddress: peerAddr("192.0.2.13"), RemoteAS: 65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:    base.Prefixes,
					MaxPrefixes: &max10,
				},
			},
			{
				RemoteAddress: peerAddr("192.0.2.14"), RemoteAS: 65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:            base.Prefixes,
					MinIPv4PrefixLength: func() *uint8 { v := uint8(8); return &v }(),
				},
			},
			{
				RemoteAddress: peerAddr("192.0.2.15"), RemoteAS: 65002,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: base.Prefixes,
					Families: badoption.Listable[string]{"ipv4", "ipv6"},
					NextHop:  badoption.Listable[netip.Addr]{netip.MustParseAddr("2001:db8::1")},
				},
			},
		}
		svc := newSvc(t, peers)
		assert.Len(t, svc.groups, len(peers))
	})
}

func TestMergeAnnouncementOptions_AllFieldsIndependentAndZeroOverride(t *testing.T) {
	u32 := func(v uint32) *uint32 { return &v }
	u8 := func(v uint8) *uint8 { return &v }
	bptr := func(v bool) *bool { return &v }
	dptr := func(d time.Duration) *badoption.Duration { v := badoption.Duration(d); return &v }

	base := option.BGPAnnouncementOptions{
		RuleSet:             badoption.Listable[string]{"rs-a"},
		Prefixes:            badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
		ExcludeRuleSet:      badoption.Listable[string]{"rs-exc"},
		ExcludePrefixes:     badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.128/25")},
		NextHop:             badoption.Listable[netip.Addr]{netip.MustParseAddr("192.0.2.1")},
		Families:            badoption.Listable[string]{"ipv4", "ipv6"},
		Origin:              "egp",
		MED:                 u32(100),
		LocalPref:           u32(200),
		Communities:         badoption.Listable[string]{"65001:1"},
		LargeCommunities:    badoption.Listable[string]{"65001:1:2"},
		AllowDefaultRoute:   bptr(true),
		MaxPrefixes:         u32(500),
		MinIPv4PrefixLength: u8(24),
		MaxIPv4PrefixLength: u8(28),
		MinIPv6PrefixLength: u8(48),
		MaxIPv6PrefixLength: u8(64),
		HoldTime:            dptr(60 * time.Second),
		ConnectRetryTime:    dptr(10 * time.Second),
		IdleHoldTime:        dptr(15 * time.Second),
	}

	t.Run("omitted override inherits every base field on iBGP and drops local_pref on eBGP", func(t *testing.T) {
		ibgp := mergeAnnouncementOptions(base, option.BGPAnnouncementOptions{}, true)
		assert.Equal(t, base, ibgp)

		ebgp := mergeAnnouncementOptions(base, option.BGPAnnouncementOptions{}, false)
		assert.Nil(t, ebgp.LocalPref)
		ebgp.LocalPref = base.LocalPref
		assert.Equal(t, base, ebgp)
	})

	t.Run("setting prefixes alone keeps inherited rule_set", func(t *testing.T) {
		got := mergeAnnouncementOptions(base, option.BGPAnnouncementOptions{
			Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("203.0.113.0/24")},
		}, false)
		assert.Equal(t, base.RuleSet, got.RuleSet)
		assert.Equal(t, badoption.Listable[netip.Prefix]{netip.MustParsePrefix("203.0.113.0/24")}, got.Prefixes)
	})

	t.Run("explicit empty slices clear every list field and explicit scalar zeros override base", func(t *testing.T) {
		got := mergeAnnouncementOptions(base, option.BGPAnnouncementOptions{
			RuleSet:             badoption.Listable[string]{},
			Prefixes:            badoption.Listable[netip.Prefix]{},
			ExcludeRuleSet:      badoption.Listable[string]{},
			ExcludePrefixes:     badoption.Listable[netip.Prefix]{},
			NextHop:             badoption.Listable[netip.Addr]{},
			Families:            badoption.Listable[string]{},
			Origin:              "incomplete",
			MED:                 u32(0),
			LocalPref:           u32(0),
			Communities:         badoption.Listable[string]{},
			LargeCommunities:    badoption.Listable[string]{},
			AllowDefaultRoute:   bptr(false),
			MaxPrefixes:         u32(10),
			MinIPv4PrefixLength: u8(0),
			MaxIPv4PrefixLength: u8(0),
			MinIPv6PrefixLength: u8(0),
			MaxIPv6PrefixLength: u8(0),
			HoldTime:            dptr(0),
			ConnectRetryTime:    dptr(0),
			IdleHoldTime:        dptr(0),
		}, true)

		assert.Empty(t, got.RuleSet)
		assert.Empty(t, got.Prefixes)
		assert.Empty(t, got.ExcludeRuleSet)
		assert.Empty(t, got.ExcludePrefixes)
		assert.Empty(t, got.NextHop)
		assert.Empty(t, got.Families)
		assert.Equal(t, "incomplete", got.Origin)
		assert.Equal(t, uint32(0), *got.MED)
		assert.Equal(t, uint32(0), *got.LocalPref)
		assert.Empty(t, got.Communities)
		assert.Empty(t, got.LargeCommunities)
		assert.False(t, *got.AllowDefaultRoute)
		assert.Equal(t, uint32(10), *got.MaxPrefixes)
		assert.Equal(t, uint8(0), *got.MinIPv4PrefixLength)
		assert.Equal(t, uint8(0), *got.MaxIPv4PrefixLength)
		assert.Equal(t, uint8(0), *got.MinIPv6PrefixLength)
		assert.Equal(t, uint8(0), *got.MaxIPv6PrefixLength)
		assert.Equal(t, badoption.Duration(0), *got.HoldTime)
		assert.Equal(t, badoption.Duration(0), *got.ConnectRetryTime)
		assert.Equal(t, badoption.Duration(0), *got.IdleHoldTime)
	})
}

func TestPeerController_CapabilitiesAndOpenNegotiation(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	peerCfg := corebgp.PeerConfig{
		RemoteAddress: netip.MustParseAddr("192.0.2.2"),
		LocalAS:       65001,
		RemoteAS:      65002,
	}
	rid := netip.MustParseAddr("192.0.2.2")
	capV4 := corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, corebgp.SAFI_UNICAST)
	capV6 := corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV6, corebgp.SAFI_UNICAST)
	capV4Multicast := corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, 2)

	t.Run("GetCapabilities advertises configured unicast families", func(t *testing.T) {
		c4 := newPeerController(logger, resolvedPeerConfig{ipv4: true})
		assert.Equal(t, []corebgp.Capability{capV4}, c4.GetCapabilities(peerCfg))

		c6 := newPeerController(logger, resolvedPeerConfig{ipv6: true})
		assert.Equal(t, []corebgp.Capability{capV6}, c6.GetCapabilities(peerCfg))

		cDual := newPeerController(logger, resolvedPeerConfig{ipv4: true, ipv6: true})
		assert.Equal(t, []corebgp.Capability{capV4, capV6}, cDual.GetCapabilities(peerCfg))
	})

	t.Run("incompatible families return Unsupported Capability with requested MP capabilities", func(t *testing.T) {
		c6 := newPeerController(logger, resolvedPeerConfig{ipv6: true})
		notif := c6.OnOpenMessage(peerCfg, rid, []corebgp.Capability{capV4})
		require.NotNil(t, notif)
		assert.Equal(t, corebgp.NOTIF_CODE_OPEN_MESSAGE_ERR, notif.Code)
		assert.Equal(t, corebgp.NOTIF_SUBCODE_UNSUPPORTED_CAPABILITY, notif.Subcode)
		assert.Equal(t, []byte{1, 4, 0, 2, 0, 1}, notif.Data)
	})

	t.Run("non-unicast SAFI alone is ignored and rejected as Unsupported Capability", func(t *testing.T) {
		c4 := newPeerController(logger, resolvedPeerConfig{ipv4: true})
		notif := c4.OnOpenMessage(peerCfg, rid, []corebgp.Capability{capV4Multicast})
		require.NotNil(t, notif)
		assert.Equal(t, corebgp.NOTIF_CODE_OPEN_MESSAGE_ERR, notif.Code)
		assert.Equal(t, corebgp.NOTIF_SUBCODE_UNSUPPORTED_CAPABILITY, notif.Subcode)
		assert.Equal(t, []byte{1, 4, 0, 1, 0, 1}, notif.Data)
	})

	t.Run("partial family overlap negotiates only common family", func(t *testing.T) {
		cDual := newPeerController(logger, resolvedPeerConfig{ipv4: true, ipv6: true})
		notif := cDual.OnOpenMessage(peerCfg, rid, []corebgp.Capability{capV4})
		assert.Nil(t, notif)
		assert.True(t, cDual.negotiatedIPv4)
		assert.False(t, cDual.negotiatedIPv6)
	})

	t.Run("no MP capability from remote implicitly negotiates IPv4 unicast", func(t *testing.T) {
		c4 := newPeerController(logger, resolvedPeerConfig{ipv4: true})
		notif := c4.OnOpenMessage(peerCfg, rid, nil)
		assert.Nil(t, notif)
		assert.True(t, c4.negotiatedIPv4)
		assert.False(t, c4.negotiatedIPv6)

		c6 := newPeerController(logger, resolvedPeerConfig{ipv6: true})
		notif6 := c6.OnOpenMessage(peerCfg, rid, nil)
		require.NotNil(t, notif6)
		assert.Equal(t, corebgp.NOTIF_SUBCODE_UNSUPPORTED_CAPABILITY, notif6.Subcode)
	})
}

func TestPeerController_SendDeltaMakeBeforeBreakOrder(t *testing.T) {
	attrs, err := encodeRouteAttributes(routeAttributes{
		origin:      0,
		localAS:     65001,
		ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
		ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
	})
	require.NoError(t, err)

	ctrl := newPeerController(log.NewNOPFactory().Logger(), resolvedPeerConfig{
		remoteAddr:   netip.MustParseAddr("192.0.2.2"),
		ipv4:         true,
		ipv6:         true,
		encodedAttrs: attrs,
	})

	prev, err := buildPrefixSnapshot(nil, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("2001:db8:0::/48"),
	}, nil, nil, defaultTestPolicy())
	require.NoError(t, err)

	next, err := buildPrefixSnapshot(nil, []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/23"),
		netip.MustParsePrefix("2001:db8::/47"),
	}, nil, nil, defaultTestPolicy())
	require.NoError(t, err)

	writer := &recordingUpdateWriter{}
	sess := &peerSession{controller: ctrl, writer: writer, ipv4: true, ipv6: true}
	added, removed, err := ctrl.sendDelta(sess, prev, next, make([]byte, 0, maxUpdateBodyLen))
	require.NoError(t, err)
	assert.Equal(t, 2, added)
	assert.Equal(t, 2, removed)
	require.Len(t, writer.updates, 4, "expected v4 announce, v4 withdraw, v6 announce, v6 withdraw")

	decoder := newTestUpdateDecoder()
	u0, u1, u2, u3 := &decodedUpdate{}, &decodedUpdate{}, &decodedUpdate{}, &decodedUpdate{}
	require.NoError(t, decoder.Decode(u0, writer.updates[0]))
	require.NoError(t, decoder.Decode(u1, writer.updates[1]))
	require.NoError(t, decoder.Decode(u2, writer.updates[2]))
	require.NoError(t, decoder.Decode(u3, writer.updates[3]))

	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/23")}, u0.nlri, "IPv4 announce must precede IPv4 withdraw")
	assert.Empty(t, u0.withdrawn)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}, u1.withdrawn, "IPv4 withdraw must follow IPv4 announce")
	assert.Empty(t, u1.nlri)

	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("2001:db8::/47")}, u2.ipv6NLRI, "IPv6 announce must precede IPv6 withdraw")
	assert.Empty(t, u2.ipv6Withdrawn)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("2001:db8:0::/48")}, u3.ipv6Withdrawn, "IPv6 withdraw must follow IPv6 announce")
	assert.Empty(t, u3.ipv6NLRI)
}

type recordingWarnLogger struct {
	log.ContextLogger
	warnings []string
	debugs   []string
}

type fakeNetworkManager struct {
	adapter.NetworkManager
	finder        control.InterfaceFinder
	autoDetect    bool
	autoDetectF   control.Func
	defaultOpts   adapter.NetworkOptions
	autoRedirMark uint32
	autoRedirF    control.Func
}

func (f *fakeNetworkManager) InterfaceFinder() control.InterfaceFinder { return f.finder }
func (f *fakeNetworkManager) AutoDetectInterface() bool                { return f.autoDetect }
func (f *fakeNetworkManager) AutoDetectInterfaceFunc() control.Func    { return f.autoDetectF }
func (f *fakeNetworkManager) DefaultOptions() adapter.NetworkOptions   { return f.defaultOpts }
func (f *fakeNetworkManager) AutoRedirectOutputMark() uint32           { return f.autoRedirMark }
func (f *fakeNetworkManager) AutoRedirectOutputMarkFunc() control.Func { return f.autoRedirF }

type noopRawConn struct{}

func (noopRawConn) Control(fn func(fd uintptr)) error { fn(0); return nil }
func (noopRawConn) Read(fn func(fd uintptr) bool) error {
	return nil
}
func (noopRawConn) Write(fn func(fd uintptr) bool) error {
	return nil
}

func (l *recordingWarnLogger) Warn(args ...any) {
	l.warnings = append(l.warnings, fmt.Sprint(args...))
}

func (l *recordingWarnLogger) Debug(args ...any) {
	l.debugs = append(l.debugs, fmt.Sprint(args...))
}

func TestNewCoreBGPLoggerRoutingAndFormatGroupPeers(t *testing.T) {
	t.Run("routes errors damping and inbound rejections to Warn and routine transitions to Debug", func(t *testing.T) {
		logger := &recordingWarnLogger{ContextLogger: log.NewNOPFactory().Logger()}
		cbLogger := (&Service{logger: logger}).newCoreBGPLogger()

		cbLogger("[127.0.0.1] FSM-out dial error: connection refused")
		cbLogger("[127.0.0.1] damping peer for 1m0s")
		cbLogger("[127.0.0.1] rejecting inbound connection from unknown peer")
		cbLogger("[127.0.0.1] FSM-out transition openConfirm => established")

		assert.Len(t, logger.warnings, 3, "error, damping, and inbound rejection messages must route to Warn")
		assert.Len(t, logger.debugs, 1, "routine FSM transition must route to Debug with zero Warn logs")
	})

	t.Run("formatGroupPeers formats single and multiple peer addresses", func(t *testing.T) {
		single := formatGroupPeers([]*peerController{
			{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1")}},
		})
		assert.Equal(t, "peer 127.0.0.1", single)

		multi := formatGroupPeers([]*peerController{
			{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1")}},
			{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("2001:db8::2")}},
		})
		assert.Equal(t, "peers 127.0.0.1, 2001:db8::2", multi)
	})
}

func TestPeerController_HandleInboundUpdateIgnoresEoRAndWarnsOnceOnNonEoR(t *testing.T) {
	logger := &recordingWarnLogger{ContextLogger: log.NewNOPFactory().Logger()}
	sess := &peerSession{
		controller: &peerController{logger: logger},
	}
	peer := corebgp.PeerConfig{RemoteAddress: netip.MustParseAddr("127.0.0.1")}

	// IPv4 and IPv6 End-of-RIB markers must emit zero warnings.
	assert.Nil(t, sess.handleInboundUpdate(peer, []byte{0x00, 0x00, 0x00, 0x00}))
	assert.Nil(t, sess.handleInboundUpdate(peer, []byte{
		0x00, 0x00, // withdrawn len = 0
		0x00, 0x06, // path attr len = 6
		0x80, 15, 3, 0, 2, 1, // MP_UNREACH_NLRI IPv6 unicast empty
	}))
	assert.Empty(t, logger.warnings, "End-of-RIB markers must not emit inbound UPDATE warnings")

	// Non-EoR inbound UPDATEs must emit exactly one warning per session.
	nonEoR := []byte{
		0x00, 0x00,
		0x00, 0x14,
		0x40, 0x01, 0x01, 0x00,
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xea,
		0x40, 0x03, 0x04, 192, 0, 2, 254,
		0x18, 198, 51, 100,
	}
	assert.Nil(t, sess.handleInboundUpdate(peer, nonEoR))
	assert.Nil(t, sess.handleInboundUpdate(peer, nonEoR))
	require.Len(t, logger.warnings, 1, "repeated non-EoR inbound UPDATEs must warn once per session")
	assert.Contains(t, logger.warnings[0], "ignoring inbound UPDATE from peer 127.0.0.1")
}

func TestSocketOptionsAndControlHooks(t *testing.T) {
	t.Run("setSocketTTL sets IP_TTL on IPv4 and IPV6_UNICAST_HOPS on IPv6", func(t *testing.T) {
		if !platformSupportsTTL {
			t.Skip("platform does not support TTL socket options")
		}

		// IPv4 socket check via real loopback dialer Control.
		lis4, err := net.Listen("tcp4", "127.0.0.1:0")
		require.NoError(t, err)
		defer lis4.Close()
		go func() {
			if c, acceptErr := lis4.Accept(); acceptErr == nil {
				_ = c.Close()
			}
		}()

		ctrl4 := buildDialerControl(resolvedPeerConfig{
			remoteAddr: netip.MustParseAddr("127.0.0.1"),
			ttl:        7,
		}, nil)
		require.NotNil(t, ctrl4)

		d4 := &net.Dialer{Control: ctrl4}
		conn4, err := d4.Dial("tcp4", lis4.Addr().String())
		require.NoError(t, err)
		defer conn4.Close()

		raw4, err := conn4.(*net.TCPConn).SyscallConn()
		require.NoError(t, err)
		var gotTTL4 int
		var getErr4 error
		require.NoError(t, raw4.Control(func(fd uintptr) {
			gotTTL4, getErr4 = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_TTL)
		}))
		require.NoError(t, getErr4)
		assert.Equal(t, 7, gotTTL4)

		// IPv6 socket check via real loopback dialer Control.
		lis6, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		defer lis6.Close()
		go func() {
			if c, acceptErr := lis6.Accept(); acceptErr == nil {
				_ = c.Close()
			}
		}()

		ctrl6 := buildDialerControl(resolvedPeerConfig{
			remoteAddr: netip.MustParseAddr("::1"),
			ttl:        11,
		}, nil)
		require.NotNil(t, ctrl6)

		d6 := &net.Dialer{Control: ctrl6}
		conn6, err := d6.Dial("tcp6", lis6.Addr().String())
		require.NoError(t, err)
		defer conn6.Close()

		raw6, err := conn6.(*net.TCPConn).SyscallConn()
		require.NoError(t, err)
		var gotTTL6 int
		var getErr6 error
		require.NoError(t, raw6.Control(func(fd uintptr) {
			gotTTL6, getErr6 = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS)
		}))
		require.NoError(t, getErr6)
		assert.Equal(t, 11, gotTTL6)
	})

	t.Run("buildDialerControl and buildListenerControl return nil when unset and non-nil when configured", func(t *testing.T) {
		assert.Nil(t, buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1")}, nil))
		assert.NotNil(t, buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1"), bindInterface: "lo0"}, nil))
		assert.NotNil(t, buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1"), md5Password: "secret"}, nil))

		pNoMD5 := newPeerController(log.NewNOPFactory().Logger(), resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1")})
		pWithMD5 := newPeerController(log.NewNOPFactory().Logger(), resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1"), md5Password: "secret"})
		v4Any := netip.IPv4Unspecified()
		assert.Nil(t, buildListenerControl(v4Any, "", 0, []*peerController{pNoMD5}, nil))
		assert.NotNil(t, buildListenerControl(v4Any, "lo0", 0, []*peerController{pNoMD5}, nil))
		assert.NotNil(t, buildListenerControl(v4Any, "", 0, []*peerController{pWithMD5}, nil))
		if runtime.GOOS == "linux" {
			assert.NotNil(t, buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("127.0.0.1"), routingMark: 1}, nil))
			assert.NotNil(t, buildListenerControl(v4Any, "", 1, []*peerController{pNoMD5}, nil))
		}
	})

	t.Run("listenerNetwork, listenerAcceptsPeer, compatibleMD5Peers, and buildListenerControl wrapping", func(t *testing.T) {
		v4Any := netip.IPv4Unspecified()
		v4Loop := netip.MustParseAddr("127.0.0.1")
		v6Any := netip.IPv6Unspecified()
		v6Loop := netip.MustParseAddr("::1")
		peerV4 := netip.MustParseAddr("192.0.2.10")
		peerV6 := netip.MustParseAddr("2001:db8::10")

		assert.Equal(t, "tcp4", listenerNetwork(v4Any))
		assert.Equal(t, "tcp4", listenerNetwork(v4Loop))
		assert.Equal(t, "tcp6", listenerNetwork(v6Loop))
		assert.Equal(t, "tcp", listenerNetwork(v6Any))

		acceptCases := []struct {
			listen netip.Addr
			peer   netip.Addr
			want   bool
		}{
			{v4Any, peerV4, true},
			{v4Any, peerV6, false},
			{v4Loop, peerV4, true},
			{v4Loop, peerV6, false},
			{v6Loop, peerV4, false},
			{v6Loop, peerV6, true},
			{v6Any, peerV4, true},
			{v6Any, peerV6, true},
		}
		for _, tc := range acceptCases {
			assert.Equal(t, tc.want, listenerAcceptsPeer(tc.listen, tc.peer),
				"listenerAcceptsPeer(%s, %s)", tc.listen, tc.peer)
		}

		pV4 := &peerController{cfg: resolvedPeerConfig{remoteAddr: peerV4, md5Password: "secret4"}}
		pV6 := &peerController{cfg: resolvedPeerConfig{remoteAddr: peerV6, md5Password: "secret6"}}
		pPlain := &peerController{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.11")}}
		all := []*peerController{pV4, pV6, pPlain}

		assert.Len(t, compatibleMD5Peers(v4Any, all), 1)
		assert.Equal(t, peerV4, compatibleMD5Peers(v4Any, all)[0].remoteAddr)
		assert.Len(t, compatibleMD5Peers(v6Loop, all), 1)
		assert.Equal(t, peerV6, compatibleMD5Peers(v6Loop, all)[0].remoteAddr)
		assert.Len(t, compatibleMD5Peers(v6Any, all), 2)

		// IPv6-only MD5 peer on IPv4 listener yields nil listener control (no incompatible MD5 hook).
		assert.Nil(t, buildListenerControl(v4Any, "", 0, []*peerController{pV6}, nil))

		// Listener control wraps MD5 errors with the option name and peer address.
		md5LisCtrl := buildListenerControl(v4Any, "", 0, []*peerController{pV4}, nil)
		require.NotNil(t, md5LisCtrl)
		err := md5LisCtrl("tcp4", "0.0.0.0:179", noopRawConn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "md5_password for 192.0.2.10")

		// Listener control wraps bind_interface errors with the option name.
		ctrl := buildListenerControl(v4Any, "no-such-bgp-iface-999", 0, nil, nil)
		require.NotNil(t, ctrl)
		lc := net.ListenConfig{Control: ctrl}
		lis, err := lc.Listen(context.Background(), "tcp4", "192.0.2.1:0")
		if lis != nil {
			_ = lis.Close()
		}
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bind_interface no-such-bgp-iface-999")
	})

	t.Run("NetworkManager defaults inherit with explicit overrides and auto_redirect checks", func(t *testing.T) {
		var autoDetectCalls, autoRedirectCalls int
		nm := &fakeNetworkManager{
			finder:      control.NewDefaultInterfaceFinder(),
			autoDetect:  true,
			autoDetectF: func(network, address string, conn syscall.RawConn) error { autoDetectCalls++; return nil },
			autoRedirF:  func(network, address string, conn syscall.RawConn) error { autoRedirectCalls++; return nil },
		}

		// Dialer without bind_interface or local_address inherits auto_detect_interface and auto_redirect output mark.
		dialFn := buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.1")}, nm)
		require.NotNil(t, dialFn)
		require.NoError(t, dialFn("tcp4", "192.0.2.1:179", nil))
		assert.Equal(t, 1, autoDetectCalls)
		assert.Equal(t, 1, autoRedirectCalls)

		// Explicit local_address disables auto_detect_interface while keeping auto_redirect output mark.
		autoDetectCalls, autoRedirectCalls = 0, 0
		dialWithLocal := buildDialerControl(resolvedPeerConfig{
			remoteAddr: netip.MustParseAddr("192.0.2.1"),
			localAddr:  netip.MustParseAddr("192.0.2.2"),
		}, nm)
		require.NotNil(t, dialWithLocal)
		require.NoError(t, dialWithLocal("tcp4", "192.0.2.1:179", nil))
		assert.Equal(t, 0, autoDetectCalls, "explicit local_address must not invoke auto_detect_interface")
		assert.Equal(t, 1, autoRedirectCalls)

		// Explicit bind_interface overrides both default_interface and auto_detect_interface;
		// explicit local_address also disables default_interface on outbound dials.
		nmDefaultIface := &fakeNetworkManager{
			finder:      control.NewDefaultInterfaceFinder(),
			defaultOpts: adapter.NetworkOptions{BindInterface: "no-such-default-iface"},
		}
		defDial := buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.1")}, nmDefaultIface)
		require.NotNil(t, defDial)
		err := defDial("tcp4", "192.0.2.1:179", noopRawConn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "default_interface no-such-default-iface")
		assert.Nil(t, buildDialerControl(resolvedPeerConfig{
			remoteAddr: netip.MustParseAddr("192.0.2.1"),
			localAddr:  netip.MustParseAddr("192.0.2.2"),
		}, nmDefaultIface), "explicit local_address must disable route.default_interface on outbound dialer")

		autoDetectCalls = 0
		nmBothIface := &fakeNetworkManager{
			finder:      control.NewDefaultInterfaceFinder(),
			autoDetect:  true,
			autoDetectF: func(network, address string, conn syscall.RawConn) error { autoDetectCalls++; return nil },
			defaultOpts: adapter.NetworkOptions{BindInterface: "no-such-default-iface"},
		}
		overrideDial := buildDialerControl(resolvedPeerConfig{
			remoteAddr:    netip.MustParseAddr("192.0.2.1"),
			bindInterface: "no-such-explicit-iface",
		}, nmBothIface)
		require.NotNil(t, overrideDial)
		err = overrideDial("tcp4", "192.0.2.1:179", noopRawConn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bind_interface no-such-explicit-iface")
		assert.Equal(t, 0, autoDetectCalls, "explicit bind_interface must suppress auto_detect_interface")

		// Listener inherits default_interface only when listen address is unspecified.
		unspecLis := buildListenerControl(netip.IPv4Unspecified(), "", 0, nil, nmDefaultIface)
		require.NotNil(t, unspecLis)
		err = unspecLis("tcp4", "0.0.0.0:179", noopRawConn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "default_interface no-such-default-iface")
		assert.Nil(t, buildListenerControl(netip.MustParseAddr("127.0.0.1"), "", 0, nil, nmDefaultIface))

		// Negative control: route.default_mark without tun.auto_redirect does not report a conflict.
		nmDefaultMarkOnly := &fakeNetworkManager{
			finder:      control.NewDefaultInterfaceFinder(),
			defaultOpts: adapter.NetworkOptions{RoutingMark: 0x100},
		}
		assert.NoError(t, validateAutoRedirectMarkConflict(0, nil, nmDefaultMarkOnly))
		defMarkOnlyDial := buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.1")}, nmDefaultMarkOnly)
		require.NotNil(t, defMarkOnlyDial)
		if err := defMarkOnlyDial("tcp4", "192.0.2.1:179", noopRawConn{}); err != nil {
			assert.NotContains(t, err.Error(), "tun.auto_redirect")
		}
		defMarkOnlyLis := buildListenerControl(netip.IPv4Unspecified(), "", 0, nil, nmDefaultMarkOnly)
		require.NotNil(t, defMarkOnlyLis)
		if err := defMarkOnlyLis("tcp4", "0.0.0.0:179", noopRawConn{}); err != nil {
			assert.NotContains(t, err.Error(), "tun.auto_redirect")
		}

		// Negative control: tun.auto_redirect with zero routing_mark and zero default_mark reports no conflict.
		nmAutoRedirNoMark := &fakeNetworkManager{
			finder:        control.NewDefaultInterfaceFinder(),
			autoRedirMark: 0x200,
			autoRedirF:    func(network, address string, conn syscall.RawConn) error { return nil },
		}
		assert.NoError(t, validateAutoRedirectMarkConflict(0, []*peerController{{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.2")}}}, nmAutoRedirNoMark))
		err = validateAutoRedirectMarkConflict(0x300, nil, nmAutoRedirNoMark)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "routing_mark")
		assert.Contains(t, err.Error(), "tun.auto_redirect")

		// default_mark and explicit routing_mark report conflicts when tun.auto_redirect is active.
		nmAutoRedir := &fakeNetworkManager{
			finder:        control.NewDefaultInterfaceFinder(),
			defaultOpts:   adapter.NetworkOptions{RoutingMark: 0x100},
			autoRedirMark: 0x200,
			autoRedirF:    func(network, address string, conn syscall.RawConn) error { autoRedirectCalls++; return nil },
		}
		defMarkDial := buildDialerControl(resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.1")}, nmAutoRedir)
		require.NotNil(t, defMarkDial)
		err = defMarkDial("tcp4", "192.0.2.1:179", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "route.default_mark")
		assert.Contains(t, err.Error(), "tun.auto_redirect")

		explicitMarkLis := buildListenerControl(netip.IPv4Unspecified(), "", 0x300, nil, nmAutoRedir)
		require.NotNil(t, explicitMarkLis)
		err = explicitMarkLis("tcp4", "0.0.0.0:179", nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "routing_mark")
		assert.Contains(t, err.Error(), "tun.auto_redirect")

		// Active-only service startup must fail immediately when tun.auto_redirect conflicts with routing_mark or default_mark.
		activeOnlySvc := &Service{
			routerID: netip.MustParseAddr("192.0.2.1"),
			network:  nmAutoRedir,
			peers:    []*peerController{{cfg: resolvedPeerConfig{remoteAddr: netip.MustParseAddr("192.0.2.2")}}},
		}
		err = activeOnlySvc.startServer(&adapter.Scope{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "route.default_mark")
		assert.Contains(t, err.Error(), "tun.auto_redirect")

		activeOnlySvc.peers[0].cfg.routingMark = 0x300
		err = activeOnlySvc.startServer(&adapter.Scope{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "routing_mark")
		assert.Contains(t, err.Error(), "tun.auto_redirect")
	})

	t.Run("non-Linux rejects md5_password and routing_mark", func(t *testing.T) {
		if runtime.GOOS == "linux" {
			t.Skip("platform guard test is for non-Linux hosts")
		}
		rid := badoption.Addr(netip.MustParseAddr("192.0.2.1"))
		raddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
		baseOpts := option.BGPServiceOptions{
			RouterID: &rid,
			LocalAS:  65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{
				Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
			},
			Peers: []option.BGPPeerOptions{{RemoteAddress: &raddr, RemoteAS: 65002}},
		}

		md5Opts := baseOpts
		md5Opts.Peers = []option.BGPPeerOptions{{RemoteAddress: &raddr, RemoteAS: 65002, MD5Password: "secret"}}
		_, err := NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-md5", md5Opts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "md5_password")

		svcMarkOpts := baseOpts
		svcMarkOpts.RoutingMark = 42
		_, err = NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-svc-mark", svcMarkOpts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "routing_mark")

		peerMarkOpts := baseOpts
		peerMarkOpts.Peers = []option.BGPPeerOptions{{RemoteAddress: &raddr, RemoteAS: 65002, RoutingMark: 42}}
		_, err = NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-peer-mark", peerMarkOpts)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "routing_mark")
	})
}

func TestResolvePeerOptions_DocumentedDefaultsAndStartErrors(t *testing.T) {
	t.Run("documented defaults apply when optional fields are omitted", func(t *testing.T) {
		rid := badoption.Addr(netip.MustParseAddr("192.0.2.1"))
		listen := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
		raddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
		laddr := badoption.Addr(netip.MustParseAddr("192.0.2.9"))

		svcIface, err := NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-defaults", option.BGPServiceOptions{
			RouterID: &rid,
			LocalAS:  65001,
			Listen:   &listen,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{
				Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
			},
			Peers: []option.BGPPeerOptions{
				{
					RemoteAddress: &raddr,
					LocalAddress:  &laddr,
					RemoteAS:      65001, // iBGP -> default local_pref 100
				},
			},
		})
		require.NoError(t, err)
		svc := svcIface.(*Service)
		assert.Equal(t, netip.MustParseAddrPort("127.0.0.1:179"), svc.listenAddr)
		require.Len(t, svc.peers, 1)
		cfg := svc.peers[0].cfg
		assert.Equal(t, uint16(179), cfg.remotePort)
		assert.Equal(t, uint16(90), cfg.holdTimeSeconds)
		assert.Equal(t, int64(5*time.Second), cfg.connectRetryTime)
		assert.Equal(t, int64(5*time.Second), cfg.idleHoldTime)
		assert.Equal(t, DefaultMaxPrefixes, svc.groups[0].policy.maxPrefixes)

		// Verify wire attributes encode default iBGP local_pref=100 and local_address IPv4 next_hop fallback.
		w := &recordingUpdateWriter{}
		p := newIPv4AnnouncePacker(w, cfg.encodedAttrs.ipv4Attrs, make([]byte, 0, maxUpdateBodyLen))
		require.NoError(t, p.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 24}))
		require.NoError(t, p.flush())
		u := &decodedUpdate{}
		require.NoError(t, newTestUpdateDecoder().Decode(u, w.updates[0]))
		assert.True(t, u.hasLocalPref)
		assert.Equal(t, uint32(100), u.localPref)
		assert.Equal(t, netip.MustParseAddr("192.0.2.9"), u.nextHop)
	})

	t.Run("StartStateInitialize rejects missing router in context when rule_set is configured", func(t *testing.T) {
		rid := badoption.Addr(netip.MustParseAddr("192.0.2.1"))
		raddr := badoption.Addr(netip.MustParseAddr("127.0.0.1"))
		svc, err := NewService(context.Background(), log.NewNOPFactory().Logger(), "bgp-no-router", option.BGPServiceOptions{
			RouterID: &rid,
			LocalAS:  65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{
				RuleSet: badoption.Listable[string]{"geo"},
			},
			Peers: []option.BGPPeerOptions{{RemoteAddress: &raddr, RemoteAS: 65002}},
		})
		require.NoError(t, err)
		err = svc.Start(adapter.StartStateInitialize, &adapter.Scope{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing router")
	})
}

func TestBuildPrefixSnapshot_OptionalRealSRSTempAllocations(t *testing.T) {
	srsPath := os.Getenv("SING_BOX_BGP_MEM_SRS")
	if srsPath == "" {
		t.Skip("set SING_BOX_BGP_MEM_SRS to a local .srs file to measure snapshot build allocations")
	}

	f, err := os.Open(srsPath)
	require.NoError(t, err)
	compat, err := srs.Read(f, false)
	require.NoError(t, f.Close())
	require.NoError(t, err)
	plain, err := compat.Upgrade()
	require.NoError(t, err)

	var includeSets []*netipx.IPSet
	for _, r := range plain.Rules {
		if r.DefaultOptions.IPSet != nil {
			includeSets = append(includeSets, r.DefaultOptions.IPSet)
		}
	}
	require.NotEmpty(t, includeSets)

	measure := func(name string, includeStatic, excludeStatic []netip.Prefix, ipv6 bool) {
		policy := defaultTestPolicy()
		policy.ipv6Enabled = ipv6
		// Warm up once, then measure TotalAlloc delta across 5 runs.
		snap, buildErr := buildPrefixSnapshot(includeSets, includeStatic, nil, excludeStatic, policy)
		require.NoError(t, buildErr)

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		const runs = 5
		for i := 0; i < runs; i++ {
			snap, buildErr = buildPrefixSnapshot(includeSets, includeStatic, nil, excludeStatic, policy)
			require.NoError(t, buildErr)
		}
		runtime.ReadMemStats(&after)
		allocPerBuild := (after.TotalAlloc - before.TotalAlloc) / runs
		retainedBytes := len(snap.ipv4)*5 + len(snap.ipv6)*17
		t.Logf("BUILD_ALLOC scenario=%s ipv4=%d ipv6=%d alloc_bytes_per_build=%d retained_slice_bytes=%d",
			name, len(snap.ipv4), len(snap.ipv6), allocPerBuild, retainedBytes)
	}

	exampleInc := []netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")}
	exampleExc := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}

	measure("fast_path_ipv4", nil, nil, false)
	measure("fast_path_dualstack", nil, nil, true)
	measure("example_policy_ipv4", exampleInc, exampleExc, false)
	measure("example_policy_dualstack", exampleInc, exampleExc, true)
}
