//go:build with_bgp

package bgp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
					MinIPv4PrefixLength: 8,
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
