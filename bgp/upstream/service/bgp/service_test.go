//go:build with_bgp

package bgp_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/schema"
	"github.com/sagernet/sing-box/service/bgp"
	sjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// localBGPPeer runs a real corebgp.Server on loopback and records every
// announced and withdrawn prefix, path attributes, and End-of-RIB markers.
type localBGPPeer struct {
	server *corebgp.Server
	port   uint16
	doneCh chan struct{}
	plugin *testPeerPlugin
}

type peerRouteRecord struct {
	asPath           []uint32
	nextHop          netip.Addr
	origin           uint8
	med              uint32
	hasMED           bool
	localPref        uint32
	hasLP            bool
	communities      []uint32
	largeCommunities corebgp.LargeCommunitiesPathAttr
}

type testPeerPlugin struct {
	ipv4 bool
	ipv6 bool

	mu               sync.Mutex
	establishedCount int
	closedCount      int
	ipv4RIB          map[netip.Prefix]peerRouteRecord
	ipv6RIB          map[netip.Prefix]peerRouteRecord
	ipv4Announces    map[netip.Prefix]int
	ipv4Withdraws    map[netip.Prefix]int
	ipv6Announces    map[netip.Prefix]int
	ipv6Withdraws    map[netip.Prefix]int
	events           []string
	ipv4EoRCount     int
	ipv6EoRCount     int
	writer           corebgp.UpdateMessageWriter
	decoder          *corebgp.UpdateDecoder[*peerDecodedUpdate]
}

type peerDecodedUpdate struct {
	withdrawn        []netip.Prefix
	origin           uint8
	asPath           []uint32
	nextHop          netip.Addr
	med              uint32
	hasMED           bool
	localPref        uint32
	hasLP            bool
	communities      []uint32
	largeCommunities corebgp.LargeCommunitiesPathAttr
	nlri             []netip.Prefix
	ipv6NextHops     []netip.Addr
	ipv6NLRI         []netip.Prefix
	ipv6Withdrawn    []netip.Prefix
	sawIPv6Unreach   bool
}

func newTestPeerPlugin(ipv4, ipv6 bool) *testPeerPlugin {
	reachFn := corebgp.NewMPReachNLRIDecodeFn[*peerDecodedUpdate](
		func(u *peerDecodedUpdate, afi uint16, safi uint8, nh, nlri []byte) error {
			if afi == corebgp.AFI_IPV6 && safi == corebgp.SAFI_UNICAST {
				nhs, err := corebgp.DecodeMPReachIPv6NextHops(nh)
				if err != nil {
					return err
				}
				prefixes, err := corebgp.DecodeMPIPv6Prefixes(nlri)
				if err != nil {
					return err
				}
				u.ipv6NextHops = nhs
				u.ipv6NLRI = prefixes
			}
			return nil
		},
	)
	unreachFn := corebgp.NewMPUnreachNLRIDecodeFn[*peerDecodedUpdate](
		func(u *peerDecodedUpdate, afi uint16, safi uint8, withdrawn []byte) error {
			if afi == corebgp.AFI_IPV6 && safi == corebgp.SAFI_UNICAST {
				u.sawIPv6Unreach = true
				prefixes, err := corebgp.DecodeMPIPv6Prefixes(withdrawn)
				if err != nil {
					return err
				}
				u.ipv6Withdrawn = prefixes
			}
			return nil
		},
	)
	decoder := corebgp.NewUpdateDecoder[*peerDecodedUpdate](
		corebgp.NewWithdrawnRoutesDecodeFn[*peerDecodedUpdate](func(u *peerDecodedUpdate, w []netip.Prefix) error {
			u.withdrawn = w
			return nil
		}),
		func(u *peerDecodedUpdate, code uint8, flags corebgp.PathAttrFlags, b []byte) error {
			switch code {
			case corebgp.PATH_ATTR_ORIGIN:
				var o corebgp.OriginPathAttr
				if err := o.Decode(flags, b); err != nil {
					return err
				}
				u.origin = uint8(o)
			case corebgp.PATH_ATTR_AS_PATH:
				var a corebgp.ASPathAttr
				if err := a.Decode(flags, b); err != nil {
					return err
				}
				u.asPath = a.ASSequence
			case corebgp.PATH_ATTR_NEXT_HOP:
				var nh corebgp.NextHopPathAttr
				if err := nh.Decode(flags, b); err != nil {
					return err
				}
				u.nextHop = netip.Addr(nh)
			case corebgp.PATH_ATTR_MED:
				var med corebgp.MEDPathAttr
				if err := med.Decode(flags, b); err != nil {
					return err
				}
				u.med = uint32(med)
				u.hasMED = true
			case corebgp.PATH_ATTR_LOCAL_PREF:
				var lp corebgp.LocalPrefPathAttr
				if err := lp.Decode(flags, b); err != nil {
					return err
				}
				u.localPref = uint32(lp)
				u.hasLP = true
			case corebgp.PATH_ATTR_COMMUNITY:
				var c corebgp.CommunitiesPathAttr
				if err := c.Decode(flags, b); err != nil {
					return err
				}
				u.communities = c
			case corebgp.PATH_ATTR_LARGE_COMMUNITY:
				var lc corebgp.LargeCommunitiesPathAttr
				if err := lc.Decode(flags, b); err != nil {
					return err
				}
				u.largeCommunities = lc
			case corebgp.PATH_ATTR_MP_REACH_NLRI:
				return reachFn(u, flags, b)
			case corebgp.PATH_ATTR_MP_UNREACH_NLRI:
				return unreachFn(u, flags, b)
			}
			return nil
		},
		corebgp.NewNLRIDecodeFn[*peerDecodedUpdate](func(u *peerDecodedUpdate, nlri []netip.Prefix) error {
			u.nlri = nlri
			return nil
		}),
	)
	return &testPeerPlugin{
		ipv4:          ipv4,
		ipv6:          ipv6,
		ipv4RIB:       make(map[netip.Prefix]peerRouteRecord),
		ipv6RIB:       make(map[netip.Prefix]peerRouteRecord),
		ipv4Announces: make(map[netip.Prefix]int),
		ipv4Withdraws: make(map[netip.Prefix]int),
		ipv6Announces: make(map[netip.Prefix]int),
		ipv6Withdraws: make(map[netip.Prefix]int),
		decoder:       decoder,
	}
}

func (p *testPeerPlugin) GetCapabilities(_ corebgp.PeerConfig) []corebgp.Capability {
	var caps []corebgp.Capability
	if p.ipv4 {
		caps = append(caps, corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, corebgp.SAFI_UNICAST))
	}
	if p.ipv6 {
		caps = append(caps, corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV6, corebgp.SAFI_UNICAST))
	}
	return caps
}

func (p *testPeerPlugin) OnOpenMessage(_ corebgp.PeerConfig, _ netip.Addr, _ []corebgp.Capability) *corebgp.Notification {
	return nil
}

func (p *testPeerPlugin) OnEstablished(_ corebgp.PeerConfig, writer corebgp.UpdateMessageWriter) corebgp.UpdateMessageHandler {
	p.mu.Lock()
	p.establishedCount++
	p.writer = writer
	p.mu.Unlock()
	return p.handleUpdate
}

func (p *testPeerPlugin) OnClose(_ corebgp.PeerConfig) {
	p.mu.Lock()
	p.closedCount++
	p.writer = nil
	p.mu.Unlock()
}

func (p *testPeerPlugin) handleUpdate(_ corebgp.PeerConfig, raw []byte) *corebgp.Notification {
	u := &peerDecodedUpdate{}
	if err := p.decoder.Decode(u, raw); err != nil {
		return corebgp.UpdateNotificationFromErr(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(raw) == 4 && raw[0] == 0 && raw[1] == 0 && raw[2] == 0 && raw[3] == 0 {
		p.ipv4EoRCount++
		return nil
	}
	if u.sawIPv6Unreach && len(u.ipv6Withdrawn) == 0 && len(u.ipv6NLRI) == 0 && len(u.nlri) == 0 && len(u.withdrawn) == 0 {
		p.ipv6EoRCount++
		return nil
	}
	for _, w := range u.withdrawn {
		delete(p.ipv4RIB, w)
		p.ipv4Withdraws[w]++
		p.events = append(p.events, "v4-withdraw:"+w.String())
	}
	for _, n := range u.nlri {
		p.ipv4RIB[n] = peerRouteRecord{
			asPath:           slices.Clone(u.asPath),
			nextHop:          u.nextHop,
			origin:           u.origin,
			med:              u.med,
			hasMED:           u.hasMED,
			localPref:        u.localPref,
			hasLP:            u.hasLP,
			communities:      slices.Clone(u.communities),
			largeCommunities: slices.Clone(u.largeCommunities),
		}
		p.ipv4Announces[n]++
		p.events = append(p.events, "v4-announce:"+n.String())
	}
	for _, w := range u.ipv6Withdrawn {
		delete(p.ipv6RIB, w)
		p.ipv6Withdraws[w]++
		p.events = append(p.events, "v6-withdraw:"+w.String())
	}
	var nh6 netip.Addr
	if len(u.ipv6NextHops) > 0 {
		nh6 = u.ipv6NextHops[0]
	}
	for _, n := range u.ipv6NLRI {
		p.ipv6RIB[n] = peerRouteRecord{
			asPath:           slices.Clone(u.asPath),
			nextHop:          nh6,
			origin:           u.origin,
			med:              u.med,
			hasMED:           u.hasMED,
			localPref:        u.localPref,
			hasLP:            u.hasLP,
			communities:      slices.Clone(u.communities),
			largeCommunities: slices.Clone(u.largeCommunities),
		}
		p.ipv6Announces[n]++
		p.events = append(p.events, "v6-announce:"+n.String())
	}
	return nil
}

func (p *testPeerPlugin) ipv4Prefixes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.ipv4RIB))
	for k := range p.ipv4RIB {
		out = append(out, k.String())
	}
	slices.Sort(out)
	return out
}

func (p *testPeerPlugin) ipv6Prefixes() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.ipv6RIB))
	for k := range p.ipv6RIB {
		out = append(out, k.String())
	}
	slices.Sort(out)
	return out
}

func startPassiveLocalPeer(t *testing.T, routerID string, localAS, remoteAS uint32, listenPort uint16, ipv4, ipv6 bool) *localBGPPeer {
	t.Helper()
	return startPassiveLocalPeerWithHoldTime(t, routerID, localAS, remoteAS, listenPort, 30, ipv4, ipv6)
}

func startPassiveLocalPeerWithHoldTime(t *testing.T, routerID string, localAS, remoteAS uint32, listenPort, holdTimeSec uint16, ipv4, ipv6 bool) *localBGPPeer {
	t.Helper()
	lis, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(listenPort))))
	require.NoError(t, err)
	actualPort := uint16(lis.Addr().(*net.TCPAddr).Port)

	srv, err := corebgp.NewServer(netip.MustParseAddr(routerID))
	require.NoError(t, err)

	plugin := newTestPeerPlugin(ipv4, ipv6)
	require.NoError(t, srv.AddPeer(corebgp.PeerConfig{
		RemoteAddress: netip.MustParseAddr("127.0.0.1"),
		LocalAS:       localAS,
		RemoteAS:      remoteAS,
	}, plugin, corebgp.WithPassive(), corebgp.WithHoldTime(holdTimeSec)))

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = srv.Serve([]net.Listener{lis})
	}()

	peer := &localBGPPeer{
		server: srv,
		port:   actualPort,
		doneCh: doneCh,
		plugin: plugin,
	}
	t.Cleanup(peer.close)
	return peer
}

func startActiveLocalPeer(t *testing.T, routerID string, localAS, remoteAS uint32, remotePort uint16, ipv4, ipv6 bool) *localBGPPeer {
	t.Helper()
	srv, err := corebgp.NewServer(netip.MustParseAddr(routerID))
	require.NoError(t, err)

	plugin := newTestPeerPlugin(ipv4, ipv6)
	require.NoError(t, srv.AddPeer(corebgp.PeerConfig{
		RemoteAddress: netip.MustParseAddr("127.0.0.1"),
		LocalAS:       localAS,
		RemoteAS:      remoteAS,
	}, plugin,
		corebgp.WithPort(int(remotePort)),
		corebgp.WithHoldTime(30),
		corebgp.WithConnectRetryTime(100*time.Millisecond),
		corebgp.WithIdleHoldTime(100*time.Millisecond),
	))

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = srv.Serve(nil)
	}()

	peer := &localBGPPeer{
		server: srv,
		port:   remotePort,
		doneCh: doneCh,
		plugin: plugin,
	}
	t.Cleanup(peer.close)
	return peer
}

func (p *localBGPPeer) close() {
	p.server.Close()
	<-p.doneCh
}

func writeJSONRuleSet(t *testing.T, path string, cidrs ...string) {
	t.Helper()
	payload := map[string]any{
		"version": 3,
		"rules": []map[string]any{
			{"ip_cidr": cidrs},
		},
	}
	data, err := json.Marshal(payload)
	require.NoError(t, err)
	tmp := path + ".tmp"
	require.NoError(t, os.WriteFile(tmp, data, 0o600))
	require.NoError(t, os.Rename(tmp, path))
}

func writeSRSRuleSet(t *testing.T, path string, cidrs ...string) {
	t.Helper()
	plain := option.PlainRuleSet{
		Rules: []option.HeadlessRule{
			{
				Type: C.RuleTypeDefault,
				DefaultOptions: option.DefaultHeadlessRule{
					IPCIDR: badoption.Listable[string](cidrs),
				},
			},
		},
	}
	tmp := path + ".tmp"
	f, err := os.Create(tmp)
	require.NoError(t, err)
	err = srs.Write(f, plain, C.RuleSetVersionCurrent)
	closeErr := f.Close()
	require.NoError(t, err)
	require.NoError(t, closeErr)
	require.NoError(t, os.Rename(tmp, path))
}

func reserveTCPPort(t *testing.T) uint16 {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := uint16(lis.Addr().(*net.TCPAddr).Port)
	require.NoError(t, lis.Close())
	return port
}

func addrPtr(s string) *badoption.Addr {
	a := badoption.Addr(netip.MustParseAddr(s))
	return &a
}

func durationPtr(d time.Duration) *badoption.Duration {
	v := badoption.Duration(d)
	return &v
}

func newTestBox(t *testing.T, opts option.Options) *box.Box {
	t.Helper()
	if opts.Log == nil {
		opts.Log = &option.LogOptions{Disabled: true}
	}
	instance, err := box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: opts,
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		_ = instance.Close()
	})
	return instance
}

func TestBGPService_InitialAnnounceDeltaUpdateAndWithdraw(t *testing.T) {
	dir := t.TempDir()
	srsPath := filepath.Join(dir, "routes.srs")
	writeSRSRuleSet(t, srsPath, "10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24")
	excPath := filepath.Join(dir, "exclude.json")
	writeJSONRuleSet(t, excPath, "10.2.0.0/24")

	peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
	med := uint32(10)

	// Neither rule-set is referenced by route.rules so the test verifies that
	// the BGP service's IncRef keeps them alive past Cleanup and enables file
	// watching for live updates.
	newTestBox(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geo"},
					Format: C.RuleSetFormatBinary,
					LocalOptions: option.LocalRuleSet{
						Path: srsPath,
					},
				},
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"bypass"},
					Format: C.RuleSetFormatSource,
					LocalOptions: option.LocalRuleSet{
						Path: excPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-out",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geo"},
						Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.18.0.0/15")},
						ExcludeRuleSet:   badoption.Listable[string]{"bypass"},
						NextHop:          badoption.Listable[netip.Addr]{netip.MustParseAddr("192.0.2.1")},
						MED:              &med,
						Communities:      badoption.Listable[string]{"65001:100", "no-export"},
						HoldTime:         durationPtr(30 * time.Second),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(100 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peer.port,
							RemoteAS:      65002,
						},
					},
				},
			},
		},
	})

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv4EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond, "initial IPv4 End-of-RIB")

	assert.Equal(t, []string{"10.0.0.0/24", "10.1.0.0/24", "198.18.0.0/15"}, peer.plugin.ipv4Prefixes())

	peer.plugin.mu.Lock()
	rec := peer.plugin.ipv4RIB[netip.MustParsePrefix("10.0.0.0/24")]
	peer.plugin.mu.Unlock()
	assert.Equal(t, []uint32{65001}, rec.asPath)
	assert.Equal(t, netip.MustParseAddr("192.0.2.1"), rec.nextHop)
	assert.True(t, rec.hasMED)
	assert.Equal(t, uint32(10), rec.med)
	assert.Equal(t, []uint32{65001<<16 | 100, 0xFFFFFF01}, rec.communities)

	// Update rule-set file: merge 10.0.0.0/24 + 10.0.1.0/24 into 10.0.0.0/23
	// while keeping 10.1.0.0/24 unchanged.
	peer.plugin.mu.Lock()
	eventCursor := len(peer.plugin.events)
	peer.plugin.mu.Unlock()
	writeSRSRuleSet(t, srsPath, "10.0.0.0/24", "10.0.1.0/24", "10.1.0.0/24")

	require.Eventually(t, func() bool {
		return slices.Equal(peer.plugin.ipv4Prefixes(), []string{"10.0.0.0/23", "10.1.0.0/24", "198.18.0.0/15"})
	}, 5*time.Second, 20*time.Millisecond, "delta update converged on peer")

	peer.plugin.mu.Lock()
	unchangedAnnounces := peer.plugin.ipv4Announces[netip.MustParsePrefix("10.1.0.0/24")]
	mergedWithdrawn := peer.plugin.ipv4Withdraws[netip.MustParsePrefix("10.0.0.0/24")]
	mergedAnnounced := peer.plugin.ipv4Announces[netip.MustParsePrefix("10.0.0.0/23")]
	deltaEvents := slices.Clone(peer.plugin.events[eventCursor:])
	peer.plugin.mu.Unlock()
	assert.Equal(t, 1, unchangedAnnounces, "unchanged prefix must not be re-announced during delta update")
	assert.Equal(t, 1, mergedWithdrawn, "superseded /24 must be withdrawn")
	assert.Equal(t, 1, mergedAnnounced, "aggregated /23 must be announced")
	assert.Equal(t, []string{"v4-announce:10.0.0.0/23", "v4-withdraw:10.0.0.0/24"}, deltaEvents, "delta must announce before withdraw (make-before-break)")

	// Update exclude_rule_set to exclude 10.1.0.0/24 and verify live withdrawal.
	writeJSONRuleSet(t, excPath, "10.1.0.0/24")
	require.Eventually(t, func() bool {
		return slices.Equal(peer.plugin.ipv4Prefixes(), []string{"10.0.0.0/23", "198.18.0.0/15"})
	}, 5*time.Second, 20*time.Millisecond, "exclude_rule_set update withdrew 10.1.0.0/24")
}

func TestBGPService_ReconnectsAndResyncsAfterPeerRestart(t *testing.T) {
	dir := t.TempDir()
	srsPath := filepath.Join(dir, "routes.srs")
	writeSRSRuleSet(t, srsPath, "10.0.0.0/23", "10.1.0.0/24")

	peer1 := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
	peerPort := peer1.port

	instance := newTestBox(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geo"},
					Format: C.RuleSetFormatBinary,
					LocalOptions: option.LocalRuleSet{
						Path: srsPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-reconnect",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geo"},
						HoldTime:         durationPtr(30 * time.Second),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(100 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peerPort,
							RemoteAS:      65002,
						},
					},
				},
			},
		},
	})

	require.Eventually(t, func() bool {
		peer1.plugin.mu.Lock()
		defer peer1.plugin.mu.Unlock()
		return peer1.plugin.ipv4EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"10.0.0.0/23", "10.1.0.0/24"}, peer1.plugin.ipv4Prefixes())

	// Reconnect cycle 1: peer restarts with holdTime=0 while rule-set updates.
	peer1.close()
	writeSRSRuleSet(t, srsPath, "10.0.0.0/23", "10.5.0.0/24")
	peer2 := startPassiveLocalPeerWithHoldTime(t, "192.0.2.254", 65002, 65001, peerPort, 0, true, false)

	require.Eventually(t, func() bool {
		peer2.plugin.mu.Lock()
		eor := peer2.plugin.ipv4EoRCount
		peer2.plugin.mu.Unlock()
		return eor >= 1 && slices.Equal(peer2.plugin.ipv4Prefixes(), []string{"10.0.0.0/23", "10.5.0.0/24"})
	}, 5*time.Second, 20*time.Millisecond, "reconnected zero-hold-time peer received full resync and updated routes")

	// Reconnect cycle 2: peer restarts again with holdTime=30s and another update.
	peer2.close()
	writeSRSRuleSet(t, srsPath, "10.0.0.0/23", "10.9.0.0/24")
	peer3 := startPassiveLocalPeerWithHoldTime(t, "192.0.2.254", 65002, 65001, peerPort, 30, true, false)

	require.Eventually(t, func() bool {
		peer3.plugin.mu.Lock()
		eor := peer3.plugin.ipv4EoRCount
		peer3.plugin.mu.Unlock()
		return eor >= 1 && slices.Equal(peer3.plugin.ipv4Prefixes(), []string{"10.0.0.0/23", "10.9.0.0/24"})
	}, 5*time.Second, 20*time.Millisecond, "second reconnect received full resync and updated routes")

	// Verify clean service shutdown notifies the active peer.
	require.NoError(t, instance.Close())
	require.Eventually(t, func() bool {
		peer3.plugin.mu.Lock()
		defer peer3.plugin.mu.Unlock()
		return peer3.plugin.closedCount >= 1
	}, 5*time.Second, 20*time.Millisecond, "peer observed clean shutdown after instance.Close()")
}

const (
	bgpMsgOpen         uint8 = 1
	bgpMsgUpdate       uint8 = 2
	bgpMsgNotification uint8 = 3
	bgpMsgKeepAlive    uint8 = 4
)

type rawBGPMessage struct {
	msgType uint8
	body    []byte
}

func readRawBGPMessage(conn net.Conn, timeout time.Duration) (rawBGPMessage, error) {
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return rawBGPMessage{}, err
	}
	var hdr [19]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return rawBGPMessage{}, err
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[16:18]))
	body := make([]byte, msgLen-19)
	if len(body) > 0 {
		if _, err := io.ReadFull(conn, body); err != nil {
			return rawBGPMessage{}, err
		}
	}
	return rawBGPMessage{msgType: hdr[18], body: body}, nil
}

func writeRawBGPMessage(conn net.Conn, msgType uint8, body []byte) error {
	pkt := make([]byte, 19+len(body))
	for i := 0; i < 16; i++ {
		pkt[i] = 0xFF
	}
	binary.BigEndian.PutUint16(pkt[16:18], uint16(len(pkt)))
	pkt[18] = msgType
	copy(pkt[19:], body)
	_, err := conn.Write(pkt)
	return err
}

func encodeRawBGPOpen(asn uint32, holdTime uint16, routerID [4]byte) []byte {
	// Capabilities optional parameter: 4-octet ASN (RFC 6793) + IPv4 unicast MP-BGP.
	caps := []byte{
		65, 4, byte(asn >> 24), byte(asn >> 16), byte(asn >> 8), byte(asn),
		1, 4, 0, 1, 0, 1,
	}
	optParam := append([]byte{2, byte(len(caps))}, caps...)
	body := make([]byte, 0, 10+len(optParam))
	body = append(body, 4) // BGP version 4
	asn16 := uint16(asn)
	if asn > 0xFFFF {
		asn16 = 23456
	}
	body = binary.BigEndian.AppendUint16(body, asn16)
	body = binary.BigEndian.AppendUint16(body, holdTime)
	body = append(body, routerID[:]...)
	body = append(body, byte(len(optParam)))
	body = append(body, optParam...)
	return body
}

func TestBGPService_RemoteZeroHoldTimeNegotiationUpdateAndShutdown(t *testing.T) {
	t.Run("local peer proposes zero hold time with delta updates and clean close", func(t *testing.T) {
		dir := t.TempDir()
		rsPath := filepath.Join(dir, "routes.json")
		writeJSONRuleSet(t, rsPath, "10.10.0.0/24")

		peer := startPassiveLocalPeerWithHoldTime(t, "192.0.2.254", 65002, 65001, 0, 0, true, false)

		instance := newTestBox(t, option.Options{
			Route: &option.RouteOptions{
				RuleSet: []option.RuleSet{
					{
						Type:   C.RuleSetTypeLocal,
						Tag:    badoption.Listable[string]{"geo"},
						Format: C.RuleSetFormatSource,
						LocalOptions: option.LocalRuleSet{
							Path: rsPath,
						},
					},
				},
			},
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-remote-zero-hold",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							RuleSet:          badoption.Listable[string]{"geo"},
							HoldTime:         durationPtr(30 * time.Second),
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(100 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peer.port,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		})

		require.Eventually(t, func() bool {
			peer.plugin.mu.Lock()
			defer peer.plugin.mu.Unlock()
			return peer.plugin.ipv4EoRCount >= 1
		}, 5*time.Second, 20*time.Millisecond, "zero-hold-time peer reached Established and received EoR")
		assert.Equal(t, []string{"10.10.0.0/24"}, peer.plugin.ipv4Prefixes())

		writeJSONRuleSet(t, rsPath, "10.11.0.0/24")
		require.Eventually(t, func() bool {
			return slices.Equal(peer.plugin.ipv4Prefixes(), []string{"10.11.0.0/24"})
		}, 5*time.Second, 20*time.Millisecond, "delta update converged on zero-hold-time session")

		require.NoError(t, instance.Close())
		require.Eventually(t, func() bool {
			peer.plugin.mu.Lock()
			defer peer.plugin.mu.Unlock()
			return peer.plugin.closedCount >= 1
		}, 5*time.Second, 20*time.Millisecond, "zero-hold-time peer observed clean shutdown")
	})

	t.Run("raw wire check verifies no periodic keepalives and clean Cease when remote proposes zero", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		peerPort := uint16(lis.Addr().(*net.TCPAddr).Port)

		instance := newTestBox(t, option.Options{
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-raw-zero-hold",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							HoldTime:         durationPtr(3 * time.Second),
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(100 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peerPort,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		})

		conn, err := lis.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		// Complete RFC 4271 OPEN handshake with remote Hold Time = 0.
		msg, err := readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgOpen, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgOpen, encodeRawBGPOpen(65002, 0, [4]byte{192, 0, 2, 254})))

		// Exchange initial OpenConfirm KEEPALIVEs.
		msg, err = readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgKeepAlive, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgKeepAlive, nil))

		// Receive initial UPDATE + End-of-RIB.
		var sawEoR bool
		for !sawEoR {
			msg, err = readRawBGPMessage(conn, 3*time.Second)
			require.NoError(t, err)
			require.Equal(t, bgpMsgUpdate, msg.msgType)
			if len(msg.body) == 4 && msg.body[0] == 0 && msg.body[1] == 0 && msg.body[2] == 0 && msg.body[3] == 0 {
				sawEoR = true
			}
		}

		// Local hold_time was 3s (keepalive every 1s), but negotiated hold time
		// is 0: over 3.2s of silence sing-box must send neither periodic
		// KEEPALIVEs nor a Hold Timer Expired NOTIFICATION.
		_, err = readRawBGPMessage(conn, 3200*time.Millisecond)
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		assert.True(t, netErr.Timeout(), "expected silence when negotiated hold time is 0, got: %v", err)

		// Closing sing-box must cleanly transmit NOTIFICATION Cease (code 6).
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- instance.Close()
		}()
		msg, err = readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		assert.Equal(t, bgpMsgNotification, msg.msgType)
		require.GreaterOrEqual(t, len(msg.body), 2)
		assert.Equal(t, uint8(corebgp.NOTIF_CODE_CEASE), msg.body[0])
		require.NoError(t, <-closeDone)
	})
}

func TestBGPService_LocalZeroHoldTimeNegotiationAndShutdown(t *testing.T) {
	dir := t.TempDir()
	rsPath := filepath.Join(dir, "routes.json")
	writeJSONRuleSet(t, rsPath, "10.20.0.0/24")

	peer := startPassiveLocalPeerWithHoldTime(t, "192.0.2.254", 65002, 65001, 0, 30, true, false)

	instance := newTestBox(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geo"},
					Format: C.RuleSetFormatSource,
					LocalOptions: option.LocalRuleSet{
						Path: rsPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-local-zero-hold",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geo"},
						HoldTime:         durationPtr(0),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(100 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peer.port,
							RemoteAS:      65002,
						},
					},
				},
			},
		},
	})

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv4EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"10.20.0.0/24"}, peer.plugin.ipv4Prefixes())

	writeJSONRuleSet(t, rsPath, "10.21.0.0/24")
	require.Eventually(t, func() bool {
		return slices.Equal(peer.plugin.ipv4Prefixes(), []string{"10.21.0.0/24"})
	}, 5*time.Second, 20*time.Millisecond)

	require.NoError(t, instance.Close())
	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.closedCount >= 1
	}, 5*time.Second, 20*time.Millisecond)
}

func TestBGPService_NormalHoldTimeKeepalivesAndExpiration(t *testing.T) {
	t.Run("periodic keepalives maintain session past negotiated hold time", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		peerPort := uint16(lis.Addr().(*net.TCPAddr).Port)

		instance := newTestBox(t, option.Options{
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-normal-hold-keepalive",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							HoldTime:         durationPtr(3 * time.Second),
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(100 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peerPort,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		})

		conn, err := lis.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		msg, err := readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgOpen, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgOpen, encodeRawBGPOpen(65002, 3, [4]byte{192, 0, 2, 254})))

		msg, err = readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgKeepAlive, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgKeepAlive, nil))

		// Drain initial UPDATE + EoR.
		for {
			msg, err = readRawBGPMessage(conn, 3*time.Second)
			require.NoError(t, err)
			require.Equal(t, bgpMsgUpdate, msg.msgType)
			if len(msg.body) == 4 && msg.body[0] == 0 && msg.body[1] == 0 && msg.body[2] == 0 && msg.body[3] == 0 {
				break
			}
		}

		// With 3s hold time (1s keepalive interval), receiving 4 periodic
		// KEEPALIVEs and echoing each keeps the session alive past the 3s hold time.
		start := time.Now()
		for i := 0; i < 4; i++ {
			msg, err = readRawBGPMessage(conn, 2500*time.Millisecond)
			require.NoError(t, err, "expected periodic KEEPALIVE #%d", i+1)
			require.Equal(t, bgpMsgKeepAlive, msg.msgType)
			require.NoError(t, writeRawBGPMessage(conn, bgpMsgKeepAlive, nil))
		}
		assert.GreaterOrEqual(t, time.Since(start), 3*time.Second, "session stayed established past 3s hold time")
		require.NoError(t, instance.Close())
	})

	t.Run("silent peer triggers Hold Timer Expired notification", func(t *testing.T) {
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = lis.Close() })
		peerPort := uint16(lis.Addr().(*net.TCPAddr).Port)

		newTestBox(t, option.Options{
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-normal-hold-expire",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							HoldTime:         durationPtr(3 * time.Second),
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(100 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peerPort,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		})

		conn, err := lis.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })

		msg, err := readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgOpen, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgOpen, encodeRawBGPOpen(65002, 3, [4]byte{192, 0, 2, 254})))

		msg, err = readRawBGPMessage(conn, 3*time.Second)
		require.NoError(t, err)
		require.Equal(t, bgpMsgKeepAlive, msg.msgType)
		require.NoError(t, writeRawBGPMessage(conn, bgpMsgKeepAlive, nil))

		// Stay silent; read UPDATEs and periodic KEEPALIVEs until HoldTimer fires.
		deadline := time.Now().Add(6 * time.Second)
		var gotHoldExpired bool
		for time.Now().Before(deadline) {
			msg, err = readRawBGPMessage(conn, time.Until(deadline))
			require.NoError(t, err)
			if msg.msgType == bgpMsgNotification {
				require.GreaterOrEqual(t, len(msg.body), 2)
				assert.Equal(t, uint8(corebgp.NOTIF_CODE_HOLD_TIMER_EXPIRED), msg.body[0])
				gotHoldExpired = true
				break
			}
		}
		assert.True(t, gotHoldExpired, "expected Hold Timer Expired NOTIFICATION from silent peer")
	})
}

func TestBGPService_OptionalRealGeoIPRuleSetRoundTrip(t *testing.T) {
	srsPath := os.Getenv("SING_BOX_BGP_TEST_SRS")
	if srsPath == "" {
		t.Skip("set SING_BOX_BGP_TEST_SRS to a local .srs file to run full GeoIP round-trip verification")
	}

	peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)

	instance := newTestBox(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geoip"},
					Format: C.RuleSetFormatBinary,
					LocalOptions: option.LocalRuleSet{
						Path: srsPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-geoip",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geoip"},
						HoldTime:         durationPtr(30 * time.Second),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(100 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peer.port,
							RemoteAS:      65002,
						},
					},
				},
			},
		},
	})

	rs, ok := instance.Router().RuleSet("geoip")
	require.True(t, ok)
	var want []string
	for _, set := range rs.ExtractIPSet() {
		for _, p := range set.Prefixes() {
			if p.Addr().Is4() {
				want = append(want, p.String())
			}
		}
	}
	slices.Sort(want)

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv4EoRCount >= 1
	}, 10*time.Second, 20*time.Millisecond, "full GeoIP table synced to peer")

	got := peer.plugin.ipv4Prefixes()
	assert.Equal(t, len(want), len(got), "announced IPv4 prefix count must match rule-set")
	assert.Equal(t, want, got, "announced IPv4 prefixes must match rule-set exactly")
}

func TestBGPService_ProtectsAgainstUnexpectedOutboundAndInboundAnnouncements(t *testing.T) {
	dir := t.TempDir()
	rsPath := filepath.Join(dir, "routes.json")
	writeJSONRuleSet(t, rsPath, "10.0.0.0/24", "10.1.0.0/24")

	peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, true, false)
	maxPrefixes := uint32(3)

	_, logs := newTestBoxWithLogger(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geo"},
					Format: C.RuleSetFormatSource,
					LocalOptions: option.LocalRuleSet{
						Path: rsPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-guard",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geo"},
						MaxPrefixes:      &maxPrefixes,
						HoldTime:         durationPtr(30 * time.Second),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(100 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peer.port,
							RemoteAS:      65002,
						},
					},
				},
			},
		},
	})

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv4EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond)
	assert.Equal(t, []string{"10.0.0.0/24", "10.1.0.0/24"}, peer.plugin.ipv4Prefixes())

	// Peer sends an inbound End-of-RIB first (must emit zero warnings), then
	// two non-EoR inbound UPDATEs (must emit exactly one warning without
	// dropping the session).
	peer.plugin.mu.Lock()
	writer := peer.plugin.writer
	peer.plugin.mu.Unlock()
	require.NotNil(t, writer)
	require.NoError(t, writer.WriteUpdate([]byte{0, 0, 0, 0}))
	inboundUpdate := []byte{
		0x00, 0x00, // withdrawn len = 0
		0x00, 0x14, // path attr len = 20
		0x40, 0x01, 0x01, 0x00, // ORIGIN IGP
		0x40, 0x02, 0x06, 0x02, 0x01, 0x00, 0x00, 0xfd, 0xea, // AS_PATH [65002]
		0x40, 0x03, 0x04, 192, 0, 2, 254, // NEXT_HOP 192.0.2.254
		0x18, 198, 51, 100, // NLRI 198.51.100.0/24
	}
	require.NoError(t, writer.WriteUpdate(inboundUpdate))
	require.Eventually(t, func() bool {
		return logs.countMatching("ignoring inbound UPDATE from peer 127.0.0.1") == 1
	}, 5*time.Second, 20*time.Millisecond)
	require.NoError(t, writer.WriteUpdate(inboundUpdate))

	// Write a rule-set containing 0.0.0.0/0 (disallowed by default) and wait
	// deterministically for the reload rejection log.
	writeJSONRuleSet(t, rsPath, "0.0.0.0/0")
	require.Eventually(t, func() bool {
		return logs.hasWarningMatching("default route announcement is disallowed") &&
			logs.hasWarningMatching("peer 127.0.0.1")
	}, 5*time.Second, 20*time.Millisecond, "expected default-route reload rejection log; got %v", logs.allMessages())

	// Write a rule-set exceeding max_prefixes=3 and wait deterministically for
	// its rejection log.
	writeJSONRuleSet(t, rsPath, "10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24", "10.3.0.0/24")
	require.Eventually(t, func() bool {
		return logs.hasWarningMatching("prefix count exceeds max_prefixes")
	}, 5*time.Second, 20*time.Millisecond, "expected max_prefixes reload rejection log; got %v", logs.allMessages())

	// Neither disallowed update may reach the peer; previous valid routes stay intact.
	assert.Equal(t, []string{"10.0.0.0/24", "10.1.0.0/24"}, peer.plugin.ipv4Prefixes())

	// Subsequent valid update must still propagate over the same established session.
	writeJSONRuleSet(t, rsPath, "10.0.0.0/24", "10.9.0.0/24")
	require.Eventually(t, func() bool {
		return slices.Equal(peer.plugin.ipv4Prefixes(), []string{"10.0.0.0/24", "10.9.0.0/24"})
	}, 5*time.Second, 20*time.Millisecond)

	assert.Equal(t, 1, logs.countMatching("ignoring inbound UPDATE from peer 127.0.0.1"),
		"two non-EoR inbound UPDATEs must log exactly one warning per session")

	peer.plugin.mu.Lock()
	closedCount := peer.plugin.closedCount
	peer.plugin.mu.Unlock()
	assert.Equal(t, 0, closedCount, "session must stay established after inbound UPDATE and rejected reloads")
}

func TestBGPService_StartupFailsWhenInitialRuleSetViolatesSafetyGuard(t *testing.T) {
	t.Run("default route fails startup", func(t *testing.T) {
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-bad-default",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("0.0.0.0/0")},
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002},
							},
						},
					},
				},
			},
		})
		require.NoError(t, err)
		err = instance.Start()
		assert.ErrorIs(t, err, bgp.ErrDefaultRouteDisallowed)
		_ = instance.Close()
	})

	t.Run("max_prefixes exceeded fails startup", func(t *testing.T) {
		limit := uint32(1)
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-bad-max",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{
									netip.MustParsePrefix("192.0.2.0/24"),
									netip.MustParsePrefix("198.51.100.0/24"),
								},
								MaxPrefixes: &limit,
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002},
							},
						},
					},
				},
			},
		})
		require.NoError(t, err)
		err = instance.Start()
		assert.ErrorIs(t, err, bgp.ErrMaxPrefixesExceeded)
		_ = instance.Close()
	})
}

func TestBGPService_PassiveDualStackAndIBGP(t *testing.T) {
	listenPort := reserveTCPPort(t)
	lp := uint32(200)

	newTestBox(t, option.Options{
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-passive",
				Options: &option.BGPServiceOptions{
					RouterID:   addrPtr("192.0.2.1"),
					LocalAS:    65001,
					Listen:     addrPtr("127.0.0.1"),
					ListenPort: listenPort,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						Prefixes: badoption.Listable[netip.Prefix]{
							netip.MustParsePrefix("198.51.100.0/24"),
							netip.MustParsePrefix("2001:db8:1::/48"),
						},
						NextHop: badoption.Listable[netip.Addr]{
							netip.MustParseAddr("192.0.2.1"),
							netip.MustParseAddr("2001:db8::1"),
						},
						Families:  badoption.Listable[string]{"ipv4", "ipv6"},
						LocalPref: &lp,
						HoldTime:  durationPtr(30 * time.Second),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemoteAS:      65001,
							Passive:       true,
						},
					},
				},
			},
		},
	})

	peer := startActiveLocalPeer(t, "192.0.2.254", 65001, 65001, listenPort, true, true)

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv4EoRCount >= 1 && peer.plugin.ipv6EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond, "dual-stack passive peer received both IPv4 and IPv6 EoR")

	assert.Equal(t, []string{"198.51.100.0/24"}, peer.plugin.ipv4Prefixes())
	assert.Equal(t, []string{"2001:db8:1::/48"}, peer.plugin.ipv6Prefixes())

	peer.plugin.mu.Lock()
	rec6 := peer.plugin.ipv6RIB[netip.MustParsePrefix("2001:db8:1::/48")]
	peer.plugin.mu.Unlock()
	assert.Equal(t, netip.MustParseAddr("2001:db8::1"), rec6.nextHop)
	assert.True(t, rec6.hasLP)
	assert.Equal(t, uint32(200), rec6.localPref)
	assert.Empty(t, rec6.asPath)
}

func TestBGPService_ConfigValidationRejectsInvalidOptions(t *testing.T) {
	zero := uint32(0)
	lp := uint32(100)

	cases := []struct {
		name string
		opts option.BGPServiceOptions
	}{
		{
			name: "missing router_id",
			opts: option.BGPServiceOptions{
				LocalAS: 65001,
				Peers:   []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "ipv6 router_id rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("2001:db8::1"),
				LocalAS:  65001,
				Peers:    []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "hold_time below 3s rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
					HoldTime: durationPtr(2 * time.Second),
				},
				Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "hold_time fractional seconds rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
					HoldTime: durationPtr(3500 * time.Millisecond),
				},
				Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "local_pref on eBGP rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:  badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
					LocalPref: &lp,
				},
				Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "passive peer without listen rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
				},
				Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002, Passive: true}},
			},
		},
		{
			name: "max_prefixes zero rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes:    badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
					MaxPrefixes: &zero,
				},
				Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
			},
		},
		{
			name: "duplicate peer remote_address rejected",
			opts: option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
				},
				Peers: []option.BGPPeerOptions{
					{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002},
					{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65003},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := newConfigOnlyBox("bgp-invalid", &tc.opts)
			assert.Error(t, err)
		})
	}
}

func newConfigOnlyBox(tag string, opts *option.BGPServiceOptions) (*box.Box, error) {
	return box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: option.Options{
			Log: &option.LogOptions{Disabled: true},
			Services: []option.Service{
				{
					Type:    C.TypeBGP,
					Tag:     tag,
					Options: opts,
				},
			},
		},
	})
}

func makeBulkTestPrefixes(count int) badoption.Listable[netip.Prefix] {
	prefixes := make(badoption.Listable[netip.Prefix], 0, count)
	for i := 0; i < count; i++ {
		n := i * 2
		b1 := byte(10 + (n>>16)&0x3F)
		b2 := byte((n >> 8) & 0xFF)
		b3 := byte(n & 0xFF)
		prefixes = append(prefixes, netip.PrefixFrom(netip.AddrFrom4([4]byte{b1, b2, b3, 0}), 24))
	}
	return prefixes
}

func startStalledRawPeer(t *testing.T, holdTime uint16, prefixCount int) (*box.Box, net.Conn, *capturingLogWriter) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = lis.Close() })
	peerPort := uint16(lis.Addr().(*net.TCPAddr).Port)

	maxPfx := uint32(prefixCount + 100)
	logs := &capturingLogWriter{}
	instance, err := box.New(box.Options{
		Context: include.Context(context.Background()),
		Options: option.Options{
			Log: &option.LogOptions{Level: "info", DisableColor: true},
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-stalled",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         makeBulkTestPrefixes(prefixCount),
							MaxPrefixes:      &maxPfx,
							HoldTime:         durationPtr(time.Duration(holdTime) * time.Second),
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(500 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peerPort,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		},
		PlatformLogWriter: logs,
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() { _ = instance.Close() })

	conn, err := lis.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// Complete OPEN + KEEPALIVE, then stop reading while sing-box streams bulk
	// prefixes to fill the loopback TCP send buffer.
	msg, err := readRawBGPMessage(conn, 3*time.Second)
	require.NoError(t, err)
	require.Equal(t, bgpMsgOpen, msg.msgType)
	require.NoError(t, writeRawBGPMessage(conn, bgpMsgOpen, encodeRawBGPOpen(65002, holdTime, [4]byte{192, 0, 2, 254})))

	msg, err = readRawBGPMessage(conn, 3*time.Second)
	require.NoError(t, err)
	require.Equal(t, bgpMsgKeepAlive, msg.msgType)
	require.NoError(t, writeRawBGPMessage(conn, bgpMsgKeepAlive, nil))

	// Allow sing-box to fill the loopback TCP send buffer and block in WriteUpdate.
	time.Sleep(300 * time.Millisecond)
	return instance, conn, logs
}

func TestBGPService_StalledPeerTeardownAndClose(t *testing.T) {
	// 250,000 /24 prefixes (~1 MB on the wire) reliably saturate macOS/Linux
	// loopback TCP buffers when the peer stops calling Read.
	const bulkCount = 250000

	t.Run("Box.Close completes promptly on stalled peer with hold_time=0", func(t *testing.T) {
		instance, conn, _ := startStalledRawPeer(t, 0, bulkCount)
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- instance.Close()
		}()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			_ = conn.Close()
			<-closeDone
			t.Fatal("instance.Close() hung >2s on stalled peer with hold_time=0")
		}
	})

	t.Run("Box.Close completes promptly on stalled peer with hold_time=3s", func(t *testing.T) {
		instance, conn, _ := startStalledRawPeer(t, 3, bulkCount)
		closeDone := make(chan error, 1)
		go func() {
			closeDone <- instance.Close()
		}()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			_ = conn.Close()
			<-closeDone
			t.Fatal("instance.Close() hung >2s on stalled peer with hold_time=3s")
		}
	})

	t.Run("stalled peer sending malformed header disconnects promptly", func(t *testing.T) {
		instance, conn, logs := startStalledRawPeer(t, 0, bulkCount)

		bad := make([]byte, 19)
		bad[17] = 19
		bad[18] = bgpMsgKeepAlive
		_, err := conn.Write(bad)
		require.NoError(t, err)

		// Keep the peer socket completely unread so the TCP send buffer stays
		// saturated while sing-box tears down the session.
		if !assert.Eventually(t, func() bool {
			return logs.countMatching("peer 127.0.0.1 session closed") >= 1 &&
				logs.hasWarningMatching("Message Header Error")
		}, 3*time.Second, 20*time.Millisecond) {
			t.Fatalf("stalled peer did not tear down on malformed header; logs=%v", logs.allMessages())
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- instance.Close() }()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			_ = conn.Close()
			<-closeDone
			t.Fatal("instance.Close() hung >2s after malformed header teardown")
		}
	})

	t.Run("stalled peer sending duplicate OPEN disconnects promptly", func(t *testing.T) {
		instance, conn, logs := startStalledRawPeer(t, 0, bulkCount)

		require.NoError(t, writeRawBGPMessage(conn, bgpMsgOpen, encodeRawBGPOpen(65002, 0, [4]byte{192, 0, 2, 254})))

		// Keep the peer socket completely unread so the TCP send buffer stays
		// saturated while sing-box tears down the session.
		if !assert.Eventually(t, func() bool {
			return logs.countMatching("peer 127.0.0.1 session closed") >= 1 &&
				logs.hasWarningMatching("Finite State Machine Error")
		}, 3*time.Second, 20*time.Millisecond) {
			t.Fatalf("stalled peer did not tear down on duplicate OPEN; logs=%v", logs.allMessages())
		}

		closeDone := make(chan error, 1)
		go func() { closeDone <- instance.Close() }()
		select {
		case err := <-closeDone:
			require.NoError(t, err)
		case <-time.After(2 * time.Second):
			_ = conn.Close()
			<-closeDone
			t.Fatal("instance.Close() hung >2s after duplicate OPEN teardown")
		}
	})
}

func TestBGPService_SimultaneousOpenCollisionRaceFree(t *testing.T) {
	cases := []struct {
		name     string
		localID  string
		remoteID string
	}{
		{name: "local_dominant", localID: "192.0.2.20", remoteID: "192.0.2.10"},
		{name: "remote_dominant", localID: "192.0.2.10", remoteID: "192.0.2.20"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sbListenPort := reserveTCPPort(t)
			peerLis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			peerPort := uint16(peerLis.Addr().(*net.TCPAddr).Port)

			newTestBox(t, option.Options{
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-collision",
						Options: &option.BGPServiceOptions{
							RouterID:   addrPtr(tc.localID),
							LocalAS:    65001,
							Listen:     addrPtr("127.0.0.1"),
							ListenPort: sbListenPort,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
								HoldTime:         durationPtr(30 * time.Second),
								ConnectRetryTime: durationPtr(100 * time.Millisecond),
								IdleHoldTime:     durationPtr(20 * time.Millisecond),
							},
							Peers: []option.BGPPeerOptions{
								{
									RemoteAddress: addrPtr("127.0.0.1"),
									RemotePort:    peerPort,
									RemoteAS:      65002,
								},
							},
						},
					},
				},
			})

			remoteSrv, err := corebgp.NewServer(netip.MustParseAddr(tc.remoteID))
			require.NoError(t, err)
			plugin := newTestPeerPlugin(true, false)
			require.NoError(t, remoteSrv.AddPeer(corebgp.PeerConfig{
				RemoteAddress: netip.MustParseAddr("127.0.0.1"),
				LocalAS:       65002,
				RemoteAS:      65001,
			}, plugin,
				corebgp.WithPort(int(sbListenPort)),
				corebgp.WithHoldTime(30),
				corebgp.WithConnectRetryTime(100*time.Millisecond),
				corebgp.WithIdleHoldTime(20*time.Millisecond),
			))
			doneCh := make(chan struct{})
			go func() {
				defer close(doneCh)
				_ = remoteSrv.Serve([]net.Listener{peerLis})
			}()
			t.Cleanup(func() {
				remoteSrv.Close()
				<-doneCh
			})

			require.Eventually(t, func() bool {
				plugin.mu.Lock()
				defer plugin.mu.Unlock()
				return plugin.ipv4EoRCount >= 1
			}, 5*time.Second, 20*time.Millisecond, "simultaneous-open session must converge to EoR")
			assert.Equal(t, []string{"198.51.100.0/24"}, plugin.ipv4Prefixes())
		})
	}
}

func TestBGPService_RollbackClosesListenerUnderSingleThread(t *testing.T) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)

	for i := 0; i < 5; i++ {
		port := reserveTCPPort(t)
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-1",
						Options: &option.BGPServiceOptions{
							RouterID:   addrPtr("192.0.2.1"),
							LocalAS:    65001,
							Listen:     addrPtr("127.0.0.1"),
							ListenPort: port,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002, Passive: true},
							},
						},
					},
					{
						Type: C.TypeBGP,
						Tag:  "bgp-2",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.2"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("0.0.0.0/0")},
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002},
							},
						},
					},
				},
			},
		})
		require.NoError(t, err)
		err = instance.Start()
		require.ErrorIs(t, err, bgp.ErrDefaultRouteDisallowed)
		_ = instance.Close()

		lis, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		require.NoError(t, err, "iteration %d: rollback must close bgp-1 listener", i)
		_ = lis.Close()
	}
}

type capturingLogWriter struct {
	mu      sync.Mutex
	entries []capturedLogEntry
}

type capturedLogEntry struct {
	level   log.Level
	message string
}

func (w *capturingLogWriter) WriteMessage(level log.Level, message string) {
	w.mu.Lock()
	w.entries = append(w.entries, capturedLogEntry{level: level, message: message})
	w.mu.Unlock()
}

func (w *capturingLogWriter) countMatching(substr string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	count := 0
	for _, e := range w.entries {
		if strings.Contains(e.message, substr) {
			count++
		}
	}
	return count
}

func (w *capturingLogWriter) hasWarningMatching(substr string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, e := range w.entries {
		if e.level <= log.LevelWarn && strings.Contains(e.message, substr) {
			return true
		}
	}
	return false
}

func (w *capturingLogWriter) allMessages() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.entries))
	for i, e := range w.entries {
		out[i] = e.message
	}
	return out
}

func newTestBoxWithLogger(t *testing.T, opts option.Options) (*box.Box, *capturingLogWriter) {
	t.Helper()
	writer := &capturingLogWriter{}
	opts.Log = &option.LogOptions{
		Level:        "warn",
		DisableColor: true,
	}
	instance, err := box.New(box.Options{
		Context:           include.Context(context.Background()),
		Options:           opts,
		PlatformLogWriter: writer,
	})
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	t.Cleanup(func() {
		_ = instance.Close()
	})
	return instance, writer
}

func TestBGPService_LogsSessionAndDialDiagnostics(t *testing.T) {
	t.Run("mismatched remote_as logs Bad Peer AS and damping", func(t *testing.T) {
		// Remote peer announces AS 65999 while sing-box expects AS 65002.
		peer := startPassiveLocalPeer(t, "192.0.2.254", 65999, 65001, 0, true, false)
		_, logs := newTestBoxWithLogger(t, option.Options{
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-bad-as",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(20 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peer.port,
								RemoteAS:      65002,
							},
						},
					},
				},
			},
		})

		require.Eventually(t, func() bool {
			return logs.hasWarningMatching("Bad Peer AS") && logs.hasWarningMatching("damping peer")
		}, 5*time.Second, 20*time.Millisecond, "expected Bad Peer AS and damping diagnostics; got %v", logs.allMessages())
	})

	t.Run("failing dial control hook logs option name and error once across retries", func(t *testing.T) {
		_, logs := newTestBoxWithLogger(t, option.Options{
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-bad-iface",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
							ConnectRetryTime: durationPtr(50 * time.Millisecond),
							IdleHoldTime:     durationPtr(20 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("192.0.2.1"),
								RemotePort:    179,
								RemoteAS:      65002,
								BindInterface: "no-such-bgp-iface-999",
							},
						},
					},
				},
			},
		})

		require.Eventually(t, func() bool {
			return logs.hasWarningMatching("bind_interface no-such-bgp-iface-999")
		}, 5*time.Second, 20*time.Millisecond, "expected bind_interface dial error in logs; got %v", logs.allMessages())

		// Allow several retries and verify the identical dial error is not flooded.
		time.Sleep(150 * time.Millisecond)
		assert.Equal(t, 1, logs.countMatching("FSM-out dial error"), "identical dial errors must not flood logs")
	})
}

func TestBGPService_IPv6NextHopRejectsLinkLocalAndZone(t *testing.T) {
	rejected := []struct {
		name         string
		localAddress *badoption.Addr
		nextHop      badoption.Listable[netip.Addr]
		wantErr      string
	}{
		{
			name:    "explicit link-local next_hop",
			nextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("fe80::1")},
			wantErr: "non-link-local unicast address without a zone",
		},
		{
			name:    "explicit zoned link-local next_hop",
			nextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("fe80::1%eth0")},
			wantErr: "non-link-local unicast address without a zone",
		},
		{
			name:    "explicit zoned global next_hop",
			nextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("2001:db8::1%eth0")},
			wantErr: "non-link-local unicast address without a zone",
		},
		{
			name:         "link-local local_address fallback without explicit next_hop",
			localAddress: addrPtr("fe80::1"),
			wantErr:      "non-link-local unicast IPv6 `next_hop` or `local_address` without a zone",
		},
		{
			name:         "zoned link-local local_address fallback without explicit next_hop",
			localAddress: addrPtr("fe80::1%lo0"),
			wantErr:      "non-link-local unicast IPv6 `next_hop` or `local_address` without a zone",
		},
	}

	for _, tc := range rejected {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := box.New(box.Options{
				Context: include.Context(context.Background()),
				Options: option.Options{
					Log: &option.LogOptions{Disabled: true},
					Services: []option.Service{
						{
							Type: C.TypeBGP,
							Tag:  "bgp-v6-nh",
							Options: &option.BGPServiceOptions{
								RouterID: addrPtr("192.0.2.1"),
								LocalAS:  65001,
								BGPAnnouncementOptions: option.BGPAnnouncementOptions{
									Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2001:db8:1::/48")},
									Families: badoption.Listable[string]{"ipv6"},
									NextHop:  tc.nextHop,
								},
								Peers: []option.BGPPeerOptions{
									{
										RemoteAddress: addrPtr("2001:db8::2"),
										LocalAddress:  tc.localAddress,
										RemoteAS:      65002,
									},
								},
							},
						},
					},
				},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}

	t.Run("accepts loopback IPv6 next_hop and local_address fallback", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			nextHop      badoption.Listable[netip.Addr]
			localAddress *badoption.Addr
		}{
			{
				name:    "explicit loopback next_hop",
				nextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("::1")},
			},
			{
				name:         "loopback local_address fallback",
				localAddress: addrPtr("::1"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				_, err := box.New(box.Options{
					Context: include.Context(context.Background()),
					Options: option.Options{
						Log: &option.LogOptions{Disabled: true},
						Services: []option.Service{
							{
								Type: C.TypeBGP,
								Tag:  "bgp-v6-nh-loopback",
								Options: &option.BGPServiceOptions{
									RouterID: addrPtr("192.0.2.1"),
									LocalAS:  65001,
									BGPAnnouncementOptions: option.BGPAnnouncementOptions{
										Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2001:db8:1::/48")},
										Families: badoption.Listable[string]{"ipv6"},
										NextHop:  tc.nextHop,
									},
									Peers: []option.BGPPeerOptions{
										{
											RemoteAddress: addrPtr("::1"),
											LocalAddress:  tc.localAddress,
											RemoteAS:      65002,
										},
									},
								},
							},
						},
					},
				})
				assert.NoError(t, err)
			})
		}
	})

	t.Run("accepts link-local local_address with explicit global IPv6 next_hop", func(t *testing.T) {
		_, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-v6-nh-ok",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2001:db8:1::/48")},
								Families: badoption.Listable[string]{"ipv6"},
								NextHop:  badoption.Listable[netip.Addr]{netip.MustParseAddr("2001:db8::1")},
							},
							Peers: []option.BGPPeerOptions{
								{
									RemoteAddress: addrPtr("2001:db8::2"),
									LocalAddress:  addrPtr("fe80::1%lo0"),
									RemoteAS:      65002,
								},
							},
						},
					},
				},
			},
		})
		assert.NoError(t, err)
	})

	t.Run("accepts global IPv6 local_address fallback without explicit next_hop", func(t *testing.T) {
		_, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-v6-nh-fallback",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2001:db8:1::/48")},
								Families: badoption.Listable[string]{"ipv6"},
							},
							Peers: []option.BGPPeerOptions{
								{
									RemoteAddress: addrPtr("2001:db8::2"),
									LocalAddress:  addrPtr("2001:db8::1"),
									RemoteAS:      65002,
								},
							},
						},
					},
				},
			},
		})
		assert.NoError(t, err)
	})
}

func startPassiveLocalPeerOnAddr(t *testing.T, listenAddr, routerID string, localAS, remoteAS uint32, ipv4, ipv6 bool) *localBGPPeer {
	t.Helper()
	lis, err := net.Listen("tcp", net.JoinHostPort(listenAddr, "0"))
	require.NoError(t, err)
	actualPort := uint16(lis.Addr().(*net.TCPAddr).Port)

	srv, err := corebgp.NewServer(netip.MustParseAddr(routerID))
	require.NoError(t, err)

	plugin := newTestPeerPlugin(ipv4, ipv6)
	require.NoError(t, srv.AddPeer(corebgp.PeerConfig{
		RemoteAddress: netip.MustParseAddr(listenAddr),
		LocalAS:       localAS,
		RemoteAS:      remoteAS,
	}, plugin, corebgp.WithPassive(), corebgp.WithHoldTime(30)))

	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		_ = srv.Serve([]net.Listener{lis})
	}()

	peer := &localBGPPeer{
		server: srv,
		port:   actualPort,
		doneCh: doneCh,
		plugin: plugin,
	}
	t.Cleanup(peer.close)
	return peer
}

func TestBGPService_MultiPeerSharedAndIsolatedGroups(t *testing.T) {
	t.Run("peers with identical policy share updates on initial sync and reload", func(t *testing.T) {
		dir := t.TempDir()
		rsPath := filepath.Join(dir, "shared.json")
		writeJSONRuleSet(t, rsPath, "10.0.0.0/24")

		peer1 := startPassiveLocalPeerOnAddr(t, "127.0.0.1", "192.0.2.201", 65002, 65001, true, false)
		peer2 := startPassiveLocalPeerOnAddr(t, "::1", "192.0.2.202", 65003, 65001, true, false)

		newTestBox(t, option.Options{
			Route: &option.RouteOptions{
				RuleSet: []option.RuleSet{
					{
						Type:   C.RuleSetTypeLocal,
						Tag:    badoption.Listable[string]{"shared"},
						Format: C.RuleSetFormatSource,
						LocalOptions: option.LocalRuleSet{
							Path: rsPath,
						},
					},
				},
			},
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-multi-shared",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							RuleSet:          badoption.Listable[string]{"shared"},
							Families:         badoption.Listable[string]{"ipv4"},
							NextHop:          badoption.Listable[netip.Addr]{netip.MustParseAddr("192.0.2.1")},
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(20 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{RemoteAddress: addrPtr("127.0.0.1"), RemotePort: peer1.port, RemoteAS: 65002},
							{RemoteAddress: addrPtr("::1"), RemotePort: peer2.port, RemoteAS: 65003},
						},
					},
				},
			},
		})

		peers := []struct {
			name string
			peer *localBGPPeer
		}{
			{name: "peer1", peer: peer1},
			{name: "peer2", peer: peer2},
		}
		for _, tc := range peers {
			require.Eventually(t, func() bool {
				tc.peer.plugin.mu.Lock()
				defer tc.peer.plugin.mu.Unlock()
				return tc.peer.plugin.ipv4EoRCount >= 1
			}, 5*time.Second, 20*time.Millisecond, "%s initial EoR", tc.name)
			assert.Equal(t, []string{"10.0.0.0/24"}, tc.peer.plugin.ipv4Prefixes(), tc.name)
		}

		writeJSONRuleSet(t, rsPath, "10.0.0.0/24", "10.2.0.0/24")
		for _, tc := range peers {
			require.Eventually(t, func() bool {
				return slices.Equal(tc.peer.plugin.ipv4Prefixes(), []string{"10.0.0.0/24", "10.2.0.0/24"})
			}, 5*time.Second, 20*time.Millisecond, "%s reload update", tc.name)
		}
	})

	t.Run("reloading one rule_set updates only the group referencing it", func(t *testing.T) {
		dir := t.TempDir()
		rsA := filepath.Join(dir, "a.json")
		rsB := filepath.Join(dir, "b.json")
		writeJSONRuleSet(t, rsA, "10.10.0.0/24")
		writeJSONRuleSet(t, rsB, "10.20.0.0/24")

		peerA := startPassiveLocalPeerOnAddr(t, "127.0.0.1", "192.0.2.211", 65002, 65001, true, false)
		peerB := startPassiveLocalPeerOnAddr(t, "::1", "192.0.2.212", 65003, 65001, true, false)

		newTestBox(t, option.Options{
			Route: &option.RouteOptions{
				RuleSet: []option.RuleSet{
					{
						Type:   C.RuleSetTypeLocal,
						Tag:    badoption.Listable[string]{"rs-a"},
						Format: C.RuleSetFormatSource,
						LocalOptions: option.LocalRuleSet{
							Path: rsA,
						},
					},
					{
						Type:   C.RuleSetTypeLocal,
						Tag:    badoption.Listable[string]{"rs-b"},
						Format: C.RuleSetFormatSource,
						LocalOptions: option.LocalRuleSet{
							Path: rsB,
						},
					},
				},
			},
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-multi-isolated",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Families:         badoption.Listable[string]{"ipv4"},
							NextHop:          badoption.Listable[netip.Addr]{netip.MustParseAddr("192.0.2.1")},
							ConnectRetryTime: durationPtr(100 * time.Millisecond),
							IdleHoldTime:     durationPtr(20 * time.Millisecond),
						},
						Peers: []option.BGPPeerOptions{
							{
								RemoteAddress: addrPtr("127.0.0.1"),
								RemotePort:    peerA.port,
								RemoteAS:      65002,
								BGPAnnouncementOptions: option.BGPAnnouncementOptions{
									RuleSet: badoption.Listable[string]{"rs-a"},
								},
							},
							{
								RemoteAddress: addrPtr("::1"),
								RemotePort:    peerB.port,
								RemoteAS:      65003,
								BGPAnnouncementOptions: option.BGPAnnouncementOptions{
									RuleSet: badoption.Listable[string]{"rs-b"},
								},
							},
						},
					},
				},
			},
		})

		require.Eventually(t, func() bool {
			peerA.plugin.mu.Lock()
			aReady := peerA.plugin.ipv4EoRCount >= 1
			peerA.plugin.mu.Unlock()
			peerB.plugin.mu.Lock()
			bReady := peerB.plugin.ipv4EoRCount >= 1
			peerB.plugin.mu.Unlock()
			return aReady && bReady
		}, 5*time.Second, 20*time.Millisecond)
		assert.Equal(t, []string{"10.10.0.0/24"}, peerA.plugin.ipv4Prefixes())
		assert.Equal(t, []string{"10.20.0.0/24"}, peerB.plugin.ipv4Prefixes())

		// Reload rs-a only; peerA converges while peerB's counts stay unchanged.
		writeJSONRuleSet(t, rsA, "10.11.0.0/24")
		require.Eventually(t, func() bool {
			return slices.Equal(peerA.plugin.ipv4Prefixes(), []string{"10.11.0.0/24"})
		}, 5*time.Second, 20*time.Millisecond)

		assert.Equal(t, []string{"10.20.0.0/24"}, peerB.plugin.ipv4Prefixes())
		peerB.plugin.mu.Lock()
		bAnnounces := peerB.plugin.ipv4Announces[netip.MustParsePrefix("10.20.0.0/24")]
		peerB.plugin.mu.Unlock()
		assert.Equal(t, 1, bAnnounces, "unrelated group reload must not re-announce peerB routes")
	})
}

func TestBGPService_PassivePeerRejectsOutboundOnlyOptions(t *testing.T) {
	rejected := []struct {
		name    string
		wantOpt string
		mutate  func(p *option.BGPPeerOptions)
	}{
		{name: "remote_port", wantOpt: "remote_port", mutate: func(p *option.BGPPeerOptions) { p.RemotePort = 1790 }},
		{name: "ttl", wantOpt: "ttl", mutate: func(p *option.BGPPeerOptions) { p.TTL = 1 }},
		{name: "bind_interface", wantOpt: "bind_interface", mutate: func(p *option.BGPPeerOptions) { p.BindInterface = "eth0" }},
		{name: "routing_mark", wantOpt: "routing_mark", mutate: func(p *option.BGPPeerOptions) { p.RoutingMark = 100 }},
		{name: "connect_retry_time", wantOpt: "connect_retry_time", mutate: func(p *option.BGPPeerOptions) { p.ConnectRetryTime = durationPtr(2 * time.Second) }},
		{name: "idle_hold_time", wantOpt: "idle_hold_time", mutate: func(p *option.BGPPeerOptions) { p.IdleHoldTime = durationPtr(2 * time.Second) }},
	}

	for _, tc := range rejected {
		t.Run("rejects peer "+tc.name, func(t *testing.T) {
			peer := option.BGPPeerOptions{
				RemoteAddress: addrPtr("127.0.0.1"),
				RemoteAS:      65002,
				Passive:       true,
			}
			tc.mutate(&peer)
			_, err := box.New(box.Options{
				Context: include.Context(context.Background()),
				Options: option.Options{
					Log: &option.LogOptions{Disabled: true},
					Services: []option.Service{
						{
							Type: C.TypeBGP,
							Tag:  "bgp-passive-bad",
							Options: &option.BGPServiceOptions{
								RouterID:   addrPtr("192.0.2.1"),
								LocalAS:    65001,
								Listen:     addrPtr("127.0.0.1"),
								ListenPort: 1790,
								BGPAnnouncementOptions: option.BGPAnnouncementOptions{
									Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
								},
								Peers: []option.BGPPeerOptions{peer},
							},
						},
					},
				},
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantOpt)
		})
	}

	t.Run("accepts passive peer when service sets bind_interface and connect_retry_time", func(t *testing.T) {
		_, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-passive-ok",
						Options: &option.BGPServiceOptions{
							RouterID:      addrPtr("192.0.2.1"),
							LocalAS:       65001,
							Listen:        addrPtr("127.0.0.1"),
							ListenPort:    1790,
							BindInterface: "lo0",
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("198.51.100.0/24")},
								ConnectRetryTime: durationPtr(2 * time.Second),
								IdleHoldTime:     durationPtr(2 * time.Second),
							},
							Peers: []option.BGPPeerOptions{
								{
									RemoteAddress: addrPtr("127.0.0.1"),
									RemoteAS:      65002,
									Passive:       true,
								},
							},
						},
					},
				},
			},
		})
		assert.NoError(t, err)
	})
}

func TestBGPService_DiagnosticMessagesNamePeersOptionsAndValues(t *testing.T) {
	t.Run("startup prefix error names peer address and allow_default_route instead of announcement group", func(t *testing.T) {
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-diag-default",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("0.0.0.0/0")},
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("192.0.2.9"), RemoteAS: 65002},
							},
						},
					},
				},
			},
		})
		require.NoError(t, err)
		err = instance.Start()
		require.ErrorIs(t, err, bgp.ErrDefaultRouteDisallowed)
		assert.Contains(t, err.Error(), "peer 192.0.2.9")
		assert.Contains(t, err.Error(), "allow_default_route")
		assert.NotContains(t, err.Error(), "announcement group")
		_ = instance.Close()
	})

	t.Run("negative whole-second hold_time reports range error", func(t *testing.T) {
		_, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-neg-hold",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								Prefixes: badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
								HoldTime: durationPtr(-10 * time.Second),
							},
							Peers: []option.BGPPeerOptions{
								{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002},
							},
						},
					},
				},
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "hold_time must be 0s or between 3s and 65535s")
	})

	t.Run("mixed exclude_rule_set warning says entries are used rather than announced", func(t *testing.T) {
		dir := t.TempDir()
		excPath := filepath.Join(dir, "mixed-exc.json")
		payload := []byte(`{"version":3,"rules":[{"domain":["example.com"],"ip_cidr":["10.0.0.0/24"]}]}`)
		require.NoError(t, os.WriteFile(excPath, payload, 0o600))

		_, logs := newTestBoxWithLogger(t, option.Options{
			Route: &option.RouteOptions{
				RuleSet: []option.RuleSet{
					{
						Type:   C.RuleSetTypeLocal,
						Tag:    badoption.Listable[string]{"bypass"},
						Format: C.RuleSetFormatSource,
						LocalOptions: option.LocalRuleSet{
							Path: excPath,
						},
					},
				},
			},
			Services: []option.Service{
				{
					Type: C.TypeBGP,
					Tag:  "bgp-mixed-exc",
					Options: &option.BGPServiceOptions{
						RouterID: addrPtr("192.0.2.1"),
						LocalAS:  65001,
						BGPAnnouncementOptions: option.BGPAnnouncementOptions{
							Prefixes:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/16")},
							ExcludeRuleSet: badoption.Listable[string]{"bypass"},
						},
						Peers: []option.BGPPeerOptions{
							{RemoteAddress: addrPtr("192.0.2.9"), RemoteAS: 65002},
						},
					},
				},
			},
		})

		assert.True(t, logs.hasWarningMatching("rule-set bypass contains non-IP rules; only destination ip_cidr entries are used"),
			"expected 'entries are used' warning; got %v", logs.allMessages())
		assert.False(t, logs.hasWarningMatching("entries are announced"),
			"exclude_rule_set warning must not say entries are announced; got %v", logs.allMessages())
	})
}

func TestBGPService_IPv6LiveDeltaExcludePrefixesLargeCommunitiesAndLocalAddress(t *testing.T) {
	dir := t.TempDir()
	rsPath := filepath.Join(dir, "v6.json")
	writeJSONRuleSet(t, rsPath,
		"2001:db8:0::/48",
		"2001:db8:10::/48",
		"2001:db8:20::/47",
		"2001:db8:99::/48",
	)

	peer := startPassiveLocalPeer(t, "192.0.2.254", 65002, 65001, 0, false, true)

	newTestBox(t, option.Options{
		Route: &option.RouteOptions{
			RuleSet: []option.RuleSet{
				{
					Type:   C.RuleSetTypeLocal,
					Tag:    badoption.Listable[string]{"geo6"},
					Format: C.RuleSetFormatSource,
					LocalOptions: option.LocalRuleSet{
						Path: rsPath,
					},
				},
			},
		},
		Services: []option.Service{
			{
				Type: C.TypeBGP,
				Tag:  "bgp-v6-delta",
				Options: &option.BGPServiceOptions{
					RouterID: addrPtr("192.0.2.1"),
					LocalAS:  65001,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						RuleSet:          badoption.Listable[string]{"geo6"},
						ExcludePrefixes:  badoption.Listable[netip.Prefix]{netip.MustParsePrefix("2001:db8:99::/48")},
						Families:         badoption.Listable[string]{"ipv6"},
						NextHop:          badoption.Listable[netip.Addr]{netip.MustParseAddr("2001:db8::1")},
						LargeCommunities: badoption.Listable[string]{"4200000001:10:20"},
						HoldTime:         durationPtr(30 * time.Second),
						ConnectRetryTime: durationPtr(100 * time.Millisecond),
						IdleHoldTime:     durationPtr(50 * time.Millisecond),
					},
					Peers: []option.BGPPeerOptions{
						{
							RemoteAddress: addrPtr("127.0.0.1"),
							RemotePort:    peer.port,
							RemoteAS:      65002,
							LocalAddress:  addrPtr("127.0.0.1"),
						},
					},
				},
			},
		},
	})

	require.Eventually(t, func() bool {
		peer.plugin.mu.Lock()
		defer peer.plugin.mu.Unlock()
		return peer.plugin.ipv6EoRCount >= 1
	}, 5*time.Second, 20*time.Millisecond, "initial IPv6 EoR")

	assert.Equal(t, []string{
		"2001:db8:10::/48",
		"2001:db8:20::/47",
		"2001:db8::/48",
	}, peer.plugin.ipv6Prefixes())

	peer.plugin.mu.Lock()
	rec := peer.plugin.ipv6RIB[netip.MustParsePrefix("2001:db8:10::/48")]
	eventCursor := len(peer.plugin.events)
	peer.plugin.mu.Unlock()
	assert.Equal(t, corebgp.LargeCommunitiesPathAttr{
		{GlobalAdmin: 4200000001, LocalData1: 10, LocalData2: 20},
	}, rec.largeCommunities)

	// Reload: merge 2001:db8:0::/48 + 2001:db8:1::/48 -> 2001:db8::/47, keep
	// 2001:db8:10::/48 unchanged, split 2001:db8:20::/47 -> 2001:db8:20::/48.
	writeJSONRuleSet(t, rsPath,
		"2001:db8:0::/48",
		"2001:db8:1::/48",
		"2001:db8:10::/48",
		"2001:db8:20::/48",
	)
	require.Eventually(t, func() bool {
		return slices.Equal(peer.plugin.ipv6Prefixes(), []string{
			"2001:db8:10::/48",
			"2001:db8:20::/48",
			"2001:db8::/47",
		})
	}, 5*time.Second, 20*time.Millisecond, "IPv6 live delta converged")

	peer.plugin.mu.Lock()
	unchanged6 := peer.plugin.ipv6Announces[netip.MustParsePrefix("2001:db8:10::/48")]
	deltaEvents := slices.Clone(peer.plugin.events[eventCursor:])
	peer.plugin.mu.Unlock()
	assert.Equal(t, 1, unchanged6, "unchanged IPv6 prefix must not be re-announced")
	require.Len(t, deltaEvents, 4)
	assert.True(t, strings.HasPrefix(deltaEvents[0], "v6-announce:"), "first delta event must be announce: %v", deltaEvents)
	assert.True(t, strings.HasPrefix(deltaEvents[1], "v6-announce:"), "second delta event must be announce: %v", deltaEvents)
	assert.True(t, strings.HasPrefix(deltaEvents[2], "v6-withdraw:"), "third delta event must be withdraw: %v", deltaEvents)
	assert.True(t, strings.HasPrefix(deltaEvents[3], "v6-withdraw:"), "fourth delta event must be withdraw: %v", deltaEvents)
}

func TestBGPService_ConfigValidationExtendedPartitionsAndStartErrors(t *testing.T) {
	validPeer := option.BGPPeerOptions{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}
	validPfx := badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")}

	invalidCases := []struct {
		name string
		opts option.BGPServiceOptions
	}{
		{
			name: "missing peers",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001},
		},
		{
			name: "unspecified router_id",
			opts: option.BGPServiceOptions{RouterID: addrPtr("0.0.0.0"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "multicast router_id",
			opts: option.BGPServiceOptions{RouterID: addrPtr("224.0.0.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "invalid listen address",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, Listen: &badoption.Addr{}, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "missing remote_address",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{{RemoteAS: 65002}}},
		},
		{
			name: "unspecified remote_address",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("0.0.0.0"), RemoteAS: 65002}}},
		},
		{
			name: "missing local_as",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "missing remote_as",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1")}}},
		},
		{
			name: "local_address family mismatch",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), LocalAddress: addrPtr("::1"), RemoteAS: 65002}}},
		},
		{
			name: "invalid local_address multicast",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx}, Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), LocalAddress: addrPtr("224.0.0.1"), RemoteAS: 65002}}},
		},
		{
			name: "missing rule_set and prefixes",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "unknown family",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, Families: badoption.Listable[string]{"ipv5"}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "invalid origin",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, Origin: "bogus"}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "invalid community",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, Communities: badoption.Listable[string]{"bad"}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "invalid large_community",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, LargeCommunities: badoption.Listable[string]{"1:2"}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "hold_time above 65535s",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, HoldTime: durationPtr(65536 * time.Second)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "negative connect_retry_time",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, ConnectRetryTime: durationPtr(-time.Second)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "negative idle_hold_time",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, IdleHoldTime: durationPtr(-time.Second)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "ipv4 min > max prefix length",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, MinIPv4PrefixLength: uint8Ptr(25), MaxIPv4PrefixLength: uint8Ptr(24)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "ipv4 max > 32 prefix length",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, MaxIPv4PrefixLength: uint8Ptr(33)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "ipv6 min > max prefix length",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, MinIPv6PrefixLength: uint8Ptr(65), MaxIPv6PrefixLength: uint8Ptr(64)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "ipv6 max > 128 prefix length",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, MaxIPv6PrefixLength: uint8Ptr(129)}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "duplicate ipv4 next_hop",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, NextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "duplicate ipv6 next_hop",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, NextHop: badoption.Listable[netip.Addr]{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2")}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
		{
			name: "invalid static prefix",
			opts: option.BGPServiceOptions{RouterID: addrPtr("192.0.2.1"), LocalAS: 65001, BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: badoption.Listable[netip.Prefix]{{}}}, Peers: []option.BGPPeerOptions{validPeer}},
		},
	}

	for _, tc := range invalidCases {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := newConfigOnlyBox("bgp-invalid-ext", &tc.opts)
			assert.Error(t, err)
		})
	}

	t.Run("accepts hold_time boundaries 3s and 65535s", func(t *testing.T) {
		for _, sec := range []time.Duration{3 * time.Second, 65535 * time.Second} {
			_, err := newConfigOnlyBox("bgp-hold-ok", &option.BGPServiceOptions{
				RouterID: addrPtr("192.0.2.1"),
				LocalAS:  65001,
				BGPAnnouncementOptions: option.BGPAnnouncementOptions{
					Prefixes: validPfx,
					HoldTime: durationPtr(sec),
				},
				Peers: []option.BGPPeerOptions{validPeer},
			})
			assert.NoError(t, err, "hold_time=%v", sec)
		}
	})

	t.Run("StartStateInitialize rejects unknown rule_set tag", func(t *testing.T) {
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log: &option.LogOptions{Disabled: true},
				Services: []option.Service{
					{
						Type: C.TypeBGP,
						Tag:  "bgp-missing-rs",
						Options: &option.BGPServiceOptions{
							RouterID: addrPtr("192.0.2.1"),
							LocalAS:  65001,
							BGPAnnouncementOptions: option.BGPAnnouncementOptions{
								RuleSet: badoption.Listable[string]{"does-not-exist"},
							},
							Peers: []option.BGPPeerOptions{validPeer},
						},
					},
				},
			},
		})
		require.NoError(t, err)
		err = instance.Start()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "rule-set not found: does-not-exist")
		_ = instance.Close()
	})
}

func uint8Ptr(v uint8) *uint8 {
	return &v
}

func TestBGPService_PerPeerOverridesAndExplicitClear(t *testing.T) {
	t.Run("JSON per-peer overrides keep unrelated service fields, clear with [], and override scalar zeros", func(t *testing.T) {
		dir := t.TempDir()
		rsPath := filepath.Join(dir, "rs.json")
		writeJSONRuleSet(t, rsPath, "10.0.0.0/24")

		peerInherit := startPassiveLocalPeer(t, "192.0.2.250", 65002, 65001, 0, true, false)
		peerClearV6 := startPassiveLocalPeerOnAddr(t, "::1", "192.0.2.251", 65001, 65001, true, false) // iBGP

		rawConfig := `{
			"log": {"disabled": true},
			"route": {
				"rule_set": [
					{"type": "local", "tag": "svc-rs", "format": "source", "path": ` + strconv.Quote(rsPath) + `}
				]
			},
			"services": [
				{
					"type": "bgp",
					"tag": "bgp-overrides",
					"router_id": "192.0.2.1",
					"local_as": 65001,
					"rule_set": ["svc-rs"],
					"prefixes": ["198.51.100.0/24"],
					"exclude_prefixes": ["10.0.0.0/24"],
					"communities": ["65001:100"],
					"med": 50,
					"local_pref": 150,
					"min_ipv4_prefix_length": 24,
					"allow_default_route": true,
					"hold_time": "30s",
					"connect_retry_time": "100ms",
					"idle_hold_time": "50ms",
					"peers": [
						{
							"remote_address": "127.0.0.1",
							"remote_port": ` + strconv.Itoa(int(peerInherit.port)) + `,
							"remote_as": 65002,
							"prefixes": ["203.0.0.0/16"],
							"exclude_prefixes": [],
							"communities": [],
							"med": 0,
							"min_ipv4_prefix_length": 0,
							"idle_hold_time": "0s"
						},
						{
							"remote_address": "::1",
							"remote_port": ` + strconv.Itoa(int(peerClearV6.port)) + `,
							"remote_as": 65001,
							"families": ["ipv4"],
							"next_hop": ["192.0.2.9"],
							"rule_set": [],
							"prefixes": ["198.18.1.0/24"],
							"local_pref": 0,
							"allow_default_route": false
						}
					]
				}
			]
		}`

		ctx := include.Context(context.Background())
		var opts option.Options
		require.NoError(t, sjson.UnmarshalContext(ctx, []byte(rawConfig), &opts))

		instance, err := box.New(box.Options{Context: ctx, Options: opts})
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		t.Cleanup(func() { _ = instance.Close() })

		require.Eventually(t, func() bool {
			peerInherit.plugin.mu.Lock()
			ok1 := peerInherit.plugin.ipv4EoRCount >= 1
			peerInherit.plugin.mu.Unlock()
			peerClearV6.plugin.mu.Lock()
			ok2 := peerClearV6.plugin.ipv4EoRCount >= 1
			peerClearV6.plugin.mu.Unlock()
			return ok1 && ok2
		}, 5*time.Second, 20*time.Millisecond)

		// Peer 1 (eBGP): kept inherited rule_set (10.0.0.0/24), replaced prefixes
		// with 203.0.0.0/16 (allowed because min_ipv4_prefix_length: 0 overrode 24),
		// cleared exclude_prefixes ([] so 10.0.0.0/24 stays), cleared communities ([]),
		// overrode med=0, and omitted service local_pref.
		assert.Equal(t, []string{"10.0.0.0/24", "203.0.0.0/16"}, peerInherit.plugin.ipv4Prefixes())
		peerInherit.plugin.mu.Lock()
		rec1 := peerInherit.plugin.ipv4RIB[netip.MustParsePrefix("203.0.0.0/16")]
		peerInherit.plugin.mu.Unlock()
		assert.Empty(t, rec1.communities, "explicit communities: [] must clear inherited service communities")
		assert.True(t, rec1.hasMED, "explicit med: 0 must send MED=0")
		assert.Equal(t, uint32(0), rec1.med)
		assert.False(t, rec1.hasLP, "eBGP peer in mixed service must not inherit service local_pref")

		// Peer 2 (iBGP): cleared rule_set ([]), replaced prefixes with 198.18.1.0/24,
		// inherited communities (65001:100) and med (50), overrode local_pref=0.
		assert.Equal(t, []string{"198.18.1.0/24"}, peerClearV6.plugin.ipv4Prefixes())
		peerClearV6.plugin.mu.Lock()
		rec2 := peerClearV6.plugin.ipv4RIB[netip.MustParsePrefix("198.18.1.0/24")]
		peerClearV6.plugin.mu.Unlock()
		assert.Equal(t, []uint32{65001<<16 | 100}, rec2.communities)
		assert.True(t, rec2.hasMED)
		assert.Equal(t, uint32(50), rec2.med)
		assert.True(t, rec2.hasLP)
		assert.Equal(t, uint32(0), rec2.localPref, "explicit local_pref: 0 must override service local_pref: 150")
		assert.Equal(t, netip.MustParseAddr("192.0.2.9"), rec2.nextHop)
	})

	t.Run("explicit local_pref on eBGP peer or eBGP-only service is rejected", func(t *testing.T) {
		lp := uint32(150)
		validPfx := badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")}

		// Mixed service where eBGP peer explicitly sets local_pref -> rejected.
		_, err := newConfigOnlyBox("bgp-ebgp-explicit-lp", &option.BGPServiceOptions{
			RouterID:               addrPtr("192.0.2.1"),
			LocalAS:                65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx},
			Peers: []option.BGPPeerOptions{
				{RemoteAddress: addrPtr("192.0.2.10"), RemoteAS: 65001},
				{RemoteAddress: addrPtr("192.0.2.11"), RemoteAS: 65002, BGPAnnouncementOptions: option.BGPAnnouncementOptions{LocalPref: &lp}},
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "local_pref")

		// Service-level local_pref with zero iBGP peers -> rejected.
		_, err = newConfigOnlyBox("bgp-ebgp-only-svc-lp", &option.BGPServiceOptions{
			RouterID:               addrPtr("192.0.2.1"),
			LocalAS:                65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx, LocalPref: &lp},
			Peers: []option.BGPPeerOptions{
				{RemoteAddress: addrPtr("192.0.2.11"), RemoteAS: 65002},
			},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "local_pref")
	})

	t.Run("explicit connect_retry_time 0s is rejected", func(t *testing.T) {
		_, err := newConfigOnlyBox("bgp-zero-crt", &option.BGPServiceOptions{
			RouterID: addrPtr("192.0.2.1"),
			LocalAS:  65001,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{
				Prefixes:         badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")},
				ConnectRetryTime: durationPtr(0),
			},
			Peers: []option.BGPPeerOptions{{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002}},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "connect_retry_time must be positive")
	})
	t.Run("JSON peer allow_default_route false overrides service true and rejects default route at startup", func(t *testing.T) {
		ctx := include.Context(context.Background())
		var opts option.Options
		raw := `{
			"log": {"disabled": true},
			"services": [
				{
					"type": "bgp",
					"tag": "bgp-default-false",
					"router_id": "192.0.2.1",
					"local_as": 65001,
					"allow_default_route": true,
					"peers": [
						{
							"remote_address": "127.0.0.1",
							"remote_as": 65002,
							"prefixes": ["0.0.0.0/0"],
							"allow_default_route": false
						}
					]
				}
			]
		}`
		require.NoError(t, sjson.UnmarshalContext(ctx, []byte(raw), &opts))
		instance, err := box.New(box.Options{Context: ctx, Options: opts})
		require.NoError(t, err)
		t.Cleanup(func() { _ = instance.Close() })
		err = instance.Start()
		require.Error(t, err)
		assert.ErrorIs(t, err, bgp.ErrDefaultRouteDisallowed)
	})

	t.Run("JSON marshal and unmarshal round-trip preserves explicit empty list overrides while omitting nil fields", func(t *testing.T) {
		ctx := include.Context(context.Background())
		var orig option.Options
		rawIn := `{
			"services": [
				{
					"type": "bgp",
					"tag": "bgp-rt",
					"router_id": "192.0.2.1",
					"local_as": 65001,
					"rule_set": ["svc-rs"],
					"exclude_rule_set": [],
					"exclude_prefixes": ["10.0.0.0/24"],
					"communities": ["65001:100"],
					"allow_default_route": true,
					"peers": [
						{
							"remote_address": "127.0.0.1",
							"remote_as": 65002,
							"exclude_prefixes": [],
							"communities": []
						},
						{
							"remote_address": "::1",
							"remote_as": 65001,
							"rule_set": [],
							"prefixes": ["203.0.113.0/24"],
							"allow_default_route": false
						}
					]
				}
			]
		}`
		require.NoError(t, sjson.UnmarshalContext(ctx, []byte(rawIn), &orig))
		marshaled, err := sjson.MarshalContext(ctx, orig)
		require.NoError(t, err)
		assert.NotContains(t, string(marshaled), `"large_communities"`, "nil list fields must remain omitted on marshal")

		var roundTripped option.Options
		require.NoError(t, sjson.UnmarshalContext(ctx, marshaled, &roundTripped))
		require.Len(t, roundTripped.Services, 1)
		bgpOpts, ok := roundTripped.Services[0].Options.(*option.BGPServiceOptions)
		require.True(t, ok, "expected *option.BGPServiceOptions after round-trip")
		assert.NotNil(t, bgpOpts.ExcludeRuleSet, "service-level explicit [] exclude_rule_set must survive marshal round-trip")
		assert.Empty(t, bgpOpts.ExcludeRuleSet)
		assert.Nil(t, bgpOpts.LargeCommunities, "omitted service-level large_communities must stay nil across marshal round-trip")
		require.Len(t, bgpOpts.Peers, 2)

		assert.Nil(t, bgpOpts.Peers[0].RuleSet, "omitted rule_set must stay nil across marshal round-trip")
		assert.NotNil(t, bgpOpts.Peers[0].ExcludePrefixes, "explicit [] exclude_prefixes must survive marshal round-trip")
		assert.Empty(t, bgpOpts.Peers[0].ExcludePrefixes)
		assert.NotNil(t, bgpOpts.Peers[0].Communities, "explicit [] communities must survive marshal round-trip")
		assert.Empty(t, bgpOpts.Peers[0].Communities)

		assert.NotNil(t, bgpOpts.Peers[1].RuleSet, "explicit [] rule_set must survive marshal round-trip")
		assert.Empty(t, bgpOpts.Peers[1].RuleSet)
		assert.Nil(t, bgpOpts.Peers[1].ExcludePrefixes, "omitted exclude_prefixes must stay nil across marshal round-trip")
		require.NotNil(t, bgpOpts.Peers[1].AllowDefaultRoute, "explicit allow_default_route=false must survive marshal round-trip")
		assert.False(t, *bgpOpts.Peers[1].AllowDefaultRoute, "round-tripped allow_default_route must remain false")

		// Typed-nil Options must marshal cleanly without panicking on a nil map.
		nilOptsSvc := option.Service{
			Type:    C.TypeBGP,
			Tag:     "bgp-nil",
			Options: (*option.BGPServiceOptions)(nil),
		}
		nilEncoded, err := sjson.MarshalContext(ctx, &nilOptsSvc)
		require.NoError(t, err)
		assert.JSONEq(t, `{"type":"bgp","tag":"bgp-nil"}`, string(nilEncoded))
	})
}

func TestBGPService_SchemaGeneratesWithReferenceTags(t *testing.T) {
	raw, err := schema.Generate(include.Context(context.Background()), reflect.TypeFor[option.Options]())
	require.NoError(t, err)

	var doc map[string]any
	require.NoError(t, sjson.Unmarshal(raw, &doc))
	defs, ok := doc["$defs"].(map[string]any)
	require.True(t, ok, "schema must contain $defs")

	serviceDef, ok := defs["Service"].(map[string]any)
	require.True(t, ok, "schema $defs missing Service")
	oneOf, ok := serviceDef["oneOf"].([]any)
	require.True(t, ok, "schema $defs.Service missing oneOf")

	var bgpServiceProps map[string]any
	for _, entry := range oneOf {
		obj, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		props, ok := obj["properties"].(map[string]any)
		if !ok {
			continue
		}
		typeProp, ok := props["type"].(map[string]any)
		if ok && typeProp["const"] == C.TypeBGP {
			bgpServiceProps = props
			break
		}
	}
	require.NotNil(t, bgpServiceProps, "schema $defs.Service.oneOf missing bgp variant")

	peerDef, ok := defs["BGPPeerOptions"].(map[string]any)
	require.True(t, ok, "schema $defs missing BGPPeerOptions")
	peerProps, ok := peerDef["properties"].(map[string]any)
	require.True(t, ok, "schema $defs.BGPPeerOptions missing properties")

	assertRuleSetRef := func(owner string, props map[string]any) {
		for _, field := range []string{"rule_set", "exclude_rule_set"} {
			fieldSchema, ok := props[field].(map[string]any)
			require.True(t, ok, "%s.properties missing %s", owner, field)
			anyOf, ok := fieldSchema["anyOf"].([]any)
			require.True(t, ok, "%s.properties.%s missing anyOf", owner, field)
			require.Len(t, anyOf, 2, "%s.properties.%s expected scalar+array anyOf", owner, field)

			scalarBranch, ok := anyOf[0].(map[string]any)
			require.True(t, ok, "%s.properties.%s anyOf[0] must be object", owner, field)
			assert.Equal(t, "rule_set", scalarBranch["x-tag-reference"],
				"%s.properties.%s scalar branch must declare x-tag-reference=rule_set", owner, field)

			arrayBranch, ok := anyOf[1].(map[string]any)
			require.True(t, ok, "%s.properties.%s anyOf[1] must be object", owner, field)
			items, ok := arrayBranch["items"].(map[string]any)
			require.True(t, ok, "%s.properties.%s array branch missing items", owner, field)
			assert.Equal(t, "rule_set", items["x-tag-reference"],
				"%s.properties.%s array items must declare x-tag-reference=rule_set", owner, field)
		}
	}

	assertRuleSetRef("Service(bgp)", bgpServiceProps)
	assertRuleSetRef("BGPPeerOptions", peerProps)
}

func TestBGPService_ListenerFamilyAndPassivePeerCompatibility(t *testing.T) {
	validPfx := badoption.Listable[netip.Prefix]{netip.MustParsePrefix("10.0.0.0/24")}

	t.Run("passive peer IP family validation against listener address", func(t *testing.T) {
		cases := []struct {
			name    string
			listen  *badoption.Addr
			peer    string
			nextHop []netip.Addr
			wantErr bool
		}{
			{
				name:    "listen_port alone (IPv4 0.0.0.0) rejects passive IPv6 peer",
				listen:  nil,
				peer:    "::1",
				nextHop: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
				wantErr: true,
			},
			{
				name:    "IPv4 listen 127.0.0.1 rejects passive IPv6 peer",
				listen:  addrPtr("127.0.0.1"),
				peer:    "::1",
				nextHop: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
				wantErr: true,
			},
			{
				name:    "specific IPv6 listen ::1 rejects passive IPv4 peer",
				listen:  addrPtr("::1"),
				peer:    "127.0.0.1",
				wantErr: true,
			},
			{
				name:    "wildcard IPv6 listen :: accepts passive IPv4 peer",
				listen:  addrPtr("::"),
				peer:    "127.0.0.1",
				wantErr: false,
			},
			{
				name:    "wildcard IPv6 listen :: accepts passive IPv6 peer",
				listen:  addrPtr("::"),
				peer:    "::1",
				nextHop: []netip.Addr{netip.MustParseAddr("2001:db8::1")},
				wantErr: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := newConfigOnlyBox("bgp-lis-fam", &option.BGPServiceOptions{
					RouterID:   addrPtr("192.0.2.1"),
					LocalAS:    65001,
					Listen:     tc.listen,
					ListenPort: 1791,
					BGPAnnouncementOptions: option.BGPAnnouncementOptions{
						Prefixes: validPfx,
						NextHop:  badoption.Listable[netip.Addr](tc.nextHop),
					},
					Peers: []option.BGPPeerOptions{
						{RemoteAddress: addrPtr(tc.peer), RemoteAS: 65002, Passive: true},
					},
				})
				if tc.wantErr {
					require.Error(t, err)
					assert.Contains(t, err.Error(), "incompatible with listener address")
				} else {
					require.NoError(t, err)
				}
			})
		}
	})

	t.Run("listen_port without listen binds IPv4 only and does not accept IPv6 connections", func(t *testing.T) {
		probeLis, err := net.Listen("tcp4", "0.0.0.0:0")
		require.NoError(t, err)
		port := uint16(probeLis.Addr().(*net.TCPAddr).Port)
		require.NoError(t, probeLis.Close())

		instance, err := newConfigOnlyBox("bgp-v4-only-lis", &option.BGPServiceOptions{
			RouterID:               addrPtr("192.0.2.1"),
			LocalAS:                65001,
			ListenPort:             port,
			BGPAnnouncementOptions: option.BGPAnnouncementOptions{Prefixes: validPfx},
			Peers: []option.BGPPeerOptions{
				{RemoteAddress: addrPtr("127.0.0.1"), RemoteAS: 65002, Passive: true},
			},
		})
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		t.Cleanup(func() { _ = instance.Close() })

		// IPv4 connection succeeds.
		v4Conn, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))), 2*time.Second)
		require.NoError(t, err)
		_ = v4Conn.Close()

		// IPv6 connection to [::1] on the same port must fail because the
		// listener bound tcp4 0.0.0.0 rather than dual-stack [::].
		v6Conn, v6Err := net.DialTimeout("tcp6", net.JoinHostPort("::1", strconv.Itoa(int(port))), 500*time.Millisecond)
		if v6Conn != nil {
			_ = v6Conn.Close()
		}
		assert.Error(t, v6Err, "listen_port without listen must not accept IPv6 connections")
	})
}
