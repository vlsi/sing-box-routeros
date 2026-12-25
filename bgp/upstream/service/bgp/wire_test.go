//go:build with_bgp

package bgp

import (
	"net/netip"
	"testing"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingUpdateWriter struct {
	updates [][]byte
}

func (w *recordingUpdateWriter) WriteUpdate(b []byte) error {
	cp := make([]byte, len(b))
	copy(cp, b)
	w.updates = append(w.updates, cp)
	return nil
}

type decodedUpdate struct {
	withdrawn        []netip.Prefix
	origin           uint8
	hasOrigin        bool
	asPath           []uint32
	hasASPath        bool
	nextHop          netip.Addr
	med              uint32
	hasMED           bool
	localPref        uint32
	hasLocalPref     bool
	communities      []uint32
	largeCommunities corebgp.LargeCommunitiesPathAttr
	nlri             []netip.Prefix
	ipv6NextHops     []netip.Addr
	ipv6NLRI         []netip.Prefix
	ipv6Withdrawn    []netip.Prefix
}

func newTestUpdateDecoder() *corebgp.UpdateDecoder[*decodedUpdate] {
	reachFn := corebgp.NewMPReachNLRIDecodeFn[*decodedUpdate](
		func(u *decodedUpdate, afi uint16, safi uint8, nh, nlri []byte) error {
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
	unreachFn := corebgp.NewMPUnreachNLRIDecodeFn[*decodedUpdate](
		func(u *decodedUpdate, afi uint16, safi uint8, withdrawn []byte) error {
			if afi == corebgp.AFI_IPV6 && safi == corebgp.SAFI_UNICAST {
				prefixes, err := corebgp.DecodeMPIPv6Prefixes(withdrawn)
				if err != nil {
					return err
				}
				u.ipv6Withdrawn = prefixes
			}
			return nil
		},
	)
	return corebgp.NewUpdateDecoder[*decodedUpdate](
		corebgp.NewWithdrawnRoutesDecodeFn[*decodedUpdate](func(u *decodedUpdate, withdrawn []netip.Prefix) error {
			u.withdrawn = withdrawn
			return nil
		}),
		func(u *decodedUpdate, code uint8, flags corebgp.PathAttrFlags, b []byte) error {
			switch code {
			case corebgp.PATH_ATTR_ORIGIN:
				var o corebgp.OriginPathAttr
				if err := o.Decode(flags, b); err != nil {
					return err
				}
				u.origin = uint8(o)
				u.hasOrigin = true
			case corebgp.PATH_ATTR_AS_PATH:
				var a corebgp.ASPathAttr
				if err := a.Decode(flags, b); err != nil {
					return err
				}
				u.asPath = a.ASSequence
				u.hasASPath = true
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
				u.hasLocalPref = true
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
		corebgp.NewNLRIDecodeFn[*decodedUpdate](func(u *decodedUpdate, nlri []netip.Prefix) error {
			u.nlri = nlri
			return nil
		}),
	)
}

func TestWireIPv4Announce_EBGPAttributesAndMultiPacketPacking(t *testing.T) {
	med := uint32(25)
	attrs, err := encodeRouteAttributes(routeAttributes{
		origin:      originIGP,
		localAS:     4200000001,
		isIBGP:      false,
		ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
		med:         &med,
		communities: []uint32{65001<<16 | 100, 0xFFFFFF01},
		largeCommunities: []largeCommunity{
			{globalAdmin: 4200000001, localData1: 1, localData2: 200},
		},
	})
	require.NoError(t, err)

	// 2500 /24 prefixes exceed a single 4096-byte BGP UPDATE and force packing
	// into multiple valid packets.
	want := make([]netip.Prefix, 0, 2500)
	writer := &recordingUpdateWriter{}
	packer := newIPv4AnnouncePacker(writer, attrs.ipv4Attrs, make([]byte, 0, maxUpdateBodyLen))
	for i := 0; i < 2500; i++ {
		p := ipv4Prefix{
			addr: [4]byte{10, byte(i >> 8), byte(i & 0xFF), 0},
			bits: 24,
		}
		want = append(want, p.toNetip())
		require.NoError(t, packer.add(p))
	}
	require.NoError(t, packer.flush())
	require.Greater(t, len(writer.updates), 1, "2500 IPv4 /24 prefixes must span multiple UPDATE messages")

	decoder := newTestUpdateDecoder()
	var got []netip.Prefix
	for idx, raw := range writer.updates {
		assert.LessOrEqual(t, len(raw), maxUpdateBodyLen, "packet %d body length", idx)
		u := &decodedUpdate{}
		require.NoError(t, decoder.Decode(u, raw), "decode packet %d", idx)
		assert.True(t, u.hasOrigin)
		assert.Equal(t, originIGP, u.origin)
		assert.Equal(t, []uint32{4200000001}, u.asPath)
		assert.Equal(t, netip.MustParseAddr("192.0.2.1"), u.nextHop)
		assert.True(t, u.hasMED)
		assert.Equal(t, uint32(25), u.med)
		assert.False(t, u.hasLocalPref, "eBGP UPDATE must omit LOCAL_PREF")
		assert.Equal(t, []uint32{65001<<16 | 100, 0xFFFFFF01}, u.communities)
		assert.Equal(t, corebgp.LargeCommunitiesPathAttr{
			{GlobalAdmin: 4200000001, LocalData1: 1, LocalData2: 200},
		}, u.largeCommunities)
		got = append(got, u.nlri...)
	}
	assert.Equal(t, want, got)
}

func TestWireIPv4Announce_IBGPEmptyASPathAndLocalPref(t *testing.T) {
	lp := uint32(150)
	attrs, err := encodeRouteAttributes(routeAttributes{
		origin:      originIncomplete,
		localAS:     65001,
		isIBGP:      true,
		ipv4NextHop: netip.MustParseAddr("192.0.2.5"),
		localPref:   &lp,
	})
	require.NoError(t, err)

	writer := &recordingUpdateWriter{}
	packer := newIPv4AnnouncePacker(writer, attrs.ipv4Attrs, make([]byte, 0, maxUpdateBodyLen))
	require.NoError(t, packer.add(ipv4Prefix{addr: [4]byte{198, 51, 100, 0}, bits: 24}))
	require.NoError(t, packer.flush())
	require.Len(t, writer.updates, 1)

	u := &decodedUpdate{}
	require.NoError(t, newTestUpdateDecoder().Decode(u, writer.updates[0]))
	assert.Equal(t, originIncomplete, u.origin)
	assert.Empty(t, u.asPath)
	assert.True(t, u.hasLocalPref)
	assert.Equal(t, uint32(150), u.localPref)
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}, u.nlri)
}

func TestWireIPv4Withdraw_MultiPacketPacking(t *testing.T) {
	want := make([]netip.Prefix, 0, 1500)
	writer := &recordingUpdateWriter{}
	packer := newIPv4WithdrawPacker(writer, make([]byte, 0, maxUpdateBodyLen))
	for i := 0; i < 1500; i++ {
		p := ipv4Prefix{
			addr: [4]byte{172, 16 + byte(i>>8), byte(i & 0xFF), 0},
			bits: 24,
		}
		want = append(want, p.toNetip())
		require.NoError(t, packer.add(p))
	}
	require.NoError(t, packer.flush())
	require.Greater(t, len(writer.updates), 1)

	decoder := newTestUpdateDecoder()
	var got []netip.Prefix
	for idx, raw := range writer.updates {
		assert.LessOrEqual(t, len(raw), maxUpdateBodyLen, "withdraw packet %d body length", idx)
		u := &decodedUpdate{}
		require.NoError(t, decoder.Decode(u, raw))
		assert.Empty(t, u.nlri)
		got = append(got, u.withdrawn...)
	}
	assert.Equal(t, want, got)
}

func TestWireIPv6_AnnounceAndWithdrawMPBGP(t *testing.T) {
	attrs, err := encodeRouteAttributes(routeAttributes{
		origin:      originIGP,
		localAS:     65001,
		isIBGP:      false,
		ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
	})
	require.NoError(t, err)

	// 700 /48 IPv6 prefixes (7 bytes each = 4900 bytes) span two MP_REACH_NLRI
	// UPDATE packets and require 2-byte extended attribute lengths.
	want := make([]netip.Prefix, 0, 700)
	writer := &recordingUpdateWriter{}
	announce := newIPv6AnnouncePacker(writer, attrs.ipv6Attrs, attrs.ipv6NH, make([]byte, 0, maxUpdateBodyLen))
	for i := 0; i < 700; i++ {
		var raw [16]byte
		raw[0] = 0x20
		raw[1] = 0x01
		raw[2] = 0x0d
		raw[3] = 0xb8
		raw[4] = byte(i >> 8)
		raw[5] = byte(i & 0xFF)
		p := ipv6Prefix{addr: raw, bits: 48}
		want = append(want, p.toNetip())
		require.NoError(t, announce.add(p))
	}
	require.NoError(t, announce.flush())
	require.Greater(t, len(writer.updates), 1)

	decoder := newTestUpdateDecoder()
	var gotAnnounced []netip.Prefix
	for idx, raw := range writer.updates {
		assert.LessOrEqual(t, len(raw), maxUpdateBodyLen, "ipv6 announce packet %d", idx)
		u := &decodedUpdate{}
		require.NoError(t, decoder.Decode(u, raw))
		assert.Equal(t, []netip.Addr{netip.MustParseAddr("2001:db8::1")}, u.ipv6NextHops)
		assert.Equal(t, []uint32{65001}, u.asPath)
		gotAnnounced = append(gotAnnounced, u.ipv6NLRI...)
	}
	assert.Equal(t, want, gotAnnounced)

	wWriter := &recordingUpdateWriter{}
	withdraw := newIPv6WithdrawPacker(wWriter, make([]byte, 0, maxUpdateBodyLen))
	for i := 0; i < 700; i++ {
		var raw [16]byte
		raw[0] = 0x20
		raw[1] = 0x01
		raw[2] = 0x0d
		raw[3] = 0xb8
		raw[4] = byte(i >> 8)
		raw[5] = byte(i & 0xFF)
		require.NoError(t, withdraw.add(ipv6Prefix{addr: raw, bits: 48}))
	}
	require.NoError(t, withdraw.flush())
	require.Greater(t, len(wWriter.updates), 1)

	var gotWithdrawn []netip.Prefix
	for _, raw := range wWriter.updates {
		assert.LessOrEqual(t, len(raw), maxUpdateBodyLen)
		u := &decodedUpdate{}
		require.NoError(t, decoder.Decode(u, raw))
		gotWithdrawn = append(gotWithdrawn, u.ipv6Withdrawn...)
	}
	assert.Equal(t, want, gotWithdrawn)
}

func TestIsEndOfRIB(t *testing.T) {
	assert.True(t, isEndOfRIB(ipv4EndOfRIB), "ipv4 End-of-RIB")
	assert.True(t, isEndOfRIB(ipv6EndOfRIB), "ipv6 End-of-RIB")
	assert.True(t, isEndOfRIB([]byte{0, 0, 0, 7, 0x90, 0x0f, 0, 3, 0, 2, 1}), "extended-length ipv6 End-of-RIB")
	assert.False(t, isEndOfRIB([]byte{0, 3, 0x18, 10, 0, 0, 0}), "non-empty ipv4 withdraw")
	assert.False(t, isEndOfRIB([]byte{0, 0, 0, 10, 0x80, 0x0f, 7, 0, 2, 1, 0x20, 0x20, 0x01, 0x0d, 0xb8}), "non-empty ipv6 withdraw")
	assert.False(t, isEndOfRIB([]byte{0, 0}), "truncated update")
}

func TestParseCommunityAndLargeCommunity(t *testing.T) {
	validCommunities := map[string]uint32{
		"0:0":               0,
		"65001:100":         65001<<16 | 100,
		"65535:65535":       0xFFFFFFFF,
		"no-export":         0xFFFFFF01,
		"no-advertise":      0xFFFFFF02,
		"blackhole":         0xFFFF029A,
		"graceful-shutdown": 0xFFFF0000,
	}
	for input, want := range validCommunities {
		got, err := parseCommunity(input)
		require.NoError(t, err, "parseCommunity(%q)", input)
		assert.Equal(t, want, got, "parseCommunity(%q)", input)
	}

	for _, bad := range []string{"", "65001", "65536:1", "1:65536", "foo:bar", "1:2:3"} {
		_, err := parseCommunity(bad)
		assert.Error(t, err, "parseCommunity(%q)", bad)
	}

	gotLC, err := parseLargeCommunity("4200000001:10:20")
	require.NoError(t, err)
	assert.Equal(t, largeCommunity{globalAdmin: 4200000001, localData1: 10, localData2: 20}, gotLC)

	for _, bad := range []string{"", "1:2", "1:2:3:4", "4294967296:0:0"} {
		_, err := parseLargeCommunity(bad)
		assert.Error(t, err, "parseLargeCommunity(%q)", bad)
	}
}
