//go:build with_bgp

package bgp

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/jwhited/corebgp"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type recordingUpdateWriter struct {
	updates [][]byte
	failAt  int
	err     error
}

func (w *recordingUpdateWriter) WriteUpdate(b []byte) error {
	if w.err != nil && len(w.updates) >= w.failAt {
		return w.err
	}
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
		assert.Equal(t, uint8(0), u.origin, "RFC 4271 ORIGIN IGP must be 0")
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
	assert.Equal(t, uint8(2), u.origin, "RFC 4271 ORIGIN INCOMPLETE must be 2")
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
	t.Run("announce spans multiple MP_REACH_NLRI packets", func(t *testing.T) {
		attrs, err := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			isIBGP:      false,
			ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
		})
		require.NoError(t, err)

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
	})

	t.Run("withdraw spans multiple MP_UNREACH_NLRI packets", func(t *testing.T) {
		want := make([]netip.Prefix, 0, 700)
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
			p := ipv6Prefix{addr: raw, bits: 48}
			want = append(want, p.toNetip())
			require.NoError(t, withdraw.add(p))
		}
		require.NoError(t, withdraw.flush())
		require.Greater(t, len(wWriter.updates), 1)

		decoder := newTestUpdateDecoder()
		var gotWithdrawn []netip.Prefix
		for _, raw := range wWriter.updates {
			assert.LessOrEqual(t, len(raw), maxUpdateBodyLen)
			u := &decodedUpdate{}
			require.NoError(t, decoder.Decode(u, raw))
			gotWithdrawn = append(gotWithdrawn, u.ipv6Withdrawn...)
		}
		assert.Equal(t, want, gotWithdrawn)
	})
}

func TestIsEndOfRIB(t *testing.T) {
	cases := []struct {
		name string
		body []byte
		want bool
	}{
		{name: "ipv4 End-of-RIB", body: ipv4EndOfRIB, want: true},
		{name: "ipv6 End-of-RIB", body: ipv6EndOfRIB, want: true},
		{name: "extended-length ipv6 End-of-RIB", body: []byte{0, 0, 0, 7, 0x90, 0x0f, 0, 3, 0, 2, 1}, want: true},
		{name: "non-empty ipv4 withdraw", body: []byte{0, 3, 0x18, 10, 0, 0, 0}, want: false},
		{name: "valid non-empty ipv6 withdraw", body: []byte{0, 0, 0, 11, 0x80, 0x0f, 8, 0, 2, 1, 0x20, 0x20, 0x01, 0x0d, 0xb8}, want: false},
		{name: "malformed attr length ipv6 withdraw", body: []byte{0, 0, 0, 10, 0x80, 0x0f, 7, 0, 2, 1, 0x20, 0x20, 0x01, 0x0d, 0xb8}, want: false},
		{name: "6-byte non-MP_UNREACH attribute", body: []byte{0, 0, 0, 6, 0x80, 0x0e, 3, 0, 2, 1}, want: false},
		{name: "7-byte non-MP_UNREACH attribute", body: []byte{0, 0, 0, 7, 0x90, 0x0e, 0, 3, 0, 2, 1}, want: false},
		{name: "6-byte MP_UNREACH with extended-length flag set", body: []byte{0, 0, 0, 6, 0x90, 0x0f, 3, 0, 2, 1}, want: false},
		{name: "7-byte MP_UNREACH without extended-length flag", body: []byte{0, 0, 0, 7, 0x80, 0x0f, 0, 3, 0, 2, 1}, want: false},
		{name: "7-byte MP_UNREACH with wrong payload length", body: []byte{0, 0, 0, 7, 0x90, 0x0f, 0, 2, 0, 2, 1}, want: false},
		{name: "ipv4 announce UPDATE", body: []byte{0, 0, 0, 4, 0x40, 0x01, 0x01, 0x00, 0x18, 10, 0, 0}, want: false},
		{name: "truncated update", body: []byte{0, 0}, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isEndOfRIB(tc.body))
		})
	}
}

func TestParseOrigin(t *testing.T) {
	valid := []struct {
		name  string
		input string
		want  uint8
	}{
		{name: "empty defaults to IGP (0)", input: "", want: 0},
		{name: "igp", input: "igp", want: 0},
		{name: "IGP uppercase", input: "IGP", want: 0},
		{name: "egp", input: "egp", want: 1},
		{name: "incomplete", input: "incomplete", want: 2},
	}
	for _, tc := range valid {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseOrigin(tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
	t.Run("invalid origin rejected", func(t *testing.T) {
		_, err := parseOrigin("unknown")
		assert.Error(t, err)
	})
}

func TestParseCommunityAndLargeCommunity(t *testing.T) {
	validCommunities := []struct {
		name  string
		input string
		want  uint32
	}{
		{name: "zero", input: "0:0", want: 0},
		{name: "asn_value", input: "65001:100", want: 65001<<16 | 100},
		{name: "max_uint16_pair", input: "65535:65535", want: 0xFFFFFFFF},
		{name: "no-export", input: "no-export", want: 0xFFFFFF01},
		{name: "no-advertise", input: "no-advertise", want: 0xFFFFFF02},
		{name: "no-export-subconfed", input: "no-export-subconfed", want: 0xFFFFFF03},
		{name: "no-peer", input: "no-peer", want: 0xFFFFFF04},
		{name: "blackhole", input: "blackhole", want: 0xFFFF029A},
		{name: "graceful-shutdown", input: "graceful-shutdown", want: 0xFFFF0000},
	}
	for _, tc := range validCommunities {
		t.Run("valid_community/"+tc.name, func(t *testing.T) {
			got, err := parseCommunity(tc.input)
			require.NoError(t, err, "parseCommunity(%q)", tc.input)
			assert.Equal(t, tc.want, got, "parseCommunity(%q)", tc.input)
		})
	}

	invalidCommunities := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "missing_colon", input: "65001"},
		{name: "asn_overflow", input: "65536:1"},
		{name: "value_overflow", input: "1:65536"},
		{name: "non_numeric", input: "foo:bar"},
		{name: "too_many_parts", input: "1:2:3"},
	}
	for _, tc := range invalidCommunities {
		t.Run("invalid_community/"+tc.name, func(t *testing.T) {
			_, err := parseCommunity(tc.input)
			assert.Error(t, err, "parseCommunity(%q)", tc.input)
		})
	}

	t.Run("valid_large_community", func(t *testing.T) {
		gotLC, err := parseLargeCommunity("4200000001:10:20")
		require.NoError(t, err)
		assert.Equal(t, largeCommunity{globalAdmin: 4200000001, localData1: 10, localData2: 20}, gotLC)
	})

	invalidLarge := []struct {
		name  string
		input string
	}{
		{name: "empty", input: ""},
		{name: "too_few_parts", input: "1:2"},
		{name: "too_many_parts", input: "1:2:3:4"},
		{name: "global_admin_overflow", input: "4294967296:0:0"},
		{name: "local_data1_overflow", input: "1:4294967296:0"},
		{name: "local_data2_overflow", input: "1:0:4294967296"},
	}
	for _, tc := range invalidLarge {
		t.Run("invalid_large_community/"+tc.name, func(t *testing.T) {
			_, err := parseLargeCommunity(tc.input)
			assert.Error(t, err, "parseLargeCommunity(%q)", tc.input)
		})
	}
}

func TestWireEncodingEdgesBoundariesAndErrors(t *testing.T) {
	t.Run("non-byte-aligned IPv4 and IPv6 prefixes round-trip accurately", func(t *testing.T) {
		attrs, err := encodeRouteAttributes(routeAttributes{
			origin:      1, // RFC 4271 EGP
			localAS:     65001,
			ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
			ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
			communities: []uint32{65001<<16 | 1},
		})
		require.NoError(t, err)

		v4Inputs := []string{"128.0.0.0/1", "10.128.0.0/9", "192.0.2.128/25", "198.51.100.7/32"}
		w4 := &recordingUpdateWriter{}
		p4 := newIPv4AnnouncePacker(w4, attrs.ipv4Attrs, make([]byte, 0, maxUpdateBodyLen))
		for _, s := range v4Inputs {
			p := netip.MustParsePrefix(s)
			require.NoError(t, p4.add(ipv4Prefix{addr: p.Addr().As4(), bits: uint8(p.Bits())}))
		}
		require.NoError(t, p4.flush())
		require.Len(t, w4.updates, 1)
		u4 := &decodedUpdate{}
		require.NoError(t, newTestUpdateDecoder().Decode(u4, w4.updates[0]))
		assert.Equal(t, uint8(1), u4.origin, "RFC 4271 ORIGIN EGP must be 1")
		assert.Equal(t, []uint32{65001<<16 | 1}, u4.communities)
		var got4 []string
		for _, p := range u4.nlri {
			got4 = append(got4, p.String())
		}
		assert.Equal(t, v4Inputs, got4)

		v6Inputs := []string{"2001:db8:8000::/49", "2001:db8::1/128", "8000::/1"}
		w6 := &recordingUpdateWriter{}
		p6 := newIPv6AnnouncePacker(w6, attrs.ipv6Attrs, attrs.ipv6NH, make([]byte, 0, maxUpdateBodyLen))
		for _, s := range v6Inputs {
			p := netip.MustParsePrefix(s)
			require.NoError(t, p6.add(ipv6Prefix{addr: p.Addr().As16(), bits: uint8(p.Bits())}))
		}
		require.NoError(t, p6.flush())
		require.Len(t, w6.updates, 1)
		u6 := &decodedUpdate{}
		require.NoError(t, newTestUpdateDecoder().Decode(u6, w6.updates[0]))
		var got6 []string
		for _, p := range u6.ipv6NLRI {
			got6 = append(got6, p.String())
		}
		assert.Equal(t, v6Inputs, got6)
	})

	t.Run("attributes over 255 bytes use extended length flag and decode cleanly", func(t *testing.T) {
		comms63 := make([]uint32, 63) // 252 bytes (<= 255, non-extended)
		comms64 := make([]uint32, 64) // 256 bytes (> 255, extended)
		for i := range comms64 {
			comms64[i] = 65001<<16 | uint32(i+1)
			if i < len(comms63) {
				comms63[i] = comms64[i]
			}
		}

		a252, err := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
			communities: comms63,
		})
		require.NoError(t, err)
		a256, err := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
			communities: comms64,
		})
		require.NoError(t, err)
		// 1 extra community (4 bytes) + 1 extra byte for 2-byte extended length = +5 bytes.
		assert.Equal(t, len(a252.ipv4Attrs)+5, len(a256.ipv4Attrs))

		w := &recordingUpdateWriter{}
		p := newIPv4AnnouncePacker(w, a256.ipv4Attrs, make([]byte, 0, maxUpdateBodyLen))
		require.NoError(t, p.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 24}))
		require.NoError(t, p.flush())
		u := &decodedUpdate{}
		require.NoError(t, newTestUpdateDecoder().Decode(u, w.updates[0]))
		assert.Equal(t, comms64, u.communities)
	})

	t.Run("oversized attributes exceeding per-family path attribute budgets are rejected with exact limits", func(t *testing.T) {
		// 1015 communities = 4060 bytes + 4-byte attr header + ORIGIN(4) + AS_PATH(10) + NEXT_HOP(7) = 4085 bytes > 4068.
		// Test right above the per-family budgets (4068 for IPv4, 4031 for IPv6) as well as > 4077.
		justOverV4 := make([]uint32, 1012) // 4048 + 4 + 4 + 10 + 7 = 4073 bytes (> 4068, <= 4077)
		_, err4 := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
			communities: justOverV4,
		})
		require.Error(t, err4)
		assert.Contains(t, err4.Error(), "4068")
		assert.Contains(t, err4.Error(), "4077")

		justOverV6 := make([]uint32, 1005) // 4020 + 4 + 4 + 10 = 4038 bytes (> 4031, <= 4077)
		_, err6 := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
			communities: justOverV6,
		})
		require.Error(t, err6)
		assert.Contains(t, err6.Error(), "4031")
		assert.Contains(t, err6.Error(), "4077")
	})

	t.Run("exact 4077-byte fit stays in one packet and 4078 splits into two", func(t *testing.T) {
		// IPv4 withdraw overhead = 2 (withdrawn len) + 2 (path attr len) = 4 bytes.
		// Remaining NLRI budget = 4077 - 4 = 4073 bytes.
		// 1018 x /24 (4 bytes each = 4072 bytes) + 1 x /0 (1 byte) = 4073 bytes exact fit!
		wExact := &recordingUpdateWriter{}
		pw := newIPv4WithdrawPacker(wExact, make([]byte, 0, maxUpdateBodyLen))
		require.NoError(t, pw.flush()) // empty flush is a no-op
		assert.Empty(t, wExact.updates)

		for i := 0; i < 1018; i++ {
			require.NoError(t, pw.add(ipv4Prefix{addr: [4]byte{10, byte(i >> 8), byte(i & 0xFF), 0}, bits: 24}))
		}
		require.NoError(t, pw.add(ipv4Prefix{bits: 0}))
		require.NoError(t, pw.flush())
		require.Len(t, wExact.updates, 1)
		assert.Equal(t, maxUpdateBodyLen, len(wExact.updates[0]))

		// Adding one more /0 (total 4078 bytes) must split into 2 packets.
		wSplit := &recordingUpdateWriter{}
		pw2 := newIPv4WithdrawPacker(wSplit, make([]byte, 0, maxUpdateBodyLen))
		for i := 0; i < 1018; i++ {
			require.NoError(t, pw2.add(ipv4Prefix{addr: [4]byte{10, byte(i >> 8), byte(i & 0xFF), 0}, bits: 24}))
		}
		require.NoError(t, pw2.add(ipv4Prefix{bits: 0}))
		require.NoError(t, pw2.add(ipv4Prefix{bits: 0}))
		require.NoError(t, pw2.flush())
		assert.Len(t, wSplit.updates, 2)
	})

	t.Run("writer errors propagate on flush and mid-stream auto-flush across all four packers", func(t *testing.T) {
		sentinel := errors.New("write failed")
		attrs, err := encodeRouteAttributes(routeAttributes{
			origin:      0,
			localAS:     65001,
			ipv4NextHop: netip.MustParseAddr("192.0.2.1"),
			ipv6NextHop: netip.MustParseAddr("2001:db8::1"),
		})
		require.NoError(t, err)

		// Empty flush returns nil even when writer errors.
		wErr := &recordingUpdateWriter{failAt: 0, err: sentinel}
		assert.NoError(t, newIPv4AnnouncePacker(wErr, attrs.ipv4Attrs, nil).flush())
		assert.NoError(t, newIPv4WithdrawPacker(wErr, nil).flush())
		assert.NoError(t, newIPv6AnnouncePacker(wErr, attrs.ipv6Attrs, attrs.ipv6NH, nil).flush())
		assert.NoError(t, newIPv6WithdrawPacker(wErr, nil).flush())

		// Flush error propagation on all 4 packers.
		p4a := newIPv4AnnouncePacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, attrs.ipv4Attrs, nil)
		require.NoError(t, p4a.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 24}))
		assert.ErrorIs(t, p4a.flush(), sentinel)

		p4w := newIPv4WithdrawPacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, nil)
		require.NoError(t, p4w.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 24}))
		assert.ErrorIs(t, p4w.flush(), sentinel)

		p6a := newIPv6AnnouncePacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, attrs.ipv6Attrs, attrs.ipv6NH, nil)
		require.NoError(t, p6a.add(ipv6Prefix{addr: [16]byte{0x20, 0x01}, bits: 48}))
		assert.ErrorIs(t, p6a.flush(), sentinel)

		p6w := newIPv6WithdrawPacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, nil)
		require.NoError(t, p6w.add(ipv6Prefix{addr: [16]byte{0x20, 0x01}, bits: 48}))
		assert.ErrorIs(t, p6w.flush(), sentinel)

		// Mid-stream auto-flush error on add() across all 4 packers.
		autoErr := func(fn func() error) {
			var gotErr error
			for i := 0; i < 1200; i++ {
				if gotErr = fn(); gotErr != nil {
					break
				}
			}
			assert.ErrorIs(t, gotErr, sentinel)
		}
		p4aAuto := newIPv4AnnouncePacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, attrs.ipv4Attrs, nil)
		autoErr(func() error { return p4aAuto.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 1}, bits: 32}) })

		p4wAuto := newIPv4WithdrawPacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, nil)
		autoErr(func() error { return p4wAuto.add(ipv4Prefix{addr: [4]byte{10, 0, 0, 1}, bits: 32}) })

		p6aAuto := newIPv6AnnouncePacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, attrs.ipv6Attrs, attrs.ipv6NH, nil)
		autoErr(func() error { return p6aAuto.add(ipv6Prefix{addr: [16]byte{0x20, 0x01}, bits: 128}) })

		p6wAuto := newIPv6WithdrawPacker(&recordingUpdateWriter{failAt: 0, err: sentinel}, nil)
		autoErr(func() error { return p6wAuto.add(ipv6Prefix{addr: [16]byte{0x20, 0x01}, bits: 128}) })
	})
}
