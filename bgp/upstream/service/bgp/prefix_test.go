//go:build with_bgp

package bgp

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
)

func mustIPSet(t *testing.T, cidrs ...string) *netipx.IPSet {
	t.Helper()
	var b netipx.IPSetBuilder
	for _, s := range cidrs {
		b.AddPrefix(netip.MustParsePrefix(s))
	}
	set, err := b.IPSet()
	require.NoError(t, err)
	return set
}

func defaultTestPolicy() prefixPolicy {
	return prefixPolicy{
		ipv4Enabled:       true,
		ipv6Enabled:       true,
		allowDefaultRoute: false,
		maxPrefixes:       DefaultMaxPrefixes,
		minIPv4Bits:       0,
		maxIPv4Bits:       32,
		minIPv6Bits:       0,
		maxIPv6Bits:       128,
	}
}

func ipv4Strings(s []ipv4Prefix) []string {
	out := make([]string, len(s))
	for i, p := range s {
		out[i] = p.toNetip().String()
	}
	return out
}

func ipv6Strings(s []ipv6Prefix) []string {
	out := make([]string, len(s))
	for i, p := range s {
		out[i] = p.toNetip().String()
	}
	return out
}

func TestBuildPrefixSnapshot_CombinesAggregatesAndExcludes(t *testing.T) {
	inc1 := mustIPSet(t, "10.0.0.0/24", "10.1.0.0/24", "2001:db8::/32")
	inc2 := mustIPSet(t, "10.0.1.0/24", "198.51.100.0/24")
	exc := mustIPSet(t, "10.1.0.128/25")

	snap, err := buildPrefixSnapshot(
		[]*netipx.IPSet{inc1, inc2},
		[]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
		[]*netipx.IPSet{exc},
		[]netip.Prefix{netip.MustParsePrefix("198.51.100.0/25")},
		defaultTestPolicy(),
	)
	require.NoError(t, err)

	// 10.0.0.0/24 (inc1) + 10.0.1.0/24 (inc2) aggregate into 10.0.0.0/23.
	assert.Equal(t, []string{
		"10.0.0.0/23",
		"10.1.0.0/25",
		"198.18.0.0/15",
		"198.51.100.128/25",
	}, ipv4Strings(snap.ipv4))
	assert.Equal(t, []string{
		"2001:db8::/32",
	}, ipv6Strings(snap.ipv6))
	assert.Equal(t, 5, snap.totalCount())
}

func TestBuildPrefixSnapshot_SingleIPSetFastPathMatchesIPSetPrefixes(t *testing.T) {
	ipSet := mustIPSet(t,
		"1.1.1.0/24",
		"10.0.0.0/24",
		"10.0.1.0/24",
		"192.0.2.1/32",
		"2001:db8:1::/48",
		"2001:db8:2::/48",
	)

	snap, err := buildPrefixSnapshot([]*netipx.IPSet{ipSet}, nil, nil, nil, defaultTestPolicy())
	require.NoError(t, err)

	var want4, want6 []string
	for _, p := range ipSet.Prefixes() {
		if p.Addr().Is4() {
			want4 = append(want4, p.String())
		} else {
			want6 = append(want6, p.String())
		}
	}
	assert.Equal(t, want4, ipv4Strings(snap.ipv4))
	assert.Equal(t, want6, ipv6Strings(snap.ipv6))
}

func TestBuildPrefixSnapshot_FiltersByEnabledFamily(t *testing.T) {
	ipSet := mustIPSet(t, "192.0.2.0/24", "2001:db8::/32")

	t.Run("ipv4_only", func(t *testing.T) {
		policy4Only := defaultTestPolicy()
		policy4Only.ipv6Enabled = false
		snap4, err := buildPrefixSnapshot([]*netipx.IPSet{ipSet}, nil, nil, nil, policy4Only)
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.0/24"}, ipv4Strings(snap4.ipv4))
		assert.Empty(t, snap4.ipv6)
	})

	t.Run("ipv6_only", func(t *testing.T) {
		policy6Only := defaultTestPolicy()
		policy6Only.ipv4Enabled = false
		snap6, err := buildPrefixSnapshot([]*netipx.IPSet{ipSet}, nil, nil, nil, policy6Only)
		require.NoError(t, err)
		assert.Empty(t, snap6.ipv4)
		assert.Equal(t, []string{"2001:db8::/32"}, ipv6Strings(snap6.ipv6))
	})
}

func TestBuildPrefixSnapshot_RejectsDisallowedPrefixes(t *testing.T) {
	t.Run("ipv4 default route refused when disallowed", func(t *testing.T) {
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, nil, nil, defaultTestPolicy())
		assert.ErrorIs(t, err, ErrDefaultRouteDisallowed)
	})

	t.Run("ipv6 default route refused when disallowed", func(t *testing.T) {
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("::/0")}, nil, nil, defaultTestPolicy())
		assert.ErrorIs(t, err, ErrDefaultRouteDisallowed)
	})

	t.Run("default route accepted when explicitly enabled", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.allowDefaultRoute = true
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		}, nil, nil, policy)
		require.NoError(t, err)
		assert.Equal(t, []string{"0.0.0.0/0"}, ipv4Strings(snap.ipv4))
		assert.Equal(t, []string{"::/0"}, ipv6Strings(snap.ipv6))
	})

	t.Run("ipv4 multicast and covering supernets refused", func(t *testing.T) {
		for _, cidr := range []string{"224.0.0.0/4", "224.0.0.0/24", "192.0.0.0/2", "128.0.0.0/1"} {
			t.Run(cidr, func(t *testing.T) {
				_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil, defaultTestPolicy())
				assert.ErrorIs(t, err, ErrUnexpectedPrefix)
			})
		}
	})

	t.Run("ipv6 multicast and covering supernets refused", func(t *testing.T) {
		for _, cidr := range []string{"ff00::/8", "ff02::/16", "f000::/4", "fe00::/7"} {
			t.Run(cidr, func(t *testing.T) {
				_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix(cidr)}, nil, nil, defaultTestPolicy())
				assert.ErrorIs(t, err, ErrUnexpectedPrefix)
			})
		}
	})

	t.Run("adjacent non-overlapping boundaries accepted", func(t *testing.T) {
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("192.0.0.0/3"),
			netip.MustParsePrefix("fe00::/8"),
		}, nil, nil, defaultTestPolicy())
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.0.0/3"}, ipv4Strings(snap.ipv4))
		assert.Equal(t, []string{"fe00::/8"}, ipv6Strings(snap.ipv6))
	})

	t.Run("ipv4 prefix shorter than min refused", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.minIPv4Bits = 8
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/7")}, nil, nil, policy)
		assert.ErrorIs(t, err, ErrPrefixLengthOutOfRange)
	})

	t.Run("ipv4 prefix at exact min and max accepted", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.minIPv4Bits = 8
		policy.maxIPv4Bits = 24
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.0.2.0/24"),
		}, nil, nil, policy)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.0/8", "192.0.2.0/24"}, ipv4Strings(snap.ipv4))
	})

	t.Run("ipv4 prefix longer than max refused", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.maxIPv4Bits = 24
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/25")}, nil, nil, policy)
		assert.ErrorIs(t, err, ErrPrefixLengthOutOfRange)
	})

	t.Run("ipv6 prefix shorter than min refused", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.minIPv6Bits = 16
		policy.maxIPv6Bits = 48
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("2000::/15")}, nil, nil, policy)
		assert.ErrorIs(t, err, ErrPrefixLengthOutOfRange)
	})

	t.Run("ipv6 prefix at exact min and max accepted", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.minIPv6Bits = 16
		policy.maxIPv6Bits = 48
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("2001::/16"),
			netip.MustParsePrefix("2002:db8:1::/48"),
		}, nil, nil, policy)
		require.NoError(t, err)
		assert.Equal(t, []string{"2001::/16", "2002:db8:1::/48"}, ipv6Strings(snap.ipv6))
	})

	t.Run("ipv6 prefix longer than max refused", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.minIPv6Bits = 16
		policy.maxIPv6Bits = 48
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("2001:db8::/49")}, nil, nil, policy)
		assert.ErrorIs(t, err, ErrPrefixLengthOutOfRange)
	})

	t.Run("max_prefixes exact limit accepted", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.maxPrefixes = 2
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
		}, nil, nil, policy)
		require.NoError(t, err)
		assert.Equal(t, 2, snap.totalCount())
	})

	t.Run("max_prefixes limit+1 refused", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.maxPrefixes = 2
		_, err := buildPrefixSnapshot(nil, []netip.Prefix{
			netip.MustParsePrefix("192.0.2.0/24"),
			netip.MustParsePrefix("198.51.100.0/24"),
			netip.MustParsePrefix("203.0.113.0/24"),
		}, nil, nil, policy)
		assert.ErrorIs(t, err, ErrMaxPrefixesExceeded)
	})

	t.Run("invalid prefix rejected by validatePrefix", func(t *testing.T) {
		assert.ErrorIs(t, defaultTestPolicy().validatePrefix(netip.Prefix{}), ErrUnexpectedPrefix)
		assert.Equal(t, netip.Prefix{}, normalizePrefix(netip.Prefix{}))
	})
}

func TestDiffIPv4_ExactDeltaAcrossMergeSplitAndUnchanged(t *testing.T) {
	prev, err := buildPrefixSnapshot([]*netipx.IPSet{
		mustIPSet(t, "10.0.0.0/24", "10.1.0.0/24", "10.2.0.0/24", "192.0.2.0/23"),
	}, nil, nil, nil, defaultTestPolicy())
	require.NoError(t, err)

	// 10.0.0.0/24 + 10.0.1.0/24 merges into 10.0.0.0/23; 10.1.0.0/24 is unchanged;
	// 10.2.0.0/24 is removed; 192.0.2.0/23 splits into 192.0.2.0/24.
	next, err := buildPrefixSnapshot([]*netipx.IPSet{
		mustIPSet(t, "10.0.0.0/24", "10.0.1.0/24", "10.1.0.0/24", "192.0.2.0/24"),
	}, nil, nil, nil, defaultTestPolicy())
	require.NoError(t, err)

	var added, removed []string
	require.NoError(t, diffIPv4Added(prev.ipv4, next.ipv4, func(p ipv4Prefix) error {
		added = append(added, p.toNetip().String())
		return nil
	}))
	require.NoError(t, diffIPv4Removed(prev.ipv4, next.ipv4, func(p ipv4Prefix) error {
		removed = append(removed, p.toNetip().String())
		return nil
	}))

	assert.Equal(t, []string{"10.0.0.0/23", "192.0.2.0/24"}, added)
	assert.Equal(t, []string{"10.0.0.0/24", "10.2.0.0/24", "192.0.2.0/23"}, removed)
}

func TestNormalizePrefix_PreservesIPv4MappedIPv6Family(t *testing.T) {
	t.Run("ipv4-mapped prefixes stay in IPv6 family and mask host bits", func(t *testing.T) {
		assert.Equal(t, netip.MustParsePrefix("::ffff:0:0/96"), normalizePrefix(netip.MustParsePrefix("::ffff:0:0/96")))
		assert.Equal(t, netip.MustParsePrefix("::/64"), normalizePrefix(netip.MustParsePrefix("::ffff:192.0.2.0/64")))
		assert.Equal(t, netip.MustParsePrefix("::ffff:10.0.0.0/120"), normalizePrefix(netip.MustParsePrefix("::ffff:10.0.0.5/120")))
		assert.Equal(t, netip.MustParsePrefix("192.0.2.0/24"), normalizePrefix(netip.MustParsePrefix("192.0.2.5/24")))
	})

	t.Run("dual-stack snapshot keeps ipv4 strictly sorted and diff-stable", func(t *testing.T) {
		set := mustIPSet(t, "192.0.2.0/24", "::ffff:10.0.0.0/120")
		snap, err := buildPrefixSnapshot([]*netipx.IPSet{set}, nil, nil, nil, defaultTestPolicy())
		require.NoError(t, err)

		assert.Equal(t, []string{"192.0.2.0/24"}, ipv4Strings(snap.ipv4))
		assert.Equal(t, []string{"::ffff:10.0.0.0/120"}, ipv6Strings(snap.ipv6))

		var added, removed int
		require.NoError(t, diffIPv4Added(snap.ipv4, snap.ipv4, func(ipv4Prefix) error { added++; return nil }))
		require.NoError(t, diffIPv4Removed(snap.ipv4, snap.ipv4, func(ipv4Prefix) error { removed++; return nil }))
		assert.Equal(t, 0, added)
		assert.Equal(t, 0, removed)
	})

	t.Run("ipv4-mapped /96 succeeds with allow_default_route=false", func(t *testing.T) {
		set := mustIPSet(t, "192.0.2.0/24", "::ffff:0:0/96")
		snap, err := buildPrefixSnapshot([]*netipx.IPSet{set}, nil, nil, nil, defaultTestPolicy())
		require.NoError(t, err)
		assert.Equal(t, []string{"192.0.2.0/24"}, ipv4Strings(snap.ipv4))
		assert.Equal(t, []string{"::ffff:0.0.0.0/96"}, ipv6Strings(snap.ipv6))
	})

	t.Run("ipv6-only policy does not leak ipv4-mapped prefix into ipv4 snapshot", func(t *testing.T) {
		policy := defaultTestPolicy()
		policy.ipv4Enabled = false
		snap, err := buildPrefixSnapshot(nil, []netip.Prefix{netip.MustParsePrefix("::ffff:10.0.0.0/120")}, nil, nil, policy)
		require.NoError(t, err)
		assert.Empty(t, snap.ipv4)
		assert.Equal(t, []string{"::ffff:10.0.0.0/120"}, ipv6Strings(snap.ipv6))
	})
}

func TestBuildPrefixSnapshot_FastPathGuardAndEmptySnapshots(t *testing.T) {
	base := mustIPSet(t, "10.0.0.0/24", "10.1.0.0/24")

	t.Run("single includeSet plus includeStatic only", func(t *testing.T) {
		snap, err := buildPrefixSnapshot(
			[]*netipx.IPSet{base},
			[]netip.Prefix{netip.MustParsePrefix("198.18.0.0/15")},
			nil, nil, defaultTestPolicy(),
		)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.0/24", "10.1.0.0/24", "198.18.0.0/15"}, ipv4Strings(snap.ipv4))
	})

	t.Run("single includeSet plus excludeSets only", func(t *testing.T) {
		exc := mustIPSet(t, "10.1.0.0/24")
		snap, err := buildPrefixSnapshot(
			[]*netipx.IPSet{base},
			nil,
			[]*netipx.IPSet{exc},
			nil, defaultTestPolicy(),
		)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.0/24"}, ipv4Strings(snap.ipv4))
	})

	t.Run("single includeSet plus excludeStatic only", func(t *testing.T) {
		snap, err := buildPrefixSnapshot(
			[]*netipx.IPSet{base},
			nil, nil,
			[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")},
			defaultTestPolicy(),
		)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.1.0.0/24"}, ipv4Strings(snap.ipv4))
	})

	t.Run("two includeSets with no modifiers", func(t *testing.T) {
		second := mustIPSet(t, "192.0.2.0/24")
		snap, err := buildPrefixSnapshot(
			[]*netipx.IPSet{base, second},
			nil, nil, nil, defaultTestPolicy(),
		)
		require.NoError(t, err)
		assert.Equal(t, []string{"10.0.0.0/24", "10.1.0.0/24", "192.0.2.0/24"}, ipv4Strings(snap.ipv4))
	})

	t.Run("nil and fully excluded snapshots are empty", func(t *testing.T) {
		var nilSnap *prefixSnapshot
		assert.Equal(t, 0, nilSnap.totalCount())

		snapNil, err := buildPrefixSnapshot([]*netipx.IPSet{nil}, nil, nil, nil, defaultTestPolicy())
		require.NoError(t, err)
		assert.Equal(t, 0, snapNil.totalCount())

		snapEmpty, err := buildPrefixSnapshot([]*netipx.IPSet{base}, nil, []*netipx.IPSet{base}, nil, defaultTestPolicy())
		require.NoError(t, err)
		assert.Equal(t, 0, snapEmpty.totalCount())
	})
}

func TestDiffIPv4AndIPv6_CompareTailRemovalAndErrors(t *testing.T) {
	t.Run("ipv4 compare tie-breaks by prefix length and diff handles tail removal and errors", func(t *testing.T) {
		short := ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 23}
		long := ipv4Prefix{addr: [4]byte{10, 0, 0, 0}, bits: 24}
		assert.Equal(t, -1, short.compare(long))
		assert.Equal(t, 1, long.compare(short))
		assert.Equal(t, 0, short.compare(short))

		prev := []ipv4Prefix{
			{addr: [4]byte{10, 0, 0, 0}, bits: 24},
			{addr: [4]byte{10, 1, 0, 0}, bits: 24},
			{addr: [4]byte{192, 0, 2, 0}, bits: 24}, // tail removed
		}
		next := []ipv4Prefix{
			{addr: [4]byte{10, 0, 0, 0}, bits: 23}, // split/merge with shorter bits
			{addr: [4]byte{10, 1, 0, 0}, bits: 24},
		}
		var added, removed []string
		require.NoError(t, diffIPv4Added(prev, next, func(p ipv4Prefix) error {
			added = append(added, p.toNetip().String())
			return nil
		}))
		require.NoError(t, diffIPv4Removed(prev, next, func(p ipv4Prefix) error {
			removed = append(removed, p.toNetip().String())
			return nil
		}))
		assert.Equal(t, []string{"10.0.0.0/23"}, added)
		assert.Equal(t, []string{"10.0.0.0/24", "192.0.2.0/24"}, removed)

		sentinel := errors.New("stop")
		assert.ErrorIs(t, diffIPv4Added(prev, next, func(ipv4Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv4Added(next, prev, func(ipv4Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv4Removed(prev, next, func(ipv4Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv4Removed(prev[1:], next[1:], func(ipv4Prefix) error { return sentinel }), sentinel)
	})

	t.Run("ipv6 compare and diff across merge split unchanged tail removal and callback errors", func(t *testing.T) {
		p47 := ipv6Prefix{addr: netip.MustParseAddr("2001:db8::").As16(), bits: 47}
		p48 := ipv6Prefix{addr: netip.MustParseAddr("2001:db8::").As16(), bits: 48}
		pHigh := ipv6Prefix{addr: netip.MustParseAddr("2001:db8:ffff::").As16(), bits: 48}
		assert.Equal(t, -1, p47.compare(p48))
		assert.Equal(t, 1, p48.compare(p47))
		assert.Equal(t, 0, p48.compare(p48))
		assert.Equal(t, -1, p48.compare(pHigh))
		assert.Equal(t, 1, pHigh.compare(p48))

		prev, err := buildPrefixSnapshot([]*netipx.IPSet{
			mustIPSet(t,
				"2001:db8:0::/48",
				"2001:db8:10::/48",
				"2001:db8:20::/47",
				"2001:db8:ff00::/48", // tail removed
			),
		}, nil, nil, nil, defaultTestPolicy())
		require.NoError(t, err)

		next, err := buildPrefixSnapshot([]*netipx.IPSet{
			mustIPSet(t,
				"2001:db8:0::/48", "2001:db8:1::/48", // merges to /47
				"2001:db8:10::/48", // unchanged
				"2001:db8:20::/48", // split from /47
			),
		}, nil, nil, nil, defaultTestPolicy())
		require.NoError(t, err)

		var added, removed []string
		require.NoError(t, diffIPv6Added(prev.ipv6, next.ipv6, func(p ipv6Prefix) error {
			added = append(added, p.toNetip().String())
			return nil
		}))
		require.NoError(t, diffIPv6Removed(prev.ipv6, next.ipv6, func(p ipv6Prefix) error {
			removed = append(removed, p.toNetip().String())
			return nil
		}))
		assert.Equal(t, []string{"2001:db8::/47", "2001:db8:20::/48"}, added)
		assert.Equal(t, []string{"2001:db8::/48", "2001:db8:20::/47", "2001:db8:ff00::/48"}, removed)

		sentinel := errors.New("stop6")
		assert.ErrorIs(t, diffIPv6Added(prev.ipv6, next.ipv6, func(ipv6Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv6Added(nil, next.ipv6, func(ipv6Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv6Removed(prev.ipv6, next.ipv6, func(ipv6Prefix) error { return sentinel }), sentinel)
		assert.ErrorIs(t, diffIPv6Removed(prev.ipv6, nil, func(ipv6Prefix) error { return sentinel }), sentinel)
	})
}
