//go:build with_bgp

package bgp

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"

	"go4.org/netipx"
)

const (
	// DefaultMaxPrefixes bounds the total number of announced prefixes per peer
	// when max_prefixes is unset.
	DefaultMaxPrefixes uint32 = 65536
)

var (
	// ErrDefaultRouteDisallowed indicates a /0 prefix was produced while
	// allow_default_route is false.
	ErrDefaultRouteDisallowed = errors.New("default route announcement is disallowed")
	// ErrMaxPrefixesExceeded indicates the resolved prefix count exceeds
	// max_prefixes.
	ErrMaxPrefixesExceeded = errors.New("prefix count exceeds max_prefixes")
	// ErrPrefixLengthOutOfRange indicates a prefix length falls outside the
	// configured minimum or maximum prefix length bounds.
	ErrPrefixLengthOutOfRange = errors.New("prefix length out of configured range")
	// ErrUnexpectedPrefix indicates an invalid prefix or a non-default prefix
	// that overlaps an IPv4 (224.0.0.0/4) or IPv6 (ff00::/8) multicast range.
	ErrUnexpectedPrefix = errors.New("unexpected invalid or multicast-overlapping prefix")

	ipv4MulticastPrefix = netip.MustParsePrefix("224.0.0.0/4")
	ipv6MulticastPrefix = netip.MustParsePrefix("ff00::/8")
)

// ipv4Prefix stores an IPv4 CIDR in 5 pointer-free bytes so the Go garbage
// collector marks snapshot slices as noscan.
type ipv4Prefix struct {
	addr [4]byte
	bits uint8
}

func (p ipv4Prefix) compare(other ipv4Prefix) int {
	if cmp := bytes.Compare(p.addr[:], other.addr[:]); cmp != 0 {
		return cmp
	}
	switch {
	case p.bits < other.bits:
		return -1
	case p.bits > other.bits:
		return 1
	default:
		return 0
	}
}

func (p ipv4Prefix) toNetip() netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4(p.addr), int(p.bits))
}

// ipv6Prefix stores an IPv6 CIDR in 17 pointer-free bytes so the Go garbage
// collector marks snapshot slices as noscan.
type ipv6Prefix struct {
	addr [16]byte
	bits uint8
}

func (p ipv6Prefix) compare(other ipv6Prefix) int {
	if cmp := bytes.Compare(p.addr[:], other.addr[:]); cmp != 0 {
		return cmp
	}
	switch {
	case p.bits < other.bits:
		return -1
	case p.bits > other.bits:
		return 1
	default:
		return 0
	}
}

func (p ipv6Prefix) toNetip() netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom16(p.addr), int(p.bits))
}

// prefixSnapshot is an immutable, strictly sorted set of canonical IPv4 and
// IPv6 prefixes shared across peers that announce the same prefix source.
type prefixSnapshot struct {
	ipv4 []ipv4Prefix
	ipv6 []ipv6Prefix
}

func (s *prefixSnapshot) totalCount() int {
	if s == nil {
		return 0
	}
	return len(s.ipv4) + len(s.ipv6)
}

type prefixPolicy struct {
	ipv4Enabled       bool
	ipv6Enabled       bool
	allowDefaultRoute bool
	maxPrefixes       uint32
	minIPv4Bits       uint8
	maxIPv4Bits       uint8
	minIPv6Bits       uint8
	maxIPv6Bits       uint8
}

func (p prefixPolicy) validatePrefix(prefix netip.Prefix) error {
	if !prefix.IsValid() {
		return fmt.Errorf("%w: invalid prefix", ErrUnexpectedPrefix)
	}
	bits := uint8(prefix.Bits())
	if bits == 0 && !p.allowDefaultRoute {
		return fmt.Errorf("%w: %s (set allow_default_route to true to allow)", ErrDefaultRouteDisallowed, prefix)
	}
	if bits > 0 && (prefix.Overlaps(ipv4MulticastPrefix) || prefix.Overlaps(ipv6MulticastPrefix)) {
		return fmt.Errorf("%w: %s", ErrUnexpectedPrefix, prefix)
	}
	if prefix.Addr().Is4() {
		if bits < p.minIPv4Bits || bits > p.maxIPv4Bits {
			return fmt.Errorf("%w: %s (allowed /%d../%d by min_ipv4_prefix_length and max_ipv4_prefix_length)", ErrPrefixLengthOutOfRange, prefix, p.minIPv4Bits, p.maxIPv4Bits)
		}
		return nil
	}
	if bits < p.minIPv6Bits || bits > p.maxIPv6Bits {
		return fmt.Errorf("%w: %s (allowed /%d../%d by min_ipv6_prefix_length and max_ipv6_prefix_length)", ErrPrefixLengthOutOfRange, prefix, p.minIPv6Bits, p.maxIPv6Bits)
	}
	return nil
}

// buildPrefixSnapshot combines include and exclude IP sources into a canonical,
// sorted prefixSnapshot and enforces policy limits before allocating large
// buffers.
func buildPrefixSnapshot(
	includeSets []*netipx.IPSet,
	includeStatic []netip.Prefix,
	excludeSets []*netipx.IPSet,
	excludeStatic []netip.Prefix,
	policy prefixPolicy,
) (*prefixSnapshot, error) {
	var resolved *netipx.IPSet
	// Avoid allocating an IPSetBuilder when a single rule-set IPSet is used
	// directly without static additions or exclusions.
	if len(includeSets) == 1 && len(includeStatic) == 0 && len(excludeSets) == 0 && len(excludeStatic) == 0 {
		resolved = includeSets[0]
	} else {
		var builder netipx.IPSetBuilder
		for _, ipSet := range includeSets {
			if ipSet != nil {
				builder.AddSet(ipSet)
			}
		}
		for _, prefix := range includeStatic {
			builder.AddPrefix(normalizePrefix(prefix))
		}
		for _, ipSet := range excludeSets {
			if ipSet != nil {
				builder.RemoveSet(ipSet)
			}
		}
		for _, prefix := range excludeStatic {
			builder.RemovePrefix(normalizePrefix(prefix))
		}
		var err error
		resolved, err = builder.IPSet()
		if err != nil {
			return nil, err
		}
	}

	snapshot := &prefixSnapshot{}
	if resolved == nil {
		return snapshot, nil
	}

	ranges := resolved.Ranges()
	if len(ranges) == 0 {
		return snapshot, nil
	}

	// Each single IPv4/IPv6 IPRange decomposes into at most 254 prefixes, so a
	// stack-backed scratch buffer avoids retaining a full []netip.Prefix copy.
	var scratch [256]netip.Prefix
	var total uint32
	for _, r := range ranges {
		is4 := r.From().Is4()
		if is4 && !policy.ipv4Enabled {
			continue
		}
		if !is4 && !policy.ipv6Enabled {
			continue
		}
		prefixes := r.AppendPrefixes(scratch[:0])
		for _, rawPrefix := range prefixes {
			prefix := normalizePrefix(rawPrefix)
			if err := policy.validatePrefix(prefix); err != nil {
				return nil, err
			}
			total++
			if total > policy.maxPrefixes {
				return nil, fmt.Errorf("%w: limit %d exceeded", ErrMaxPrefixesExceeded, policy.maxPrefixes)
			}
			if prefix.Addr().Is4() {
				snapshot.ipv4 = append(snapshot.ipv4, ipv4Prefix{
					addr: prefix.Addr().As4(),
					bits: uint8(prefix.Bits()),
				})
			} else {
				snapshot.ipv6 = append(snapshot.ipv6, ipv6Prefix{
					addr: prefix.Addr().As16(),
					bits: uint8(prefix.Bits()),
				})
			}
		}
	}

	// Shrink trailing append capacity so long-lived snapshots do not retain up
	// to 25% unused slice tail after growth.
	if cap(snapshot.ipv4) > len(snapshot.ipv4) {
		compact := make([]ipv4Prefix, len(snapshot.ipv4))
		copy(compact, snapshot.ipv4)
		snapshot.ipv4 = compact
	}
	if cap(snapshot.ipv6) > len(snapshot.ipv6) {
		compact := make([]ipv6Prefix, len(snapshot.ipv6))
		copy(compact, snapshot.ipv6)
		snapshot.ipv6 = compact
	}
	return snapshot, nil
}

func normalizePrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	return p.Masked()
}

// diffIPv4Added invokes fn for every prefix present in next but absent in prev.
// Both slices must be strictly sorted by ipv4Prefix.compare.
func diffIPv4Added(prev, next []ipv4Prefix, fn func(ipv4Prefix) error) error {
	i, j := 0, 0
	for i < len(prev) && j < len(next) {
		switch prev[i].compare(next[j]) {
		case -1:
			i++
		case 0:
			i++
			j++
		case 1:
			if err := fn(next[j]); err != nil {
				return err
			}
			j++
		}
	}
	for ; j < len(next); j++ {
		if err := fn(next[j]); err != nil {
			return err
		}
	}
	return nil
}

// diffIPv4Removed invokes fn for every prefix present in prev but absent in next.
// Both slices must be strictly sorted by ipv4Prefix.compare.
func diffIPv4Removed(prev, next []ipv4Prefix, fn func(ipv4Prefix) error) error {
	i, j := 0, 0
	for i < len(prev) && j < len(next) {
		switch prev[i].compare(next[j]) {
		case -1:
			if err := fn(prev[i]); err != nil {
				return err
			}
			i++
		case 0:
			i++
			j++
		case 1:
			j++
		}
	}
	for ; i < len(prev); i++ {
		if err := fn(prev[i]); err != nil {
			return err
		}
	}
	return nil
}

// diffIPv6Added invokes fn for every prefix present in next but absent in prev.
// Both slices must be strictly sorted by ipv6Prefix.compare.
func diffIPv6Added(prev, next []ipv6Prefix, fn func(ipv6Prefix) error) error {
	i, j := 0, 0
	for i < len(prev) && j < len(next) {
		switch prev[i].compare(next[j]) {
		case -1:
			i++
		case 0:
			i++
			j++
		case 1:
			if err := fn(next[j]); err != nil {
				return err
			}
			j++
		}
	}
	for ; j < len(next); j++ {
		if err := fn(next[j]); err != nil {
			return err
		}
	}
	return nil
}

// diffIPv6Removed invokes fn for every prefix present in prev but absent in next.
// Both slices must be strictly sorted by ipv6Prefix.compare.
func diffIPv6Removed(prev, next []ipv6Prefix, fn func(ipv6Prefix) error) error {
	i, j := 0, 0
	for i < len(prev) && j < len(next) {
		switch prev[i].compare(next[j]) {
		case -1:
			if err := fn(prev[i]); err != nil {
				return err
			}
			i++
		case 0:
			i++
			j++
		case 1:
			j++
		}
	}
	for ; i < len(prev); i++ {
		if err := fn(prev[i]); err != nil {
			return err
		}
	}
	return nil
}
