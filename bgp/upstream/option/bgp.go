package option

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

// BGPServiceOptions configures the announce-only BGP speaker service.
type BGPServiceOptions struct {
	RouterID      *badoption.Addr `json:"router_id"`
	LocalAS       uint32          `json:"local_as,omitempty"`
	Listen        *badoption.Addr `json:"listen,omitempty"`
	ListenPort    uint16          `json:"listen_port,omitempty"`
	BindInterface string          `json:"bind_interface,omitempty"`
	RoutingMark   FwMark          `json:"routing_mark,omitempty"`
	BGPAnnouncementOptions
	Peers []BGPPeerOptions `json:"peers"`
}

// MarshalJSONContext preserves explicit non-nil empty list fields while
// continuing to omit nil fields.
func (o BGPServiceOptions) MarshalJSONContext(ctx context.Context) ([]byte, error) {
	type rawBGPServiceOptions BGPServiceOptions
	return marshalBGPWithExplicitEmptyLists(ctx, rawBGPServiceOptions(o), o.BGPAnnouncementOptions)
}

// BGPAnnouncementOptions defines prefix sources, BGP path attributes, safety
// limits, and session timers. Service-level values act as defaults that each
// peer can override independently:
//   - Omitting a field (nil) inherits the service-level value.
//   - Setting an explicit empty list ([]) on a list field clears the inherited
//     service-level list for that peer. Note that upstream `sing-box format`
//     and multi-file `-c`/`-C` config merging drop empty arrays via badjson.
//   - Setting an explicit zero value (0, "0s", false) on a scalar pointer field
//     overrides a non-zero service-level default.
//   - Service-level local_pref applies to iBGP peers (local_as == remote_as) in
//     mixed iBGP/eBGP services and is not inherited by eBGP peers; setting
//     local_pref explicitly on an eBGP peer or in an eBGP-only service is
//     rejected.
type BGPAnnouncementOptions struct {
	RuleSet             badoption.Listable[string]       `json:"rule_set,omitempty" reference:"rule_set"`
	Prefixes            badoption.Listable[netip.Prefix] `json:"prefixes,omitempty"`
	ExcludeRuleSet      badoption.Listable[string]       `json:"exclude_rule_set,omitempty" reference:"rule_set"`
	ExcludePrefixes     badoption.Listable[netip.Prefix] `json:"exclude_prefixes,omitempty"`
	NextHop             badoption.Listable[netip.Addr]   `json:"next_hop,omitempty"`
	Families            badoption.Listable[string]       `json:"families,omitempty" enum:"ipv4,ipv6"`
	Origin              string                           `json:"origin,omitempty" enum:"igp,egp,incomplete"`
	MED                 *uint32                          `json:"med,omitempty"`
	LocalPref           *uint32                          `json:"local_pref,omitempty"`
	Communities         badoption.Listable[string]       `json:"communities,omitempty"`
	LargeCommunities    badoption.Listable[string]       `json:"large_communities,omitempty"`
	AllowDefaultRoute   *bool                            `json:"allow_default_route,omitempty"`
	MaxPrefixes         *uint32                          `json:"max_prefixes,omitempty"`
	MinIPv4PrefixLength *uint8                           `json:"min_ipv4_prefix_length,omitempty"`
	MaxIPv4PrefixLength *uint8                           `json:"max_ipv4_prefix_length,omitempty"`
	MinIPv6PrefixLength *uint8                           `json:"min_ipv6_prefix_length,omitempty"`
	MaxIPv6PrefixLength *uint8                           `json:"max_ipv6_prefix_length,omitempty"`
	HoldTime            *badoption.Duration              `json:"hold_time,omitempty"`
	ConnectRetryTime    *badoption.Duration              `json:"connect_retry_time,omitempty"`
	IdleHoldTime        *badoption.Duration              `json:"idle_hold_time,omitempty"`
}

// BGPPeerOptions configures a single BGP neighbor session.
type BGPPeerOptions struct {
	RemoteAddress *badoption.Addr `json:"remote_address"`
	RemotePort    uint16          `json:"remote_port,omitempty"`
	RemoteAS      uint32          `json:"remote_as"`
	LocalAS       uint32          `json:"local_as,omitempty"`
	LocalAddress  *badoption.Addr `json:"local_address,omitempty"`
	Passive       bool            `json:"passive,omitempty"`
	MD5Password   string          `json:"md5_password,omitempty"`
	TTL           uint8           `json:"ttl,omitempty"`
	BindInterface string          `json:"bind_interface,omitempty"`
	RoutingMark   FwMark          `json:"routing_mark,omitempty"`
	BGPAnnouncementOptions
}

// MarshalJSONContext preserves explicit non-nil empty list overrides (such as
// "rule_set": []) while continuing to omit nil fields.
func (o BGPPeerOptions) MarshalJSONContext(ctx context.Context) ([]byte, error) {
	type rawBGPPeerOptions BGPPeerOptions
	return marshalBGPWithExplicitEmptyLists(ctx, rawBGPPeerOptions(o), o.BGPAnnouncementOptions)
}

func marshalBGPWithExplicitEmptyLists(ctx context.Context, value any, ann BGPAnnouncementOptions) ([]byte, error) {
	encoded, err := json.MarshalContext(ctx, value)
	if err != nil {
		return nil, err
	}
	hasEmpty := (ann.RuleSet != nil && len(ann.RuleSet) == 0) ||
		(ann.Prefixes != nil && len(ann.Prefixes) == 0) ||
		(ann.ExcludeRuleSet != nil && len(ann.ExcludeRuleSet) == 0) ||
		(ann.ExcludePrefixes != nil && len(ann.ExcludePrefixes) == 0) ||
		(ann.NextHop != nil && len(ann.NextHop) == 0) ||
		(ann.Families != nil && len(ann.Families) == 0) ||
		(ann.Communities != nil && len(ann.Communities) == 0) ||
		(ann.LargeCommunities != nil && len(ann.LargeCommunities) == 0)
	if !hasEmpty {
		return encoded, nil
	}
	var raw map[string]json.RawMessage
	if err := json.UnmarshalContext(ctx, encoded, &raw); err != nil {
		return nil, err
	}
	if raw == nil {
		raw = make(map[string]json.RawMessage)
	}
	emptyArray := json.RawMessage("[]")
	if ann.RuleSet != nil && len(ann.RuleSet) == 0 {
		raw["rule_set"] = emptyArray
	}
	if ann.Prefixes != nil && len(ann.Prefixes) == 0 {
		raw["prefixes"] = emptyArray
	}
	if ann.ExcludeRuleSet != nil && len(ann.ExcludeRuleSet) == 0 {
		raw["exclude_rule_set"] = emptyArray
	}
	if ann.ExcludePrefixes != nil && len(ann.ExcludePrefixes) == 0 {
		raw["exclude_prefixes"] = emptyArray
	}
	if ann.NextHop != nil && len(ann.NextHop) == 0 {
		raw["next_hop"] = emptyArray
	}
	if ann.Families != nil && len(ann.Families) == 0 {
		raw["families"] = emptyArray
	}
	if ann.Communities != nil && len(ann.Communities) == 0 {
		raw["communities"] = emptyArray
	}
	if ann.LargeCommunities != nil && len(ann.LargeCommunities) == 0 {
		raw["large_communities"] = emptyArray
	}
	return json.MarshalContext(ctx, raw)
}
