package option

import (
	"net/netip"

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

// BGPAnnouncementOptions defines prefix sources, BGP path attributes, safety
// limits, and session timers. Service-level values act as defaults that each
// peer can override independently:
//   - Omitting a field (nil) inherits the service-level value.
//   - Setting an explicit empty list ([]) on a list field clears the inherited
//     service-level list for that peer.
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
