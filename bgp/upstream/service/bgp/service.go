//go:build with_bgp

package bgp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/jwhited/corebgp"
	"go4.org/netipx"
)

const (
	defaultBGPPort      uint16 = 179
	minHoldTimeSeconds  uint16 = 3
	maxHoldTimeSeconds  uint16 = 65535
	maxTCPMD5KeyLen            = 80
	defaultHoldTime            = 90 * time.Second
	defaultConnectRetry        = 5 * time.Second
	defaultIdleHoldTime        = 5 * time.Second
)

// RegisterService registers the "bgp" service constructor with registry.
func RegisterService(registry *boxService.Registry) {
	boxService.Register[option.BGPServiceOptions](registry, C.TypeBGP, NewService)
}

type announcementGroup struct {
	includeTags     []string
	excludeTags     []string
	includeStatic   []netip.Prefix
	excludeStatic   []netip.Prefix
	policy          prefixPolicy
	includeRuleSets []adapter.RuleSet
	excludeRuleSets []adapter.RuleSet
	peers           []*peerController

	mu sync.Mutex
}

type Service struct {
	boxService.Adapter
	ctx           context.Context
	logger        log.ContextLogger
	router        adapter.Router
	network       adapter.NetworkManager
	routerID      netip.Addr
	listenAddr    netip.AddrPort
	bindInterface string
	routingMark   uint32
	peers         []*peerController
	groups        []*announcementGroup
	ruleSetTags   []string
	ruleSets      map[string]adapter.RuleSet
}

var _ adapter.Service = (*Service)(nil)

// NewService validates BGP service options and builds peer controllers without
// opening sockets or resolving rule-sets yet.
func NewService(ctx context.Context, logger log.ContextLogger, tag string, options option.BGPServiceOptions) (adapter.Service, error) {
	if options.RouterID == nil {
		return nil, E.New("missing router_id")
	}
	routerID := netip.Addr(*options.RouterID).Unmap()
	if !routerID.Is4() || routerID.IsUnspecified() || routerID.IsMulticast() {
		return nil, E.New("router_id must be a valid non-zero unicast IPv4 address: ", routerID)
	}
	if len(options.Peers) == 0 {
		return nil, E.New("missing peers")
	}
	if options.BindInterface != "" && !(C.IsLinux || C.IsDarwin || C.IsWindows) {
		return nil, E.New("`bind_interface` is only supported on Linux, macOS and Windows")
	}
	if options.RoutingMark > 0 && !C.IsLinux {
		return nil, E.New("`routing_mark` is only supported on Linux")
	}

	var listenAddr netip.AddrPort
	if options.Listen != nil || options.ListenPort > 0 {
		addr := netip.IPv4Unspecified()
		if options.Listen != nil {
			addr = netip.Addr(*options.Listen).Unmap()
			if !addr.IsValid() {
				return nil, E.New("invalid listen address: ", netip.Addr(*options.Listen))
			}
		}
		port := options.ListenPort
		if port == 0 {
			port = defaultBGPPort
		}
		listenAddr = netip.AddrPortFrom(addr, port)
	}

	s := &Service{
		Adapter:       boxService.NewAdapter(C.TypeBGP, tag),
		ctx:           ctx,
		logger:        logger,
		router:        service.FromContext[adapter.Router](ctx),
		network:       service.FromContext[adapter.NetworkManager](ctx),
		routerID:      routerID,
		listenAddr:    listenAddr,
		bindInterface: options.BindInterface,
		routingMark:   uint32(options.RoutingMark),
		ruleSets:      make(map[string]adapter.RuleSet),
	}

	seenPeers := make(map[netip.Addr]struct{}, len(options.Peers))
	groupByKey := make(map[string]*announcementGroup)
	tagSet := make(map[string]struct{})
	hasIBGPPeer := false

	for i, peerOpt := range options.Peers {
		resolved, groupSpec, err := resolvePeerOptions(routerID, options, peerOpt)
		if err != nil {
			return nil, E.Cause(err, "peer[", i, "]")
		}
		if resolved.localAS == resolved.remoteAS {
			hasIBGPPeer = true
		}
		if resolved.passive {
			if !listenAddr.IsValid() {
				return nil, E.New("peer[", i, "]: passive peer requires `listen` or `listen_port`")
			}
			if !listenerAcceptsPeer(listenAddr.Addr(), resolved.remoteAddr) {
				return nil, E.New("peer[", i, "]: passive peer ", resolved.remoteAddr, " is incompatible with listener address ", listenAddr.Addr())
			}
		}
		if _, dup := seenPeers[resolved.remoteAddr]; dup {
			return nil, E.New("peer[", i, "]: duplicate remote_address ", resolved.remoteAddr)
		}
		seenPeers[resolved.remoteAddr] = struct{}{}

		ctrl := newPeerController(logger, resolved)
		s.peers = append(s.peers, ctrl)

		key := groupSpec.cacheKey()
		group, exists := groupByKey[key]
		if !exists {
			group = &announcementGroup{
				includeTags:   groupSpec.includeTags,
				excludeTags:   groupSpec.excludeTags,
				includeStatic: groupSpec.includeStatic,
				excludeStatic: groupSpec.excludeStatic,
				policy:        groupSpec.policy,
			}
			groupByKey[key] = group
			s.groups = append(s.groups, group)
			for _, rsTag := range group.includeTags {
				tagSet[rsTag] = struct{}{}
			}
			for _, rsTag := range group.excludeTags {
				tagSet[rsTag] = struct{}{}
			}
		}
		group.peers = append(group.peers, ctrl)
	}
	if options.LocalPref != nil && !hasIBGPPeer {
		return nil, E.New("`local_pref` is only valid for iBGP peers (local_as == remote_as)")
	}

	s.ruleSetTags = make([]string, 0, len(tagSet))
	for rsTag := range tagSet {
		s.ruleSetTags = append(s.ruleSetTags, rsTag)
	}
	slices.Sort(s.ruleSetTags)

	return s, nil
}

// Start implements [adapter.Lifecycle]. Rule-sets are resolved and referenced
// during StartStateInitialize so file watchers and cleanup honor them, and the
// BGP speaker starts during StartStateStart after remote rule-sets load.
func (s *Service) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		if s.router == nil {
			if len(s.ruleSetTags) > 0 {
				return E.New("missing router in context")
			}
			return nil
		}
		for _, rsTag := range s.ruleSetTags {
			ruleSet, loaded := s.router.RuleSet(rsTag)
			if !loaded {
				return E.New("rule-set not found: ", rsTag)
			}
			ruleSet.IncRef()
			s.ruleSets[rsTag] = ruleSet
			rs := ruleSet
			scope.Add(func() error {
				rs.DecRef()
				return nil
			})
		}
		for _, group := range s.groups {
			group.includeRuleSets = make([]adapter.RuleSet, len(group.includeTags))
			for i, rsTag := range group.includeTags {
				group.includeRuleSets[i] = s.ruleSets[rsTag]
			}
			group.excludeRuleSets = make([]adapter.RuleSet, len(group.excludeTags))
			for i, rsTag := range group.excludeTags {
				group.excludeRuleSets[i] = s.ruleSets[rsTag]
			}
		}
	case adapter.StartStateStart:
		for _, rsTag := range s.ruleSetTags {
			ruleSet := s.ruleSets[rsTag]
			meta := ruleSet.Metadata()
			if !meta.ContainsIPCIDRRule {
				s.logger.Warn("rule-set ", rsTag, " contains no destination ip_cidr rules")
			} else if meta.ContainsNonIPCIDRRule {
				s.logger.Warn("rule-set ", rsTag, " contains non-IP rules; only destination ip_cidr entries are used")
			}
		}

		for _, group := range s.groups {
			snapshot, err := group.rebuild()
			if err != nil {
				return E.Cause(err, "build initial prefixes for ", formatGroupPeers(group.peers))
			}
			for _, peer := range group.peers {
				peer.setSnapshot(snapshot)
			}
		}

		for _, rsTag := range s.ruleSetTags {
			ruleSet := s.ruleSets[rsTag]
			tag := rsTag
			element := ruleSet.RegisterCallback(func(_ adapter.RuleSet) {
				s.onRuleSetUpdated(tag)
			})
			rs := ruleSet
			scope.Add(func() error {
				rs.UnregisterCallback(element)
				return nil
			})
		}

		if err := s.startServer(scope); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) newCoreBGPLogger() corebgp.Logger {
	return func(v ...interface{}) {
		msg := fmt.Sprint(v...)
		if strings.Contains(msg, "error:") || strings.Contains(msg, "damping peer") || strings.Contains(msg, "rejecting inbound") {
			s.logger.Warn("corebgp: ", msg)
			return
		}
		s.logger.Debug("corebgp: ", msg)
	}
}

func validateAutoRedirectMarkConflict(listenMark uint32, peers []*peerController, networkManager adapter.NetworkManager) error {
	if networkManager == nil || networkManager.AutoRedirectOutputMark() == 0 {
		return nil
	}
	if listenMark != 0 {
		return E.New("`routing_mark` is conflict with `tun.auto_redirect`")
	}
	for _, ctrl := range peers {
		if !ctrl.cfg.passive && ctrl.cfg.routingMark != 0 {
			return E.New("`routing_mark` is conflict with `tun.auto_redirect`")
		}
	}
	if networkManager.DefaultOptions().RoutingMark != 0 {
		return E.New("`route.default_mark` is conflict with `tun.auto_redirect`")
	}
	return nil
}

func (s *Service) startServer(scope *adapter.Scope) error {
	if err := validateAutoRedirectMarkConflict(s.routingMark, s.peers, s.network); err != nil {
		return err
	}
	server, err := corebgp.NewServer(s.routerID, corebgp.WithLogger(s.newCoreBGPLogger()))
	if err != nil {
		return E.Cause(err, "create BGP server")
	}

	for _, ctrl := range s.peers {
		peerOpts := []corebgp.PeerOption{
			corebgp.WithPort(int(ctrl.cfg.remotePort)),
			corebgp.WithHoldTime(ctrl.cfg.holdTimeSeconds),
			corebgp.WithConnectRetryTime(time.Duration(ctrl.cfg.connectRetryTime)),
			corebgp.WithIdleHoldTime(time.Duration(ctrl.cfg.idleHoldTime)),
		}
		if ctrl.cfg.passive {
			peerOpts = append(peerOpts, corebgp.WithPassive())
		}
		if ctrl.cfg.localAddr.IsValid() {
			peerOpts = append(peerOpts, corebgp.WithLocalAddress(ctrl.cfg.localAddr))
		}
		if dialControl := buildDialerControl(ctrl.cfg, s.network); dialControl != nil {
			peerOpts = append(peerOpts, corebgp.WithDialerControl(dialControl))
		}
		err = server.AddPeer(corebgp.PeerConfig{
			RemoteAddress: ctrl.cfg.remoteAddr,
			LocalAS:       ctrl.cfg.localAS,
			RemoteAS:      ctrl.cfg.remoteAS,
		}, ctrl, peerOpts...)
		if err != nil {
			return E.Cause(err, "add BGP peer ", ctrl.cfg.remoteAddr)
		}
	}

	var listeners []net.Listener
	if s.listenAddr.IsValid() {
		lc := s.listenerConfig()
		lis, err := lc.Listen(s.ctx, listenerNetwork(s.listenAddr.Addr()), s.listenAddr.String())
		if err != nil {
			return E.Cause(err, "listen BGP on ", s.listenAddr)
		}
		listeners = append(listeners, newRetryingListener(lis, s.logger))
		s.logger.Info("BGP listening on ", lis.Addr())
	}

	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		serveErr := server.Serve(listeners)
		if serveErr != nil && !errors.Is(serveErr, corebgp.ErrServerClosed) {
			s.logger.Error("BGP server stopped with error: ", serveErr)
		}
	}()

	scope.Add(func() error {
		server.Close()
		<-serveDone
		for _, lis := range listeners {
			_ = lis.Close()
		}
		return nil
	})
	return nil
}

type retryingListener struct {
	net.Listener
	logger    log.ContextLogger
	closeCh   chan struct{}
	closeOnce sync.Once
}

func newRetryingListener(lis net.Listener, logger log.ContextLogger) *retryingListener {
	return &retryingListener{
		Listener: lis,
		logger:   logger,
		closeCh:  make(chan struct{}),
	}
}

func isTransientAcceptError(err error) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}
	var netErr net.Error
	//nolint:staticcheck
	return errors.As(err, &netErr) && (netErr.Temporary() || netErr.Timeout())
}

func (r *retryingListener) Accept() (net.Conn, error) {
	var delay time.Duration
	for {
		conn, err := r.Listener.Accept()
		if err == nil {
			return conn, nil
		}
		select {
		case <-r.closeCh:
			return nil, err
		default:
		}
		if !isTransientAcceptError(err) {
			return nil, err
		}
		if delay == 0 {
			delay = 5 * time.Millisecond
		} else {
			delay = min(2*delay, time.Second)
		}
		if r.logger != nil {
			r.logger.Warn("BGP listener accept failed (retrying in ", delay, "): ", err)
		}
		timer := time.NewTimer(delay)
		select {
		case <-r.closeCh:
			timer.Stop()
			return nil, net.ErrClosed
		case <-timer.C:
		}
	}
}

func (r *retryingListener) Close() error {
	r.closeOnce.Do(func() {
		close(r.closeCh)
	})
	return r.Listener.Close()
}

func (s *Service) onRuleSetUpdated(tag string) {
	for _, group := range s.groups {
		if !slices.Contains(group.includeTags, tag) && !slices.Contains(group.excludeTags, tag) {
			continue
		}
		group.mu.Lock()
		snapshot, err := group.rebuild()
		if err != nil {
			group.mu.Unlock()
			s.logger.Error("rejecting BGP update for ", formatGroupPeers(group.peers), " after rule-set ", tag, " reload (keeping previous routes): ", err)
			continue
		}
		for _, peer := range group.peers {
			peer.setSnapshot(snapshot)
		}
		group.mu.Unlock()
	}
}

func formatGroupPeers(peers []*peerController) string {
	if len(peers) == 1 {
		return "peer " + peers[0].cfg.remoteAddr.String()
	}
	addrs := make([]string, len(peers))
	for i, p := range peers {
		addrs[i] = p.cfg.remoteAddr.String()
	}
	return "peers " + strings.Join(addrs, ", ")
}

func (g *announcementGroup) rebuild() (*prefixSnapshot, error) {
	var includeSets []*netipx.IPSet
	for _, rs := range g.includeRuleSets {
		includeSets = append(includeSets, rs.ExtractIPSet()...)
	}
	var excludeSets []*netipx.IPSet
	for _, rs := range g.excludeRuleSets {
		excludeSets = append(excludeSets, rs.ExtractIPSet()...)
	}
	return buildPrefixSnapshot(includeSets, g.includeStatic, excludeSets, g.excludeStatic, g.policy)
}

type announcementGroupSpec struct {
	includeTags   []string
	excludeTags   []string
	includeStatic []netip.Prefix
	excludeStatic []netip.Prefix
	policy        prefixPolicy
}

func (g announcementGroupSpec) cacheKey() string {
	var b strings.Builder
	fmt.Fprintf(&b, "v4=%t;v6=%t;def=%t;max=%d;r4=%d-%d;r6=%d-%d;",
		g.policy.ipv4Enabled, g.policy.ipv6Enabled, g.policy.allowDefaultRoute,
		g.policy.maxPrefixes, g.policy.minIPv4Bits, g.policy.maxIPv4Bits,
		g.policy.minIPv6Bits, g.policy.maxIPv6Bits)
	b.WriteString("inc=")
	for _, tag := range g.includeTags {
		fmt.Fprintf(&b, "%d:%s,", len(tag), tag)
	}
	b.WriteString(";exc=")
	for _, tag := range g.excludeTags {
		fmt.Fprintf(&b, "%d:%s,", len(tag), tag)
	}
	b.WriteString(";pinc=")
	for i, p := range g.includeStatic {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.String())
	}
	b.WriteString(";pexc=")
	for i, p := range g.excludeStatic {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.String())
	}
	return b.String()
}

func resolvePeerOptions(routerID netip.Addr, svc option.BGPServiceOptions, peer option.BGPPeerOptions) (resolvedPeerConfig, announcementGroupSpec, error) {
	if peer.RemoteAddress == nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("missing remote_address")
	}
	remoteAddr := netip.Addr(*peer.RemoteAddress).Unmap()
	if !remoteAddr.IsValid() || remoteAddr.IsUnspecified() || remoteAddr.IsMulticast() {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("invalid remote_address: ", remoteAddr)
	}

	localAS := peer.LocalAS
	if localAS == 0 {
		localAS = svc.LocalAS
	}
	if localAS == 0 {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("missing local_as")
	}
	if peer.RemoteAS == 0 {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("missing remote_as")
	}

	var localAddr netip.Addr
	if peer.LocalAddress != nil {
		localAddr = netip.Addr(*peer.LocalAddress).Unmap()
		if !localAddr.IsValid() || localAddr.IsUnspecified() || localAddr.IsMulticast() {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("invalid local_address: ", localAddr)
		}
		if localAddr.Is4() != remoteAddr.Is4() {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("local_address and remote_address must use the same IP family")
		}
	}

	if peer.Passive {
		var outboundOnly []string
		if peer.RemotePort != 0 {
			outboundOnly = append(outboundOnly, "remote_port")
		}
		if peer.TTL > 0 {
			outboundOnly = append(outboundOnly, "ttl")
		}
		if peer.BindInterface != "" {
			outboundOnly = append(outboundOnly, "bind_interface")
		}
		if peer.RoutingMark > 0 {
			outboundOnly = append(outboundOnly, "routing_mark")
		}
		if peer.ConnectRetryTime != nil {
			outboundOnly = append(outboundOnly, "connect_retry_time")
		}
		if peer.IdleHoldTime != nil {
			outboundOnly = append(outboundOnly, "idle_hold_time")
		}
		if len(outboundOnly) > 0 {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New(
				"passive peer cannot set outbound-only option(s): ", strings.Join(outboundOnly, ", "),
			)
		}
	}

	remotePort := peer.RemotePort
	if remotePort == 0 {
		remotePort = defaultBGPPort
	}

	bindInterface := peer.BindInterface
	if bindInterface == "" {
		bindInterface = svc.BindInterface
	}
	if bindInterface != "" && !(C.IsLinux || C.IsDarwin || C.IsWindows) {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("`bind_interface` is only supported on Linux, macOS and Windows")
	}
	routingMark := uint32(peer.RoutingMark)
	if routingMark == 0 {
		routingMark = uint32(svc.RoutingMark)
	}
	if routingMark > 0 && !C.IsLinux {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("`routing_mark` is only supported on Linux")
	}
	if err := validateMD5Password(peer.MD5Password, platformSupportsMD5); err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}
	if peer.TTL > 0 && !platformSupportsTTL {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("`ttl` is not supported on this platform")
	}

	isIBGP := localAS == peer.RemoteAS
	if !isIBGP && peer.LocalPref != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("`local_pref` is only valid for iBGP peers (local_as == remote_as)")
	}

	ann := mergeAnnouncementOptions(svc.BGPAnnouncementOptions, peer.BGPAnnouncementOptions, isIBGP)
	if len(ann.RuleSet) == 0 && len(ann.Prefixes) == 0 {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("at least one `rule_set` or `prefixes` entry is required")
	}

	ipv4NextHop, ipv6NextHop, err := parseNextHops(ann.NextHop)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}

	ipv4Enabled, ipv6Enabled, err := resolveFamilies(ann.Families, remoteAddr, ipv4NextHop, ipv6NextHop)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}

	if ipv4Enabled && !ipv4NextHop.IsValid() {
		if localAddr.Is4() {
			ipv4NextHop = localAddr
		} else {
			ipv4NextHop = routerID
		}
	}
	if ipv6Enabled && !ipv6NextHop.IsValid() {
		if isValidIPv6NextHop(localAddr) {
			ipv6NextHop = localAddr
		} else {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("IPv6 family requires a non-link-local unicast IPv6 `next_hop` or `local_address` without a zone")
		}
	}

	origin, err := parseOrigin(ann.Origin)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}

	communities := make([]uint32, 0, len(ann.Communities))
	for _, raw := range ann.Communities {
		c, parseErr := parseCommunity(raw)
		if parseErr != nil {
			return resolvedPeerConfig{}, announcementGroupSpec{}, parseErr
		}
		communities = append(communities, c)
	}

	largeCommunities := make([]largeCommunity, 0, len(ann.LargeCommunities))
	for _, raw := range ann.LargeCommunities {
		lc, parseErr := parseLargeCommunity(raw)
		if parseErr != nil {
			return resolvedPeerConfig{}, announcementGroupSpec{}, parseErr
		}
		largeCommunities = append(largeCommunities, lc)
	}

	encodedAttrs, err := encodeRouteAttributes(routeAttributes{
		origin:           origin,
		localAS:          localAS,
		isIBGP:           isIBGP,
		ipv4NextHop:      ipv4NextHop,
		ipv6NextHop:      ipv6NextHop,
		med:              ann.MED,
		localPref:        ann.LocalPref,
		communities:      communities,
		largeCommunities: largeCommunities,
	})
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}

	holdTimeSec, err := parseHoldTimeSeconds(ann.HoldTime)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}
	connectRetry := defaultConnectRetry
	if ann.ConnectRetryTime != nil {
		connectRetry = time.Duration(*ann.ConnectRetryTime)
		if connectRetry <= 0 {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("connect_retry_time must be positive: ", connectRetry)
		}
	}
	idleHold := defaultIdleHoldTime
	if ann.IdleHoldTime != nil {
		idleHold = time.Duration(*ann.IdleHoldTime)
		if idleHold < 0 {
			return resolvedPeerConfig{}, announcementGroupSpec{}, E.New("idle_hold_time must be >= 0: ", idleHold)
		}
	}

	policy, err := buildPrefixPolicy(ann, ipv4Enabled, ipv6Enabled)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, err
	}

	includeStatic, err := normalizePrefixList(ann.Prefixes)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.Cause(err, "prefixes")
	}
	excludeStatic, err := normalizePrefixList(ann.ExcludePrefixes)
	if err != nil {
		return resolvedPeerConfig{}, announcementGroupSpec{}, E.Cause(err, "exclude_prefixes")
	}

	includeTags := dedupSortedStrings(ann.RuleSet)
	excludeTags := dedupSortedStrings(ann.ExcludeRuleSet)

	cfg := resolvedPeerConfig{
		remoteAddr:       remoteAddr,
		remotePort:       remotePort,
		remoteAS:         peer.RemoteAS,
		localAS:          localAS,
		localAddr:        localAddr,
		passive:          peer.Passive,
		md5Password:      peer.MD5Password,
		ttl:              peer.TTL,
		bindInterface:    bindInterface,
		routingMark:      routingMark,
		holdTimeSeconds:  holdTimeSec,
		connectRetryTime: int64(connectRetry),
		idleHoldTime:     int64(idleHold),
		ipv4:             ipv4Enabled,
		ipv6:             ipv6Enabled,
		encodedAttrs:     encodedAttrs,
	}
	groupSpec := announcementGroupSpec{
		includeTags:   includeTags,
		excludeTags:   excludeTags,
		includeStatic: includeStatic,
		excludeStatic: excludeStatic,
		policy:        policy,
	}
	return cfg, groupSpec, nil
}

func mergeAnnouncementOptions(base, override option.BGPAnnouncementOptions, isIBGP bool) option.BGPAnnouncementOptions {
	merged := base
	if override.RuleSet != nil {
		merged.RuleSet = override.RuleSet
	}
	if override.Prefixes != nil {
		merged.Prefixes = override.Prefixes
	}
	if override.ExcludeRuleSet != nil {
		merged.ExcludeRuleSet = override.ExcludeRuleSet
	}
	if override.ExcludePrefixes != nil {
		merged.ExcludePrefixes = override.ExcludePrefixes
	}
	if override.NextHop != nil {
		merged.NextHop = override.NextHop
	}
	if override.Families != nil {
		merged.Families = override.Families
	}
	if override.Origin != "" {
		merged.Origin = override.Origin
	}
	if override.MED != nil {
		merged.MED = override.MED
	}
	if !isIBGP {
		merged.LocalPref = nil
	} else if override.LocalPref != nil {
		merged.LocalPref = override.LocalPref
	}
	if override.Communities != nil {
		merged.Communities = override.Communities
	}
	if override.LargeCommunities != nil {
		merged.LargeCommunities = override.LargeCommunities
	}
	if override.AllowDefaultRoute != nil {
		merged.AllowDefaultRoute = override.AllowDefaultRoute
	}
	if override.MaxPrefixes != nil {
		merged.MaxPrefixes = override.MaxPrefixes
	}
	if override.MinIPv4PrefixLength != nil {
		merged.MinIPv4PrefixLength = override.MinIPv4PrefixLength
	}
	if override.MaxIPv4PrefixLength != nil {
		merged.MaxIPv4PrefixLength = override.MaxIPv4PrefixLength
	}
	if override.MinIPv6PrefixLength != nil {
		merged.MinIPv6PrefixLength = override.MinIPv6PrefixLength
	}
	if override.MaxIPv6PrefixLength != nil {
		merged.MaxIPv6PrefixLength = override.MaxIPv6PrefixLength
	}
	if override.HoldTime != nil {
		merged.HoldTime = override.HoldTime
	}
	if override.ConnectRetryTime != nil {
		merged.ConnectRetryTime = override.ConnectRetryTime
	}
	if override.IdleHoldTime != nil {
		merged.IdleHoldTime = override.IdleHoldTime
	}
	return merged
}

func isValidIPv6NextHop(addr netip.Addr) bool {
	return addr.Is6() && !addr.IsUnspecified() && !addr.IsMulticast() && !addr.IsLinkLocalUnicast() && addr.Zone() == ""
}

func parseNextHops(addrs []netip.Addr) (ipv4, ipv6 netip.Addr, err error) {
	for _, raw := range addrs {
		addr := raw.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
			return netip.Addr{}, netip.Addr{}, E.New("invalid next_hop address: ", raw)
		}
		if addr.Is4() {
			if ipv4.IsValid() {
				return netip.Addr{}, netip.Addr{}, E.New("at most one IPv4 next_hop is allowed")
			}
			ipv4 = addr
		} else {
			if !isValidIPv6NextHop(addr) {
				return netip.Addr{}, netip.Addr{}, E.New("IPv6 next_hop must be a non-link-local unicast address without a zone: ", raw)
			}
			if ipv6.IsValid() {
				return netip.Addr{}, netip.Addr{}, E.New("at most one IPv6 next_hop is allowed")
			}
			ipv6 = addr
		}
	}
	return ipv4, ipv6, nil
}

func resolveFamilies(raw []string, remoteAddr, ipv4NH, ipv6NH netip.Addr) (ipv4, ipv6 bool, err error) {
	if len(raw) == 0 {
		ipv4 = remoteAddr.Is4() || ipv4NH.IsValid()
		ipv6 = remoteAddr.Is6() || ipv6NH.IsValid()
		return ipv4, ipv6, nil
	}
	for _, family := range raw {
		switch strings.ToLower(family) {
		case "ipv4":
			ipv4 = true
		case "ipv6":
			ipv6 = true
		default:
			return false, false, E.New("unknown address family: ", family)
		}
	}
	return ipv4, ipv6, nil
}

func parseHoldTimeSeconds(raw *badoption.Duration) (uint16, error) {
	if raw == nil {
		return uint16(defaultHoldTime / time.Second), nil
	}
	d := time.Duration(*raw)
	if d == 0 {
		return 0, nil
	}
	if d < 0 {
		return 0, E.New("hold_time must be 0s or between 3s and 65535s")
	}
	if d%time.Second != 0 {
		return 0, E.New("hold_time must be a whole number of seconds")
	}
	sec := d / time.Second
	if sec < time.Duration(minHoldTimeSeconds) || sec > time.Duration(maxHoldTimeSeconds) {
		return 0, E.New("hold_time must be 0s or between 3s and 65535s")
	}
	return uint16(sec), nil
}

func buildPrefixPolicy(ann option.BGPAnnouncementOptions, ipv4Enabled, ipv6Enabled bool) (prefixPolicy, error) {
	maxPrefixes := DefaultMaxPrefixes
	if ann.MaxPrefixes != nil {
		if *ann.MaxPrefixes == 0 {
			return prefixPolicy{}, E.New("max_prefixes must be greater than 0")
		}
		maxPrefixes = *ann.MaxPrefixes
	}

	min4 := uint8(0)
	if ann.MinIPv4PrefixLength != nil {
		min4 = *ann.MinIPv4PrefixLength
	}
	max4 := uint8(32)
	if ann.MaxIPv4PrefixLength != nil {
		max4 = *ann.MaxIPv4PrefixLength
	}
	if min4 > 32 || max4 > 32 || min4 > max4 {
		return prefixPolicy{}, E.New("invalid IPv4 prefix length range (min_ipv4_prefix_length=", min4, ", max_ipv4_prefix_length=", max4, ")")
	}

	min6 := uint8(0)
	if ann.MinIPv6PrefixLength != nil {
		min6 = *ann.MinIPv6PrefixLength
	}
	max6 := uint8(128)
	if ann.MaxIPv6PrefixLength != nil {
		max6 = *ann.MaxIPv6PrefixLength
	}
	if min6 > 128 || max6 > 128 || min6 > max6 {
		return prefixPolicy{}, E.New("invalid IPv6 prefix length range (min_ipv6_prefix_length=", min6, ", max_ipv6_prefix_length=", max6, ")")
	}

	return prefixPolicy{
		ipv4Enabled:       ipv4Enabled,
		ipv6Enabled:       ipv6Enabled,
		allowDefaultRoute: common.PtrValueOrDefault(ann.AllowDefaultRoute),
		maxPrefixes:       maxPrefixes,
		minIPv4Bits:       min4,
		maxIPv4Bits:       max4,
		minIPv6Bits:       min6,
		maxIPv6Bits:       max6,
	}, nil
}

func normalizePrefixList(raw []netip.Prefix) ([]netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]netip.Prefix, 0, len(raw))
	for i, p := range raw {
		if !p.IsValid() {
			return nil, E.New("[", i, "]: invalid prefix")
		}
		out = append(out, normalizePrefix(p))
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func validateMD5Password(password string, supported bool) error {
	if password == "" {
		return nil
	}
	if !supported {
		return E.New("`md5_password` is only supported on Linux")
	}
	if len(password) > maxTCPMD5KeyLen {
		return E.New("`md5_password` length (", len(password), " bytes) exceeds maximum ", maxTCPMD5KeyLen, " bytes")
	}
	return nil
}

func interfaceFinderFromNetworkManager(networkManager adapter.NetworkManager) control.InterfaceFinder {
	if networkManager != nil {
		if finder := networkManager.InterfaceFinder(); finder != nil {
			return finder
		}
	}
	return control.NewDefaultInterfaceFinder()
}

func routingMarkControl(networkManager adapter.NetworkManager, mark uint32, isDefault bool) control.Func {
	markFn := control.RoutingMark(mark)
	if networkManager == nil && markFn == nil {
		return nil
	}
	label := "routing_mark "
	if isDefault {
		label = "default_mark "
	}
	return func(network, address string, conn syscall.RawConn) error {
		if networkManager != nil && networkManager.AutoRedirectOutputMark() != 0 {
			if isDefault {
				return E.New("`route.default_mark` is conflict with `tun.auto_redirect`")
			}
			return E.New("`routing_mark` is conflict with `tun.auto_redirect`")
		}
		if markFn == nil {
			return nil
		}
		if err := markFn(network, address, conn); err != nil {
			return E.Cause(err, label, mark)
		}
		return nil
	}
}

func appendAutoRedirectMarkControl(fn control.Func, networkManager adapter.NetworkManager) control.Func {
	if networkManager == nil {
		return fn
	}
	markFn := networkManager.AutoRedirectOutputMarkFunc()
	if markFn == nil {
		return fn
	}
	return control.Append(fn, func(network, address string, conn syscall.RawConn) error {
		if err := markFn(network, address, conn); err != nil {
			return E.Cause(err, "auto_redirect_output_mark")
		}
		return nil
	})
}

func buildDialerControl(cfg resolvedPeerConfig, networkManager adapter.NetworkManager) func(network, address string, c syscall.RawConn) error {
	interfaceFinder := interfaceFinderFromNetworkManager(networkManager)
	var fn control.Func
	if cfg.bindInterface != "" {
		bindIface := cfg.bindInterface
		if bindFn := control.BindToInterface(interfaceFinder, bindIface, -1); bindFn != nil {
			fn = control.Append(fn, func(network, address string, conn syscall.RawConn) error {
				if err := bindFn(network, address, conn); err != nil {
					return E.Cause(err, "bind_interface ", bindIface)
				}
				return nil
			})
		}
	} else if networkManager != nil && !cfg.localAddr.IsValid() {
		defaultOpts := networkManager.DefaultOptions()
		if networkManager.AutoDetectInterface() {
			if bindFn := networkManager.AutoDetectInterfaceFunc(); bindFn != nil {
				fn = control.Append(fn, func(network, address string, conn syscall.RawConn) error {
					if err := bindFn(network, address, conn); err != nil {
						return E.Cause(err, "auto_detect_interface")
					}
					return nil
				})
			}
		} else if defaultOpts.BindInterface != "" {
			bindIface := defaultOpts.BindInterface
			if bindFn := control.BindToInterface(interfaceFinder, bindIface, -1); bindFn != nil {
				fn = control.Append(fn, func(network, address string, conn syscall.RawConn) error {
					if err := bindFn(network, address, conn); err != nil {
						return E.Cause(err, "default_interface ", bindIface)
					}
					return nil
				})
			}
		}
	}
	if cfg.routingMark > 0 {
		fn = control.Append(fn, routingMarkControl(networkManager, cfg.routingMark, false))
	} else if networkManager != nil && networkManager.DefaultOptions().RoutingMark != 0 {
		fn = control.Append(fn, routingMarkControl(networkManager, networkManager.DefaultOptions().RoutingMark, true))
	}
	fn = appendAutoRedirectMarkControl(fn, networkManager)
	if cfg.ttl > 0 {
		isV4 := cfg.remoteAddr.Is4()
		ttl := cfg.ttl
		fn = control.Append(fn, func(_, _ string, rawConn syscall.RawConn) error {
			var setErr error
			if err := rawConn.Control(func(fd uintptr) {
				setErr = setSocketTTL(int(fd), isV4, ttl)
			}); err != nil {
				return E.Cause(err, "ttl ", ttl)
			}
			if setErr != nil {
				return E.Cause(setErr, "ttl ", ttl)
			}
			return nil
		})
	}
	if cfg.md5Password != "" {
		remoteAddr := cfg.remoteAddr
		password := cfg.md5Password
		fn = control.Append(fn, func(_, _ string, rawConn syscall.RawConn) error {
			var setErr error
			if err := rawConn.Control(func(fd uintptr) {
				setErr = setSocketMD5(int(fd), remoteAddr, password)
			}); err != nil {
				return E.Cause(err, "md5_password for ", remoteAddr)
			}
			if setErr != nil {
				return E.Cause(setErr, "md5_password for ", remoteAddr)
			}
			return nil
		})
	}
	return fn
}

func listenerNetwork(listenAddr netip.Addr) string {
	if listenAddr.Is4() {
		return "tcp4"
	}
	if listenAddr.Is6() && !listenAddr.IsUnspecified() {
		return "tcp6"
	}
	return "tcp"
}

func listenerAcceptsPeer(listenAddr, peerAddr netip.Addr) bool {
	if !listenAddr.IsValid() || !peerAddr.IsValid() {
		return false
	}
	if listenAddr.Is4() {
		return peerAddr.Is4()
	}
	if listenAddr.IsUnspecified() {
		// Dual-stack IPv6 wildcard ("::") accepts both IPv6 and IPv4 peers.
		return true
	}
	return peerAddr.Is6()
}

func compatibleMD5Peers(listenAddr netip.Addr, peers []*peerController) []resolvedPeerConfig {
	var md5Peers []resolvedPeerConfig
	for _, p := range peers {
		if p.cfg.md5Password != "" && listenerAcceptsPeer(listenAddr, p.cfg.remoteAddr) {
			md5Peers = append(md5Peers, p.cfg)
		}
	}
	return md5Peers
}

func (s *Service) listenerConfig() net.ListenConfig {
	addr := s.listenAddr.Addr()
	lc := net.ListenConfig{
		Control: buildListenerControl(addr, s.bindInterface, s.routingMark, s.peers, s.network),
	}
	// TCP_MD5SIG_EXT requires a plain TCP socket on Linux.
	if len(compatibleMD5Peers(addr, s.peers)) > 0 {
		lc.SetMultipathTCP(false)
	}
	return lc
}

func buildListenerControl(listenAddr netip.Addr, bindInterface string, routingMark uint32, peers []*peerController, networkManager adapter.NetworkManager) func(network, address string, c syscall.RawConn) error {
	interfaceFinder := interfaceFinderFromNetworkManager(networkManager)
	var fn control.Func
	if bindInterface != "" {
		bindIface := bindInterface
		if bindFn := control.BindToInterface(interfaceFinder, bindIface, -1); bindFn != nil {
			fn = control.Append(fn, func(network, address string, conn syscall.RawConn) error {
				if err := bindFn(network, address, conn); err != nil {
					return E.Cause(err, "bind_interface ", bindIface)
				}
				return nil
			})
		}
	} else if networkManager != nil && listenAddr.IsUnspecified() {
		if defaultIface := networkManager.DefaultOptions().BindInterface; defaultIface != "" {
			if bindFn := control.BindToInterface(interfaceFinder, defaultIface, -1); bindFn != nil {
				fn = control.Append(fn, func(network, address string, conn syscall.RawConn) error {
					if err := bindFn(network, address, conn); err != nil {
						return E.Cause(err, "default_interface ", defaultIface)
					}
					return nil
				})
			}
		}
	}
	if routingMark > 0 {
		fn = control.Append(fn, routingMarkControl(networkManager, routingMark, false))
	} else if networkManager != nil && networkManager.DefaultOptions().RoutingMark != 0 {
		fn = control.Append(fn, routingMarkControl(networkManager, networkManager.DefaultOptions().RoutingMark, true))
	}
	fn = appendAutoRedirectMarkControl(fn, networkManager)
	md5Peers := compatibleMD5Peers(listenAddr, peers)
	if len(md5Peers) > 0 {
		fn = control.Append(fn, func(_, _ string, rawConn syscall.RawConn) error {
			var setErr error
			if err := rawConn.Control(func(fd uintptr) {
				for _, p := range md5Peers {
					if err := setSocketMD5(int(fd), p.remoteAddr, p.md5Password); err != nil {
						setErr = E.Cause(err, "md5_password for ", p.remoteAddr)
						return
					}
				}
			}); err != nil {
				return E.Cause(err, "md5_password")
			}
			return setErr
		})
	}
	return fn
}
