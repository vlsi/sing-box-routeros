//go:build with_bgp

package bgp

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-box/log"

	"github.com/jwhited/corebgp"
)

type resolvedPeerConfig struct {
	remoteAddr       netip.Addr
	remotePort       uint16
	remoteAS         uint32
	localAS          uint32
	localAddr        netip.Addr
	passive          bool
	md5Password      string
	ttl              uint8
	bindInterface    string
	routingMark      uint32
	holdTimeSeconds  uint16
	connectRetryTime int64
	idleHoldTime     int64
	ipv4             bool
	ipv6             bool
	encodedAttrs     *encodedRouteAttributes
}

// peerController implements corebgp.Plugin for one neighbor and serializes all
// outbound UPDATE writes through a single per-session goroutine.
type peerController struct {
	logger log.ContextLogger
	cfg    resolvedPeerConfig

	mu             sync.Mutex
	current        *prefixSnapshot
	negotiatedIPv4 bool
	negotiatedIPv6 bool
	active         *peerSession
}

type peerSession struct {
	controller    *peerController
	writer        corebgp.UpdateMessageWriter
	ipv4          bool
	ipv6          bool
	notifyCh      chan struct{}
	stopCh        chan struct{}
	doneCh        chan struct{}
	warnedInbound atomic.Bool
}

var _ corebgp.Plugin = (*peerController)(nil)

func newPeerController(logger log.ContextLogger, cfg resolvedPeerConfig) *peerController {
	return &peerController{
		logger:  logger,
		cfg:     cfg,
		current: &prefixSnapshot{},
	}
}

func (c *peerController) GetCapabilities(_ corebgp.PeerConfig) []corebgp.Capability {
	caps := make([]corebgp.Capability, 0, 2)
	if c.cfg.ipv4 {
		caps = append(caps, corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV4, corebgp.SAFI_UNICAST))
	}
	if c.cfg.ipv6 {
		caps = append(caps, corebgp.NewMPExtensionsCapability(corebgp.AFI_IPV6, corebgp.SAFI_UNICAST))
	}
	return caps
}

func (c *peerController) OnOpenMessage(peer corebgp.PeerConfig, routerID netip.Addr, capabilities []corebgp.Capability) *corebgp.Notification {
	var sawMP, remoteIPv4, remoteIPv6 bool
	for _, capItem := range capabilities {
		if capItem.Code != corebgp.CAP_MP_EXTENSIONS || len(capItem.Value) != 4 {
			continue
		}
		sawMP = true
		afi := binary.BigEndian.Uint16(capItem.Value[0:2])
		safi := capItem.Value[3]
		if safi != corebgp.SAFI_UNICAST {
			continue
		}
		switch afi {
		case corebgp.AFI_IPV4:
			remoteIPv4 = true
		case corebgp.AFI_IPV6:
			remoteIPv6 = true
		}
	}
	// Per RFC 4760 section 8, a peer that sends no Multiprotocol Extensions
	// capability implicitly supports IPv4 unicast.
	if !sawMP {
		remoteIPv4 = true
	}

	useIPv4 := c.cfg.ipv4 && remoteIPv4
	useIPv6 := c.cfg.ipv6 && remoteIPv6
	if !useIPv4 && !useIPv6 {
		c.logger.Warn("peer ", peer.RemoteAddress, " (router-id ", routerID, ") advertised no compatible unicast address family")
		return &corebgp.Notification{
			Code:    corebgp.NOTIF_CODE_OPEN_MESSAGE_ERR,
			Subcode: corebgp.NOTIF_SUBCODE_UNSUPPORTED_CAPABILITY,
			Data:    encodeRequestedMPCapabilities(c.cfg.ipv4, c.cfg.ipv6),
		}
	}

	c.mu.Lock()
	c.negotiatedIPv4 = useIPv4
	c.negotiatedIPv6 = useIPv6
	c.mu.Unlock()
	c.logger.Debug("peer ", peer.RemoteAddress, " opened (router-id ", routerID, ", ipv4=", useIPv4, ", ipv6=", useIPv6, ")")
	return nil
}

func (c *peerController) OnEstablished(_ corebgp.PeerConfig, writer corebgp.UpdateMessageWriter) corebgp.UpdateMessageHandler {
	c.mu.Lock()
	sess := &peerSession{
		controller: c,
		writer:     writer,
		ipv4:       c.negotiatedIPv4,
		ipv6:       c.negotiatedIPv6,
		notifyCh:   make(chan struct{}, 1),
		stopCh:     make(chan struct{}),
		doneCh:     make(chan struct{}),
	}
	c.active = sess
	c.mu.Unlock()

	go c.runSession(sess)
	return sess.handleInboundUpdate
}

func (c *peerController) OnClose(peer corebgp.PeerConfig) {
	c.mu.Lock()
	sess := c.active
	c.active = nil
	c.mu.Unlock()

	if sess != nil {
		close(sess.stopCh)
		<-sess.doneCh
	}
	c.logger.Info("peer ", peer.RemoteAddress, " session closed")
}

// setSnapshot publishes a new immutable prefixSnapshot and wakes any active
// session writer to send incremental delta updates.
func (c *peerController) setSnapshot(snapshot *prefixSnapshot) {
	c.mu.Lock()
	c.current = snapshot
	sess := c.active
	c.mu.Unlock()

	if sess != nil {
		select {
		case sess.notifyCh <- struct{}{}:
		default:
		}
	}
}

func (c *peerController) runSession(sess *peerSession) {
	defer close(sess.doneCh)

	scratch := make([]byte, 0, maxUpdateBodyLen)

	c.mu.Lock()
	sent := c.current
	c.mu.Unlock()

	if err := c.sendFullSync(sess, sent, scratch); err != nil {
		c.logger.Warn("peer ", c.cfg.remoteAddr, " initial sync failed: ", err)
		return
	}

	ipv4Count := 0
	if sess.ipv4 {
		ipv4Count = len(sent.ipv4)
	}
	ipv6Count := 0
	if sess.ipv6 {
		ipv6Count = len(sent.ipv6)
	}
	c.logger.Info("peer ", c.cfg.remoteAddr, " established; announced ", ipv4Count, " IPv4 and ", ipv6Count, " IPv6 prefixes")

	for {
		select {
		case <-sess.stopCh:
			return
		case <-sess.notifyCh:
		}

		select {
		case <-sess.stopCh:
			return
		default:
		}

		c.mu.Lock()
		target := c.current
		c.mu.Unlock()
		if target == sent {
			continue
		}

		added, removed, err := c.sendDelta(sess, sent, target, scratch)
		if err != nil {
			c.logger.Warn("peer ", c.cfg.remoteAddr, " delta update failed: ", err)
			return
		}
		sent = target
		if added > 0 || removed > 0 {
			c.logger.Info("peer ", c.cfg.remoteAddr, " updated; announced +", added, ", withdrawn -", removed)
		}
	}
}

func (c *peerController) sendFullSync(sess *peerSession, snap *prefixSnapshot, scratch []byte) error {
	if sess.ipv4 {
		packer := newIPv4AnnouncePacker(sess.writer, c.cfg.encodedAttrs.ipv4Attrs, scratch)
		for _, prefix := range snap.ipv4 {
			select {
			case <-sess.stopCh:
				return nil
			default:
			}
			if err := packer.add(prefix); err != nil {
				return err
			}
		}
		if err := packer.flush(); err != nil {
			return err
		}
		if err := writeIPv4EndOfRIB(sess.writer); err != nil {
			return err
		}
	}
	if sess.ipv6 {
		packer := newIPv6AnnouncePacker(sess.writer, c.cfg.encodedAttrs.ipv6Attrs, c.cfg.encodedAttrs.ipv6NH, scratch)
		for _, prefix := range snap.ipv6 {
			select {
			case <-sess.stopCh:
				return nil
			default:
			}
			if err := packer.add(prefix); err != nil {
				return err
			}
		}
		if err := packer.flush(); err != nil {
			return err
		}
		if err := writeIPv6EndOfRIB(sess.writer); err != nil {
			return err
		}
	}
	return nil
}

// sendDelta transmits added prefixes before withdrawn prefixes (make-before-break)
// so re-aggregated CIDRs do not cause transient blackholes on the peer.
func (c *peerController) sendDelta(sess *peerSession, prev, next *prefixSnapshot, scratch []byte) (added int, removed int, err error) {
	if sess.ipv4 {
		announce := newIPv4AnnouncePacker(sess.writer, c.cfg.encodedAttrs.ipv4Attrs, scratch)
		err = diffIPv4Added(prev.ipv4, next.ipv4, func(p ipv4Prefix) error {
			added++
			return announce.add(p)
		})
		if err != nil {
			return added, removed, err
		}
		if err = announce.flush(); err != nil {
			return added, removed, err
		}

		withdraw := newIPv4WithdrawPacker(sess.writer, scratch)
		err = diffIPv4Removed(prev.ipv4, next.ipv4, func(p ipv4Prefix) error {
			removed++
			return withdraw.add(p)
		})
		if err != nil {
			return added, removed, err
		}
		if err = withdraw.flush(); err != nil {
			return added, removed, err
		}
	}

	if sess.ipv6 {
		announce := newIPv6AnnouncePacker(sess.writer, c.cfg.encodedAttrs.ipv6Attrs, c.cfg.encodedAttrs.ipv6NH, scratch)
		err = diffIPv6Added(prev.ipv6, next.ipv6, func(p ipv6Prefix) error {
			added++
			return announce.add(p)
		})
		if err != nil {
			return added, removed, err
		}
		if err = announce.flush(); err != nil {
			return added, removed, err
		}

		withdraw := newIPv6WithdrawPacker(sess.writer, scratch)
		err = diffIPv6Removed(prev.ipv6, next.ipv6, func(p ipv6Prefix) error {
			removed++
			return withdraw.add(p)
		})
		if err != nil {
			return added, removed, err
		}
		if err = withdraw.flush(); err != nil {
			return added, removed, err
		}
	}

	return added, removed, nil
}

// handleInboundUpdate discards every received UPDATE without storing routes.
// End-of-RIB markers are accepted quietly; any non-EoR inbound route UPDATE
// logs a single warning per session.
func (s *peerSession) handleInboundUpdate(peer corebgp.PeerConfig, updateMessage []byte) *corebgp.Notification {
	if isEndOfRIB(updateMessage) {
		return nil
	}
	if s.warnedInbound.CompareAndSwap(false, true) {
		s.controller.logger.Warn("ignoring inbound UPDATE from peer ", peer.RemoteAddress, " (announce-only BGP service)")
	}
	return nil
}

func encodeRequestedMPCapabilities(ipv4, ipv6 bool) []byte {
	data := make([]byte, 0, 12)
	if ipv4 {
		data = append(data, corebgp.CAP_MP_EXTENSIONS, 4, 0, byte(corebgp.AFI_IPV4), 0, corebgp.SAFI_UNICAST)
	}
	if ipv6 {
		data = append(data, corebgp.CAP_MP_EXTENSIONS, 4, 0, byte(corebgp.AFI_IPV6), 0, corebgp.SAFI_UNICAST)
	}
	return data
}
