//go:build with_bgp

package bgp

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"github.com/jwhited/corebgp"
)

const (
	// maxUpdateBodyLen is the RFC 4271 4096-byte BGP message limit minus the
	// 19-byte BGP message header.
	maxUpdateBodyLen = 4096 - 19

	originIGP        uint8 = 0
	originEGP        uint8 = 1
	originIncomplete uint8 = 2

	asPathTypeSequence uint8 = 2

	attrFlagOptional   uint8 = 0x80
	attrFlagTransitive uint8 = 0x40
	attrFlagExtended   uint8 = 0x10

	defaultIBGPLocalPref uint32 = 100
)

type largeCommunity struct {
	globalAdmin uint32
	localData1  uint32
	localData2  uint32
}

type routeAttributes struct {
	origin           uint8
	localAS          uint32
	isIBGP           bool
	ipv4NextHop      netip.Addr
	ipv6NextHop      netip.Addr
	med              *uint32
	localPref        *uint32
	communities      []uint32
	largeCommunities []largeCommunity
}

// encodedRouteAttributes holds pre-serialized BGP path attributes so initial
// syncs and updates copy fixed bytes instead of re-encoding per packet.
type encodedRouteAttributes struct {
	ipv4Attrs []byte
	ipv6Attrs []byte
	ipv6NH    [16]byte
}

func encodeRouteAttributes(attrs routeAttributes) (*encodedRouteAttributes, error) {
	out := &encodedRouteAttributes{}
	common := encodeCommonPathAttrs(attrs)

	if attrs.ipv4NextHop.Is4() {
		ipv4 := make([]byte, 0, len(common)+7)
		ipv4 = append(ipv4, common...)
		ipv4 = appendPathAttr(ipv4, attrFlagTransitive, corebgp.PATH_ATTR_NEXT_HOP, attrs.ipv4NextHop.AsSlice())
		// Reserve 4 bytes for the UPDATE framing fields (withdrawn length +
		// path attribute length) plus at least 5 bytes for one /32 IPv4 NLRI.
		const maxIPv4AttrsLen = maxUpdateBodyLen - 4 - 5
		if len(ipv4) > maxIPv4AttrsLen {
			return nil, fmt.Errorf("IPv4 path attributes length (%d bytes) exceeds maximum %d bytes (4077-byte BGP UPDATE body minus 9 bytes framing/NLRI reserve)", len(ipv4), maxIPv4AttrsLen)
		}
		out.ipv4Attrs = ipv4
	}

	if attrs.ipv6NextHop.Is6() {
		// Reserve 4 bytes for UPDATE framing + 4 bytes MP_REACH header + 21 bytes
		// MP_REACH prefix (AFI/SAFI/NHLen/16B NH/Reserved) + 17 bytes for one /128.
		const maxIPv6AttrsLen = maxUpdateBodyLen - 4 - 4 - 21 - 17
		if len(common) > maxIPv6AttrsLen {
			return nil, fmt.Errorf("IPv6 path attributes length (%d bytes) exceeds maximum %d bytes (4077-byte BGP UPDATE body minus 46 bytes framing/MP_REACH reserve)", len(common), maxIPv6AttrsLen)
		}
		out.ipv6Attrs = common
		out.ipv6NH = attrs.ipv6NextHop.As16()
	}

	return out, nil
}

func encodeCommonPathAttrs(attrs routeAttributes) []byte {
	buf := make([]byte, 0, 64)

	// ORIGIN (well-known mandatory, RFC 4271 section 5.1.1).
	buf = appendPathAttr(buf, attrFlagTransitive, corebgp.PATH_ATTR_ORIGIN, []byte{attrs.origin})

	// AS_PATH (well-known mandatory, 4-octet encoding per RFC 6793).
	if attrs.isIBGP {
		buf = appendPathAttr(buf, attrFlagTransitive, corebgp.PATH_ATTR_AS_PATH, nil)
	} else {
		var asPath [6]byte
		asPath[0] = asPathTypeSequence
		asPath[1] = 1
		binary.BigEndian.PutUint32(asPath[2:6], attrs.localAS)
		buf = appendPathAttr(buf, attrFlagTransitive, corebgp.PATH_ATTR_AS_PATH, asPath[:])
	}

	// MULTI_EXIT_DISC (optional non-transitive, RFC 4271 section 5.1.4).
	if attrs.med != nil {
		var med [4]byte
		binary.BigEndian.PutUint32(med[:], *attrs.med)
		buf = appendPathAttr(buf, attrFlagOptional, corebgp.PATH_ATTR_MED, med[:])
	}

	// LOCAL_PREF (well-known discretionary; required on iBGP, omitted on eBGP).
	if attrs.isIBGP {
		localPref := defaultIBGPLocalPref
		if attrs.localPref != nil {
			localPref = *attrs.localPref
		}
		var lp [4]byte
		binary.BigEndian.PutUint32(lp[:], localPref)
		buf = appendPathAttr(buf, attrFlagTransitive, corebgp.PATH_ATTR_LOCAL_PREF, lp[:])
	}

	// COMMUNITIES (optional transitive, RFC 1997).
	if len(attrs.communities) > 0 {
		raw := make([]byte, 4*len(attrs.communities))
		for i, c := range attrs.communities {
			binary.BigEndian.PutUint32(raw[4*i:4*i+4], c)
		}
		buf = appendPathAttr(buf, attrFlagOptional|attrFlagTransitive, corebgp.PATH_ATTR_COMMUNITY, raw)
	}

	// LARGE_COMMUNITIES (optional transitive, RFC 8092).
	if len(attrs.largeCommunities) > 0 {
		raw := make([]byte, 12*len(attrs.largeCommunities))
		for i, lc := range attrs.largeCommunities {
			off := 12 * i
			binary.BigEndian.PutUint32(raw[off:off+4], lc.globalAdmin)
			binary.BigEndian.PutUint32(raw[off+4:off+8], lc.localData1)
			binary.BigEndian.PutUint32(raw[off+8:off+12], lc.localData2)
		}
		buf = appendPathAttr(buf, attrFlagOptional|attrFlagTransitive, corebgp.PATH_ATTR_LARGE_COMMUNITY, raw)
	}

	return buf
}

func appendPathAttr(dst []byte, flags, code uint8, value []byte) []byte {
	if len(value) > 255 {
		dst = append(dst, flags|attrFlagExtended, code, byte(len(value)>>8), byte(len(value)))
	} else {
		dst = append(dst, flags, code, byte(len(value)))
	}
	return append(dst, value...)
}

func prefixWireBytes(bits uint8) int {
	return 1 + int((bits+7)/8)
}

func appendIPv4NLRI(dst []byte, p ipv4Prefix) []byte {
	n := int((p.bits + 7) / 8)
	dst = append(dst, p.bits)
	return append(dst, p.addr[:n]...)
}

func appendIPv6NLRI(dst []byte, p ipv6Prefix) []byte {
	n := int((p.bits + 7) / 8)
	dst = append(dst, p.bits)
	return append(dst, p.addr[:n]...)
}

// ipv4AnnouncePacker packs IPv4 unicast announcements into 4096-byte BGP UPDATE
// messages using a single reusable scratch buffer.
type ipv4AnnouncePacker struct {
	writer corebgp.UpdateMessageWriter
	attrs  []byte
	buf    []byte
	count  int
}

func newIPv4AnnouncePacker(writer corebgp.UpdateMessageWriter, attrs []byte, scratch []byte) *ipv4AnnouncePacker {
	p := &ipv4AnnouncePacker{
		writer: writer,
		attrs:  attrs,
		buf:    scratch[:0],
	}
	p.reset()
	return p
}

func (p *ipv4AnnouncePacker) reset() {
	p.buf = p.buf[:0]
	p.buf = append(p.buf, 0, 0) // Withdrawn Routes Length = 0
	p.buf = binary.BigEndian.AppendUint16(p.buf, uint16(len(p.attrs)))
	p.buf = append(p.buf, p.attrs...)
	p.count = 0
}

func (p *ipv4AnnouncePacker) add(prefix ipv4Prefix) error {
	need := prefixWireBytes(prefix.bits)
	if len(p.buf)+need > maxUpdateBodyLen {
		if err := p.flush(); err != nil {
			return err
		}
	}
	p.buf = appendIPv4NLRI(p.buf, prefix)
	p.count++
	return nil
}

func (p *ipv4AnnouncePacker) flush() error {
	if p.count == 0 {
		return nil
	}
	if err := p.writer.WriteUpdate(p.buf); err != nil {
		return err
	}
	p.reset()
	return nil
}

// ipv4WithdrawPacker packs IPv4 unicast withdrawals into 4096-byte BGP UPDATE
// messages using a single reusable scratch buffer.
type ipv4WithdrawPacker struct {
	writer corebgp.UpdateMessageWriter
	buf    []byte
	count  int
}

func newIPv4WithdrawPacker(writer corebgp.UpdateMessageWriter, scratch []byte) *ipv4WithdrawPacker {
	p := &ipv4WithdrawPacker{
		writer: writer,
		buf:    scratch[:0],
	}
	p.reset()
	return p
}

func (p *ipv4WithdrawPacker) reset() {
	p.buf = p.buf[:0]
	p.buf = append(p.buf, 0, 0) // Placeholder for Withdrawn Routes Length
	p.count = 0
}

func (p *ipv4WithdrawPacker) add(prefix ipv4Prefix) error {
	need := prefixWireBytes(prefix.bits)
	// Reserve 2 trailing bytes for Total Path Attribute Length (0).
	if len(p.buf)+need+2 > maxUpdateBodyLen {
		if err := p.flush(); err != nil {
			return err
		}
	}
	p.buf = appendIPv4NLRI(p.buf, prefix)
	p.count++
	return nil
}

func (p *ipv4WithdrawPacker) flush() error {
	if p.count == 0 {
		return nil
	}
	withdrawnLen := len(p.buf) - 2
	binary.BigEndian.PutUint16(p.buf[0:2], uint16(withdrawnLen))
	p.buf = append(p.buf, 0, 0) // Total Path Attribute Length = 0
	if err := p.writer.WriteUpdate(p.buf); err != nil {
		return err
	}
	p.reset()
	return nil
}

// ipv6AnnouncePacker packs IPv6 unicast announcements into MP_REACH_NLRI
// attributes inside 4096-byte BGP UPDATE messages.
type ipv6AnnouncePacker struct {
	writer     corebgp.UpdateMessageWriter
	commonAttr []byte
	nextHop    [16]byte
	buf        []byte
	mpLenOff   int
	count      int
}

func newIPv6AnnouncePacker(writer corebgp.UpdateMessageWriter, commonAttr []byte, nextHop [16]byte, scratch []byte) *ipv6AnnouncePacker {
	p := &ipv6AnnouncePacker{
		writer:     writer,
		commonAttr: commonAttr,
		nextHop:    nextHop,
		buf:        scratch[:0],
	}
	p.reset()
	return p
}

func (p *ipv6AnnouncePacker) reset() {
	p.buf = p.buf[:0]
	p.buf = append(p.buf, 0, 0) // Withdrawn Routes Length = 0
	p.buf = append(p.buf, 0, 0) // Placeholder for Total Path Attribute Length
	p.buf = append(p.buf, p.commonAttr...)
	// MP_REACH_NLRI with extended length (2-byte attribute length) so one UPDATE
	// can carry up to ~4000 bytes of IPv6 NLRI.
	p.buf = append(p.buf, attrFlagOptional|attrFlagExtended, corebgp.PATH_ATTR_MP_REACH_NLRI)
	p.mpLenOff = len(p.buf)
	p.buf = append(p.buf, 0, 0) // Placeholder for MP_REACH_NLRI value length
	p.buf = binary.BigEndian.AppendUint16(p.buf, corebgp.AFI_IPV6)
	p.buf = append(p.buf, corebgp.SAFI_UNICAST)
	p.buf = append(p.buf, 16) // Global IPv6 Next Hop length
	p.buf = append(p.buf, p.nextHop[:]...)
	p.buf = append(p.buf, 0) // Reserved
	p.count = 0
}

func (p *ipv6AnnouncePacker) add(prefix ipv6Prefix) error {
	need := prefixWireBytes(prefix.bits)
	if len(p.buf)+need > maxUpdateBodyLen {
		if err := p.flush(); err != nil {
			return err
		}
	}
	p.buf = appendIPv6NLRI(p.buf, prefix)
	p.count++
	return nil
}

func (p *ipv6AnnouncePacker) flush() error {
	if p.count == 0 {
		return nil
	}
	mpValLen := len(p.buf) - (p.mpLenOff + 2)
	binary.BigEndian.PutUint16(p.buf[p.mpLenOff:p.mpLenOff+2], uint16(mpValLen))
	totalAttrLen := len(p.buf) - 4
	binary.BigEndian.PutUint16(p.buf[2:4], uint16(totalAttrLen))
	if err := p.writer.WriteUpdate(p.buf); err != nil {
		return err
	}
	p.reset()
	return nil
}

// ipv6WithdrawPacker packs IPv6 unicast withdrawals into MP_UNREACH_NLRI
// attributes inside 4096-byte BGP UPDATE messages.
type ipv6WithdrawPacker struct {
	writer   corebgp.UpdateMessageWriter
	buf      []byte
	mpLenOff int
	count    int
}

func newIPv6WithdrawPacker(writer corebgp.UpdateMessageWriter, scratch []byte) *ipv6WithdrawPacker {
	p := &ipv6WithdrawPacker{
		writer: writer,
		buf:    scratch[:0],
	}
	p.reset()
	return p
}

func (p *ipv6WithdrawPacker) reset() {
	p.buf = p.buf[:0]
	p.buf = append(p.buf, 0, 0) // Withdrawn Routes Length = 0
	p.buf = append(p.buf, 0, 0) // Placeholder for Total Path Attribute Length
	p.buf = append(p.buf, attrFlagOptional|attrFlagExtended, corebgp.PATH_ATTR_MP_UNREACH_NLRI)
	p.mpLenOff = len(p.buf)
	p.buf = append(p.buf, 0, 0) // Placeholder for MP_UNREACH_NLRI value length
	p.buf = binary.BigEndian.AppendUint16(p.buf, corebgp.AFI_IPV6)
	p.buf = append(p.buf, corebgp.SAFI_UNICAST)
	p.count = 0
}

func (p *ipv6WithdrawPacker) add(prefix ipv6Prefix) error {
	need := prefixWireBytes(prefix.bits)
	if len(p.buf)+need > maxUpdateBodyLen {
		if err := p.flush(); err != nil {
			return err
		}
	}
	p.buf = appendIPv6NLRI(p.buf, prefix)
	p.count++
	return nil
}

func (p *ipv6WithdrawPacker) flush() error {
	if p.count == 0 {
		return nil
	}
	mpValLen := len(p.buf) - (p.mpLenOff + 2)
	binary.BigEndian.PutUint16(p.buf[p.mpLenOff:p.mpLenOff+2], uint16(mpValLen))
	totalAttrLen := len(p.buf) - 4
	binary.BigEndian.PutUint16(p.buf[2:4], uint16(totalAttrLen))
	if err := p.writer.WriteUpdate(p.buf); err != nil {
		return err
	}
	p.reset()
	return nil
}

var (
	ipv4EndOfRIB = []byte{0x00, 0x00, 0x00, 0x00}
	ipv6EndOfRIB = []byte{
		0x00, 0x00, // Withdrawn Routes Length = 0
		0x00, 0x06, // Total Path Attribute Length = 6
		attrFlagOptional, corebgp.PATH_ATTR_MP_UNREACH_NLRI, 0x03, // MP_UNREACH_NLRI len=3
		0x00, 0x02, // AFI = IPv6
		0x01, // SAFI = Unicast
	}
)

func writeIPv4EndOfRIB(writer corebgp.UpdateMessageWriter) error {
	return writer.WriteUpdate(ipv4EndOfRIB)
}

func writeIPv6EndOfRIB(writer corebgp.UpdateMessageWriter) error {
	return writer.WriteUpdate(ipv6EndOfRIB)
}

// isEndOfRIB reports whether an UPDATE body is an RFC 4724 End-of-RIB marker
// (empty IPv4 UPDATE or MP_UNREACH_NLRI with no withdrawn prefixes).
func isEndOfRIB(updateBody []byte) bool {
	if len(updateBody) == 4 &&
		updateBody[0] == 0 && updateBody[1] == 0 &&
		updateBody[2] == 0 && updateBody[3] == 0 {
		return true
	}
	if len(updateBody) < 4 {
		return false
	}
	withdrawnLen := int(binary.BigEndian.Uint16(updateBody[0:2]))
	if withdrawnLen != 0 {
		return false
	}
	attrLen := int(binary.BigEndian.Uint16(updateBody[2:4]))
	if 4+attrLen != len(updateBody) {
		return false
	}
	attrs := updateBody[4:]
	// Single MP_UNREACH_NLRI attribute carrying only the 3-byte AFI+SAFI header.
	if len(attrs) == 6 && (attrs[0]&attrFlagExtended) == 0 && attrs[1] == corebgp.PATH_ATTR_MP_UNREACH_NLRI && attrs[2] == 3 {
		return true
	}
	if len(attrs) == 7 && (attrs[0]&attrFlagExtended) != 0 && attrs[1] == corebgp.PATH_ATTR_MP_UNREACH_NLRI &&
		binary.BigEndian.Uint16(attrs[2:4]) == 3 {
		return true
	}
	return false
}

func parseOrigin(raw string) (uint8, error) {
	switch strings.ToLower(raw) {
	case "", "igp":
		return originIGP, nil
	case "egp":
		return originEGP, nil
	case "incomplete":
		return originIncomplete, nil
	default:
		return 0, fmt.Errorf("invalid origin %q: expected igp, egp, or incomplete", raw)
	}
}

func parseCommunity(raw string) (uint32, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "no-export":
		return 0xFFFFFF01, nil
	case "no-advertise":
		return 0xFFFFFF02, nil
	case "no-export-subconfed":
		return 0xFFFFFF03, nil
	case "no-peer":
		return 0xFFFFFF04, nil
	case "blackhole":
		return 0xFFFF029A, nil
	case "graceful-shutdown":
		return 0xFFFF0000, nil
	}
	parts := strings.Split(raw, ":")
	if len(parts) != 2 {
		return 0, fmt.Errorf("invalid community %q: expected ASN:VALUE or well-known name", raw)
	}
	hi, err := strconv.ParseUint(parts[0], 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid community %q: %w", raw, err)
	}
	lo, err := strconv.ParseUint(parts[1], 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid community %q: %w", raw, err)
	}
	return uint32(hi)<<16 | uint32(lo), nil
}

func parseLargeCommunity(raw string) (largeCommunity, error) {
	parts := strings.Split(raw, ":")
	if len(parts) != 3 {
		return largeCommunity{}, fmt.Errorf("invalid large community %q: expected GLOBAL:LOCAL1:LOCAL2", raw)
	}
	g, err := strconv.ParseUint(parts[0], 10, 32)
	if err != nil {
		return largeCommunity{}, fmt.Errorf("invalid large community %q: %w", raw, err)
	}
	l1, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return largeCommunity{}, fmt.Errorf("invalid large community %q: %w", raw, err)
	}
	l2, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil {
		return largeCommunity{}, fmt.Errorf("invalid large community %q: %w", raw, err)
	}
	return largeCommunity{
		globalAdmin: uint32(g),
		localData1:  uint32(l1),
		localData2:  uint32(l2),
	}, nil
}
