package packet

const (
	EventABIVersion = 3
	EventSize       = 64
)

// Metadata validity flags.
// These must match bpf/xdp_collector.h.
const (
	ValidAddress  uint8 = 1 << 0
	ValidProtocol uint8 = 1 << 1
	ValidTCP      uint8 = 1 << 2
	ValidUDP      uint8 = 1 << 3

	ValidMask = ValidAddress |
		ValidProtocol |
		ValidTCP |
		ValidUDP
)

// Address families used by the C packet parser.
// These are not Linux AF_INET or AF_INET6 values.
const (
	AddressFamilyNone uint8 = 0
	AddressFamilyIPv4 uint8 = 4
	AddressFamilyIPv6 uint8 = 6
)

// Packet event types.
const (
	EventTypeIP    uint8 = 1
	EventTypeARP   uint8 = 2
	EventTypeOther uint8 = 3
)

// Protocol identifier namespaces.
const (
	ProtocolKindNone      uint8 = 0
	ProtocolKindIP        uint8 = 1
	ProtocolKindEtherType uint8 = 2
)

// Event represents the decoded C packet_event ABI v3.
//
// TimestampNS contains monotonic kernel time, not Unix time.
// IP addresses are retained in network byte order.
// Numeric metadata is decoded from little-endian values.
type Event struct {
	TimestampNS uint64

	SourceAddr [16]byte
	DestAddr   [16]byte

	TCPSourcePort uint16
	TCPDestPort   uint16
	UDPSourcePort uint16
	UDPDestPort   uint16

	Protocol     uint16
	PacketLength uint16
	IfIndex      uint32

	VLANID        uint16
	VLANTagCount  uint8
	AddressFamily uint8
	EventType     uint8
	ProtocolKind  uint8
	Valid         uint8
	Reserved      uint8
}

// HasAddress reports whether IP addresses are available.
func (e Event) HasAddress() bool {
	return e.Valid&ValidAddress != 0
}

// HasProtocol reports whether a protocol identifier is available.
func (e Event) HasProtocol() bool {
	return e.Valid&ValidProtocol != 0
}

// HasTCP reports whether TCP port metadata is available.
func (e Event) HasTCP() bool {
	return e.Valid&ValidTCP != 0
}

// HasUDP reports whether UDP port metadata is available.
func (e Event) HasUDP() bool {
	return e.Valid&ValidUDP != 0
}

// HasVLAN reports whether an Ethernet VLAN tag was captured.
//
// VLAN ID zero is a valid captured value.
func (e Event) HasVLAN() bool {
	return e.VLANTagCount != 0
}
