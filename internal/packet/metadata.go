package packet

import (
	"net/netip"
	"strconv"
)

// NotAvailable is the database representation of metadata
// that could not be extracted from a packet.
const NotAvailable = "na"

// Metadata contains normalized packet metadata.
//
// All values are strings to match the target InfluxDB
// network1 measurement schema.
//
// Timestamp conversion is handled separately.
type Metadata struct {
	SourceIP   string
	DestIP     string
	Protocol   string
	FilterName string

	TCPSourcePort string
	TCPDestPort   string
	UDPSourcePort string
	UDPDestPort   string
}

// Normalize converts a validated ABI v3 Event into
// database-compatible metadata.
//
// The input should originate from Decode.
//
// Metadata availability is determined by validity flags
// and VLAN tag count, not by numeric values.
func Normalize(event Event) Metadata {
	metadata := Metadata{
		SourceIP:      NotAvailable,
		DestIP:        NotAvailable,
		Protocol:      NotAvailable,
		FilterName:    NotAvailable,
		TCPSourcePort: NotAvailable,
		TCPDestPort:   NotAvailable,
		UDPSourcePort: NotAvailable,
		UDPDestPort:   NotAvailable,
	}

	if event.HasAddress() {
		metadata.SourceIP = formatAddress(
			event.SourceAddr,
			event.AddressFamily,
		)

		metadata.DestIP = formatAddress(
			event.DestAddr,
			event.AddressFamily,
		)
	}

	if event.HasProtocol() {
		metadata.Protocol = formatUint16(
			event.Protocol,
		)
	}

	if event.HasVLAN() {
		metadata.FilterName = formatUint16(
			event.VLANID,
		)
	}

	if event.HasTCP() {
		metadata.TCPSourcePort = formatUint16(
			event.TCPSourcePort,
		)

		metadata.TCPDestPort = formatUint16(
			event.TCPDestPort,
		)
	}

	if event.HasUDP() {
		metadata.UDPSourcePort = formatUint16(
			event.UDPSourcePort,
		)

		metadata.UDPDestPort = formatUint16(
			event.UDPDestPort,
		)
	}

	return metadata
}

// formatAddress converts a binary network-order address
// into its standard string representation.
func formatAddress(
	address [16]byte,
	family uint8,
) string {
	switch family {
	case AddressFamilyIPv4:
		return netip.AddrFrom4(
			[4]byte(address[:4]),
		).String()

	case AddressFamilyIPv6:
		return netip.AddrFrom16(address).String()

	default:
		return NotAvailable
	}
}

// formatUint16 converts numeric metadata into a decimal
// string, preserving valid zero-valued metadata.
func formatUint16(value uint16) string {
	return strconv.FormatUint(uint64(value), 10)
}
