package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrInvalidEventSize = errors.New("invalid packet event size")
	ErrInvalidEvent     = errors.New("invalid packet event")
)

// Decode converts a 64-byte C packet_event ABI v3 record
// into a Go Event.
//
// The decoder does not retain a reference to the input buffer.
func Decode(raw []byte) (Event, error) {
	if len(raw) != EventSize {
		return Event{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidEventSize,
			len(raw),
			EventSize,
		)
	}

	event := Event{
		TimestampNS: binary.LittleEndian.Uint64(raw[0:8]),

		TCPSourcePort: binary.LittleEndian.Uint16(raw[40:42]),
		TCPDestPort:   binary.LittleEndian.Uint16(raw[42:44]),
		UDPSourcePort: binary.LittleEndian.Uint16(raw[44:46]),
		UDPDestPort:   binary.LittleEndian.Uint16(raw[46:48]),

		Protocol:     binary.LittleEndian.Uint16(raw[48:50]),
		PacketLength: binary.LittleEndian.Uint16(raw[50:52]),
		IfIndex:      binary.LittleEndian.Uint32(raw[52:56]),

		VLANID:        binary.LittleEndian.Uint16(raw[56:58]),
		VLANTagCount:  raw[58],
		AddressFamily: raw[59],
		EventType:     raw[60],
		ProtocolKind:  raw[61],
		Valid:         raw[62],
		Reserved:      raw[63],
	}

	copy(event.SourceAddr[:], raw[8:24])
	copy(event.DestAddr[:], raw[24:40])

	if err := event.validate(); err != nil {
		return Event{}, err
	}

	return event, nil
}

// validate checks structural and semantic invariants
// established by the current C implementation.
func (e Event) validate() error {
	if e.Reserved != 0 {
		return fmt.Errorf(
			"%w: reserved byte is nonzero: %d",
			ErrInvalidEvent,
			e.Reserved,
		)
	}

	if e.Valid & ^ValidMask != 0 {
		return fmt.Errorf(
			"%w: unknown validity flags: 0x%02x",
			ErrInvalidEvent,
			e.Valid,
		)
	}

	if e.VLANTagCount > 2 {
		return fmt.Errorf(
			"%w: invalid VLAN tag count: %d",
			ErrInvalidEvent,
			e.VLANTagCount,
		)
	}

	if e.VLANID > 4095 {
		return fmt.Errorf(
			"%w: invalid VLAN ID: %d",
			ErrInvalidEvent,
			e.VLANID,
		)
	}

	if !e.HasVLAN() && e.VLANID != 0 {
		return fmt.Errorf(
			"%w: VLAN ID present without VLAN tag",
			ErrInvalidEvent,
		)
	}

	switch e.AddressFamily {
	case AddressFamilyNone,
		AddressFamilyIPv4,
		AddressFamilyIPv6:
	default:
		return fmt.Errorf(
			"%w: unsupported address family: %d",
			ErrInvalidEvent,
			e.AddressFamily,
		)
	}

	if e.HasAddress() &&
		e.AddressFamily == AddressFamilyNone {
		return fmt.Errorf(
			"%w: valid address without address family",
			ErrInvalidEvent,
		)
	}

	switch e.EventType {
	case EventTypeIP, EventTypeARP, EventTypeOther:
	default:
		return fmt.Errorf(
			"%w: unknown event type: %d",
			ErrInvalidEvent,
			e.EventType,
		)
	}

	switch e.ProtocolKind {
	case ProtocolKindNone,
		ProtocolKindIP,
		ProtocolKindEtherType:
	default:
		return fmt.Errorf(
			"%w: unknown protocol kind: %d",
			ErrInvalidEvent,
			e.ProtocolKind,
		)
	}

	if e.HasProtocol() &&
		e.ProtocolKind == ProtocolKindNone {
		return fmt.Errorf(
			"%w: valid protocol without protocol kind",
			ErrInvalidEvent,
		)
	}

	if e.HasProtocol() &&
		e.ProtocolKind == ProtocolKindIP &&
		e.Protocol > 255 {
		return fmt.Errorf(
			"%w: invalid IP protocol number: %d",
			ErrInvalidEvent,
			e.Protocol,
		)
	}

	if e.HasTCP() && e.HasUDP() {
		return fmt.Errorf(
			"%w: TCP and UDP validity flags both set",
			ErrInvalidEvent,
		)
	}

	if e.HasTCP() {
		if !e.HasAddress() ||
			!e.HasProtocol() ||
			e.ProtocolKind != ProtocolKindIP ||
			e.Protocol != 6 {
			return fmt.Errorf(
				"%w: inconsistent TCP metadata",
				ErrInvalidEvent,
			)
		}
	}

	if e.HasUDP() {
		if !e.HasAddress() ||
			!e.HasProtocol() ||
			e.ProtocolKind != ProtocolKindIP ||
			e.Protocol != 17 {
			return fmt.Errorf(
				"%w: inconsistent UDP metadata",
				ErrInvalidEvent,
			)
		}
	}

	return nil
}
