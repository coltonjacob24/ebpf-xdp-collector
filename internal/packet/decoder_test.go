package packet

import (
	"encoding/binary"
	"errors"
	"net"
	"testing"
)

func makeTCPEvent() []byte {
	raw := make([]byte, EventSize)

	binary.LittleEndian.PutUint64(
		raw[0:8],
		1_000_000_000,
	)

	copy(
		raw[8:24],
		net.ParseIP("192.0.2.10").To4(),
	)

	copy(
		raw[24:40],
		net.ParseIP("198.51.100.20").To4(),
	)

	binary.LittleEndian.PutUint16(raw[40:42], 54321)
	binary.LittleEndian.PutUint16(raw[42:44], 443)

	binary.LittleEndian.PutUint16(raw[48:50], 6)
	binary.LittleEndian.PutUint16(raw[50:52], 40)
	binary.LittleEndian.PutUint32(raw[52:56], 1)
	binary.LittleEndian.PutUint16(raw[56:58], 123)

	raw[58] = 1
	raw[59] = AddressFamilyIPv4
	raw[60] = EventTypeIP
	raw[61] = ProtocolKindIP
	raw[62] = ValidAddress | ValidProtocol | ValidTCP
	raw[63] = 0

	return raw
}

func TestDecodeIPv4TCP(t *testing.T) {
	event, err := Decode(makeTCPEvent())
	if err != nil {
		t.Fatalf("Decode failed: %v", err)
	}

	if event.TimestampNS != 1_000_000_000 {
		t.Errorf("unexpected timestamp: %d", event.TimestampNS)
	}

	if got := net.IP(event.SourceAddr[:4]).String(); got != "192.0.2.10" {
		t.Errorf("unexpected source address: %s", got)
	}

	if got := net.IP(event.DestAddr[:4]).String(); got != "198.51.100.20" {
		t.Errorf("unexpected destination address: %s", got)
	}

	if event.TCPSourcePort != 54321 ||
		event.TCPDestPort != 443 {
		t.Errorf(
			"unexpected TCP ports: %d -> %d",
			event.TCPSourcePort,
			event.TCPDestPort,
		)
	}

	if event.UDPSourcePort != 0 ||
		event.UDPDestPort != 0 {
		t.Error("unexpected UDP port metadata")
	}

	if event.Protocol != 6 {
		t.Errorf("unexpected protocol: %d", event.Protocol)
	}

	if event.PacketLength != 40 {
		t.Errorf("unexpected packet length: %d", event.PacketLength)
	}

	if event.IfIndex != 1 {
		t.Errorf("unexpected interface index: %d", event.IfIndex)
	}

	if event.VLANID != 123 ||
		event.VLANTagCount != 1 {
		t.Error("unexpected VLAN metadata")
	}

	if event.AddressFamily != AddressFamilyIPv4 ||
		event.EventType != EventTypeIP ||
		event.ProtocolKind != ProtocolKindIP {
		t.Error("unexpected event classification")
	}

	if event.Valid != 0x07 || event.Reserved != 0 {
		t.Error("unexpected validity or reserved byte")
	}

	if !event.HasAddress() ||
		!event.HasProtocol() ||
		!event.HasTCP() ||
		event.HasUDP() ||
		!event.HasVLAN() {
		t.Error("unexpected metadata availability")
	}
}

func TestDecodeInvalidSize(t *testing.T) {
	for _, size := range []int{0, 31, 32, 63, 65, 128} {
		_, err := Decode(make([]byte, size))

		if !errors.Is(err, ErrInvalidEventSize) {
			t.Errorf(
				"size %d: expected size error, got %v",
				size,
				err,
			)
		}
	}
}

func TestDecodeReservedByte(t *testing.T) {
	raw := makeTCPEvent()
	raw[63] = 1

	_, err := Decode(raw)

	if !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("expected invalid event error, got %v", err)
	}
}

func TestDecodeOwnsAddressData(t *testing.T) {
	raw := makeTCPEvent()

	event, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}

	for i := range raw {
		raw[i] = 0
	}

	if got := net.IP(event.SourceAddr[:4]).String(); got != "192.0.2.10" {
		t.Errorf("source address changed: %s", got)
	}

	if got := net.IP(event.DestAddr[:4]).String(); got != "198.51.100.20" {
		t.Errorf("destination address changed: %s", got)
	}
}
