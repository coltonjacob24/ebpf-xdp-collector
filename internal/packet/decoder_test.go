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

func encodeTestEvent(event Event) []byte {
	raw := make([]byte, EventSize)

	binary.LittleEndian.PutUint64(
		raw[0:8], event.TimestampNS,
	)

	copy(raw[8:24], event.SourceAddr[:])
	copy(raw[24:40], event.DestAddr[:])

	binary.LittleEndian.PutUint16(
		raw[40:42], event.TCPSourcePort,
	)
	binary.LittleEndian.PutUint16(
		raw[42:44], event.TCPDestPort,
	)
	binary.LittleEndian.PutUint16(
		raw[44:46], event.UDPSourcePort,
	)
	binary.LittleEndian.PutUint16(
		raw[46:48], event.UDPDestPort,
	)
	binary.LittleEndian.PutUint16(
		raw[48:50], event.Protocol,
	)
	binary.LittleEndian.PutUint16(
		raw[50:52], event.PacketLength,
	)
	binary.LittleEndian.PutUint32(
		raw[52:56], event.IfIndex,
	)
	binary.LittleEndian.PutUint16(
		raw[56:58], event.VLANID,
	)

	raw[58] = event.VLANTagCount
	raw[59] = event.AddressFamily
	raw[60] = event.EventType
	raw[61] = event.ProtocolKind
	raw[62] = event.Valid
	raw[63] = event.Reserved

	return raw
}

func testAddress(address string) [16]byte {
	var result [16]byte

	ip := net.ParseIP(address)

	if ip == nil {
		panic("invalid test IP address: " + address)
	}

	if ipv4 := ip.To4(); ipv4 != nil {
		copy(result[:], ipv4)
	} else {
		copy(result[:], ip.To16())
	}

	return result
}

func baseIPv4Event() Event {
	return Event{
		TimestampNS:   1_000_000_000,
		SourceAddr:    testAddress("192.0.2.10"),
		DestAddr:      testAddress("198.51.100.20"),
		Protocol:      6,
		PacketLength:  40,
		IfIndex:       1,
		AddressFamily: AddressFamilyIPv4,
		EventType:     EventTypeIP,
		ProtocolKind:  ProtocolKindIP,
		Valid:         ValidAddress | ValidProtocol,
	}
}

func TestDecodeValidEvents(t *testing.T) {
	tests := []struct {
		name  string
		event Event
	}{
		{
			name: "IPv4 UDP",
			event: func() Event {
				e := baseIPv4Event()

				e.Protocol = 17
				e.PacketLength = 28
				e.UDPSourcePort = 12345
				e.UDPDestPort = 53
				e.Valid |= ValidUDP

				return e
			}(),
		},
		{
			name: "IPv4 ICMP",
			event: func() Event {
				e := baseIPv4Event()

				e.Protocol = 1
				e.PacketLength = 28

				return e
			}(),
		},
		{
			name: "TCP source port zero",
			event: func() Event {
				e := baseIPv4Event()

				e.TCPSourcePort = 0
				e.TCPDestPort = 443
				e.Valid |= ValidTCP

				return e
			}(),
		},
		{
			name: "Standalone IPv6 TCP",
			event: Event{
				TimestampNS:   1_000_000_000,
				Protocol:      6,
				PacketLength:  60,
				IfIndex:       1,
				VLANID:        300,
				VLANTagCount:  1,
				AddressFamily: AddressFamilyIPv6,
				EventType:     EventTypeIP,
				ProtocolKind:  ProtocolKindIP,
				Valid:         ValidProtocol,
			},
		},
		{
			name: "GRE inner IPv6 UDP",
			event: Event{
				TimestampNS:   1_000_000_000,
				SourceAddr:    testAddress("2001:db8:1::100"),
				DestAddr:      testAddress("2001:db8:2::200"),
				UDPSourcePort: 5353,
				UDPDestPort:   53,
				Protocol:      17,
				PacketLength:  48,
				IfIndex:       1,
				VLANID:        401,
				VLANTagCount:  1,
				AddressFamily: AddressFamilyIPv6,
				EventType:     EventTypeIP,
				ProtocolKind:  ProtocolKindIP,
				Valid: ValidAddress |
					ValidProtocol |
					ValidUDP,
			},
		},
		{
			name: "IPv6 no next header",
			event: Event{
				TimestampNS:   1_000_000_000,
				Protocol:      59,
				PacketLength:  40,
				IfIndex:       1,
				VLANID:        709,
				VLANTagCount:  1,
				AddressFamily: AddressFamilyIPv6,
				EventType:     EventTypeIP,
				ProtocolKind:  ProtocolKindIP,
				Valid:         ValidProtocol,
			},
		},
		{
			name: "VLAN ARP",
			event: Event{
				TimestampNS:  1_000_000_000,
				PacketLength: 28,
				IfIndex:      1,
				VLANID:       200,
				VLANTagCount: 1,
				EventType:    EventTypeARP,
			},
		},
		{
			name: "Untagged ARP",
			event: Event{
				TimestampNS:  1_000_000_000,
				PacketLength: 28,
				IfIndex:      1,
				EventType:    EventTypeARP,
			},
		},
		{
			name: "GRE unknown inner EtherType",
			event: Event{
				TimestampNS:  1_000_000_000,
				Protocol:     0x88B5,
				IfIndex:      1,
				VLANID:       400,
				VLANTagCount: 1,
				EventType:    EventTypeOther,
				ProtocolKind: ProtocolKindEtherType,
				Valid:        ValidProtocol,
			},
		},
		{
			name: "VLAN ID zero",
			event: func() Event {
				e := baseIPv4Event()

				e.VLANID = 0
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "Untagged IPv4",
			event: func() Event {
				e := baseIPv4Event()

				e.VLANID = 0
				e.VLANTagCount = 0

				return e
			}(),
		},
		{
			name: "QinQ IPv4",
			event: func() Event {
				e := baseIPv4Event()

				e.VLANID = 200
				e.VLANTagCount = 2

				return e
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := encodeTestEvent(tt.event)

			got, err := Decode(raw)
			if err != nil {
				t.Fatalf("Decode failed: %v", err)
			}

			if got != tt.event {
				t.Errorf(
					"decoded event mismatch\n got: %+v\nwant: %+v",
					got,
					tt.event,
				)
			}
		})
	}
}

func TestDecodeInvalidMetadata(t *testing.T) {
	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{
			name: "Unknown validity flag",
			mutate: func(raw []byte) {
				raw[62] |= 0x80
			},
		},
		{
			name: "Excessive VLAN tag count",
			mutate: func(raw []byte) {
				raw[58] = 3
			},
		},
		{
			name: "Invalid VLAN ID",
			mutate: func(raw []byte) {
				binary.LittleEndian.PutUint16(
					raw[56:58], 4096,
				)
			},
		},
		{
			name: "VLAN ID without tag",
			mutate: func(raw []byte) {
				raw[58] = 0
			},
		},
		{
			name: "Unknown address family",
			mutate: func(raw []byte) {
				raw[59] = 5
			},
		},
		{
			name: "Valid address without family",
			mutate: func(raw []byte) {
				raw[59] = AddressFamilyNone
			},
		},
		{
			name: "Unknown event type",
			mutate: func(raw []byte) {
				raw[60] = 255
			},
		},
		{
			name: "Unknown protocol kind",
			mutate: func(raw []byte) {
				raw[61] = 255
			},
		},
		{
			name: "Valid protocol without kind",
			mutate: func(raw []byte) {
				raw[61] = ProtocolKindNone
			},
		},
		{
			name: "IP protocol exceeds 255",
			mutate: func(raw []byte) {
				binary.LittleEndian.PutUint16(
					raw[48:50], 256,
				)
			},
		},
		{
			name: "TCP and UDP flags both set",
			mutate: func(raw []byte) {
				raw[62] |= ValidUDP
			},
		},
		{
			name: "TCP without valid address",
			mutate: func(raw []byte) {
				raw[62] &^= ValidAddress
			},
		},
		{
			name: "TCP without valid protocol",
			mutate: func(raw []byte) {
				raw[62] &^= ValidProtocol
			},
		},
		{
			name: "TCP with incorrect protocol",
			mutate: func(raw []byte) {
				binary.LittleEndian.PutUint16(
					raw[48:50], 17,
				)
			},
		},
		{
			name: "UDP with incorrect protocol",
			mutate: func(raw []byte) {
				raw[62] &^= ValidTCP
				raw[62] |= ValidUDP
			},
		},
		{
			name: "TCP with EtherType protocol kind",
			mutate: func(raw []byte) {
				raw[61] = ProtocolKindEtherType
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw := makeTCPEvent()

			tt.mutate(raw)

			_, err := Decode(raw)

			if !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf(
					"expected ErrInvalidEvent, got %v",
					err,
				)
			}
		})
	}
}

func TestMetadataAvailability(t *testing.T) {
	for flags := 0; flags < 16; flags++ {
		event := Event{
			Valid: uint8(flags),
		}

		if event.HasAddress() != (flags&1 != 0) {
			t.Errorf(
				"flags 0x%02x: incorrect address availability",
				flags,
			)
		}

		if event.HasProtocol() != (flags&2 != 0) {
			t.Errorf(
				"flags 0x%02x: incorrect protocol availability",
				flags,
			)
		}

		if event.HasTCP() != (flags&4 != 0) {
			t.Errorf(
				"flags 0x%02x: incorrect TCP availability",
				flags,
			)
		}

		if event.HasUDP() != (flags&8 != 0) {
			t.Errorf(
				"flags 0x%02x: incorrect UDP availability",
				flags,
			)
		}
	}
}

func TestVLANAvailability(t *testing.T) {
	tests := []struct {
		name  string
		event Event
		want  bool
	}{
		{
			name:  "Untagged",
			event: Event{},
			want:  false,
		},
		{
			name: "Priority tagged VLAN zero",
			event: Event{
				VLANID:       0,
				VLANTagCount: 1,
			},
			want: true,
		},
		{
			name: "Single VLAN",
			event: Event{
				VLANID:       123,
				VLANTagCount: 1,
			},
			want: true,
		},
		{
			name: "Double VLAN",
			event: Event{
				VLANID:       200,
				VLANTagCount: 2,
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.event.HasVLAN(); got != tt.want {
				t.Errorf(
					"HasVLAN() = %t, want %t",
					got,
					tt.want,
				)
			}
		})
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(makeTCPEvent())
	f.Add([]byte{})
	f.Add(make([]byte, 32))
	f.Add(make([]byte, 64))
	f.Add(make([]byte, 65))

	f.Fuzz(func(t *testing.T, raw []byte) {
		event, err := Decode(raw)

		if len(raw) != EventSize {
			if !errors.Is(err, ErrInvalidEventSize) {
				t.Fatalf(
					"unexpected error for size %d: %v",
					len(raw),
					err,
				)
			}

			return
		}

		if err != nil {
			if !errors.Is(err, ErrInvalidEvent) {
				t.Fatalf("unexpected error: %v", err)
			}

			return
		}

		encoded := encodeTestEvent(event)

		if len(encoded) != len(raw) {
			t.Fatal("round-trip size mismatch")
		}

		for i := range raw {
			if encoded[i] != raw[i] {
				t.Fatalf(
					"round-trip mismatch at byte %d",
					i,
				)
			}
		}
	})
}

var benchmarkEvent Event

func BenchmarkDecodeIPv4TCP(b *testing.B) {
	raw := makeTCPEvent()

	b.ReportAllocs()
	b.SetBytes(EventSize)
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		event, err := Decode(raw)
		if err != nil {
			b.Fatal(err)
		}

		benchmarkEvent = event
	}
}

func BenchmarkDecodeGREIPv6UDP(b *testing.B) {
	raw := encodeTestEvent(Event{
		TimestampNS:   1_000_000_000,
		SourceAddr:    testAddress("2001:db8:10::1"),
		DestAddr:      testAddress("2001:db8:20::2"),
		UDPSourcePort: 12345,
		UDPDestPort:   53,
		Protocol:      17,
		PacketLength:  96,
		IfIndex:       1,
		VLANID:        600,
		VLANTagCount:  1,
		AddressFamily: AddressFamilyIPv6,
		EventType:     EventTypeIP,
		ProtocolKind:  ProtocolKindIP,
		Valid: ValidAddress |
			ValidProtocol |
			ValidUDP,
	})

	b.ReportAllocs()
	b.SetBytes(EventSize)
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		event, err := Decode(raw)
		if err != nil {
			b.Fatal(err)
		}

		benchmarkEvent = event
	}
}
