package packet

import (
	"os"
	"path/filepath"
	"testing"
)

const fixtureTimestamp uint64 = 1234567890123456789

func abiBaseEvent() Event {
	return Event{
		TimestampNS: fixtureTimestamp,
		IfIndex:     4242,
	}
}

func abiIPv4Event(protocol, length uint16) Event {
	event := abiBaseEvent()

	event.SourceAddr = testAddress("192.0.2.10")
	event.DestAddr = testAddress("198.51.100.20")

	event.Protocol = protocol
	event.PacketLength = length
	event.AddressFamily = AddressFamilyIPv4
	event.EventType = EventTypeIP
	event.ProtocolKind = ProtocolKindIP
	event.Valid = ValidAddress | ValidProtocol

	return event
}

func TestCGeneratedABIFixtures(t *testing.T) {
	tests := []struct {
		name string
		want Event
	}{
		{
			name: "ipv4_tcp",
			want: func() Event {
				e := abiIPv4Event(6, 40)

				e.TCPSourcePort = 54321
				e.TCPDestPort = 443
				e.VLANID = 123
				e.VLANTagCount = 1
				e.Valid |= ValidTCP

				return e
			}(),
		},
		{
			name: "ipv4_udp",
			want: func() Event {
				e := abiIPv4Event(17, 28)

				e.UDPSourcePort = 12345
				e.UDPDestPort = 53
				e.Valid |= ValidUDP

				return e
			}(),
		},
		{
			name: "ipv4_icmp",
			want: func() Event {
				e := abiIPv4Event(1, 28)

				e.VLANID = 101
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "arp",
			want: func() Event {
				e := abiBaseEvent()

				e.EventType = EventTypeARP
				e.PacketLength = 28
				e.VLANID = 200
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "ipv6_tcp",
			want: func() Event {
				e := abiBaseEvent()

				e.Protocol = 6
				e.PacketLength = 60
				e.AddressFamily = AddressFamilyIPv6
				e.EventType = EventTypeIP
				e.ProtocolKind = ProtocolKindIP
				e.Valid = ValidProtocol
				e.VLANID = 300
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "gre_ipv4_tcp",
			want: func() Event {
				e := abiIPv4Event(6, 40)

				e.SourceAddr = testAddress("192.0.2.100")
				e.DestAddr = testAddress("198.51.100.200")
				e.TCPSourcePort = 54321
				e.TCPDestPort = 8443
				e.VLANID = 400
				e.VLANTagCount = 1
				e.Valid |= ValidTCP

				return e
			}(),
		},
		{
			name: "gre_ipv6_udp",
			want: func() Event {
				e := abiBaseEvent()

				e.SourceAddr = testAddress("2001:db8:10::1")
				e.DestAddr = testAddress("2001:db8:20::2")
				e.UDPSourcePort = 12345
				e.UDPDestPort = 53
				e.Protocol = 17
				e.PacketLength = 96
				e.AddressFamily = AddressFamilyIPv6
				e.EventType = EventTypeIP
				e.ProtocolKind = ProtocolKindIP
				e.Valid = ValidAddress |
					ValidProtocol |
					ValidUDP

				e.VLANID = 600
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "gre_unknown_ethertype",
			want: func() Event {
				e := abiBaseEvent()

				e.Protocol = 0x88B5
				e.EventType = EventTypeOther
				e.ProtocolKind = ProtocolKindEtherType
				e.Valid = ValidProtocol
				e.VLANID = 401
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "vlan_zero",
			want: func() Event {
				e := abiIPv4Event(17, 28)

				e.UDPSourcePort = 1234
				e.UDPDestPort = 53
				e.Valid |= ValidUDP
				e.VLANID = 0
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "tcp_port_zero",
			want: func() Event {
				e := abiIPv4Event(6, 40)

				e.TCPSourcePort = 0
				e.TCPDestPort = 443
				e.Valid |= ValidTCP

				return e
			}(),
		},
		{
			name: "ipv4_fragment",
			want: func() Event {
				e := abiIPv4Event(6, 44)

				e.VLANID = 500
				e.VLANTagCount = 1

				return e
			}(),
		},
		{
			name: "qinq_tcp",
			want: func() Event {
				e := abiIPv4Event(6, 40)

				e.TCPSourcePort = 12345
				e.TCPDestPort = 443
				e.Valid |= ValidTCP
				e.VLANID = 200
				e.VLANTagCount = 2

				return e
			}(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(
				"testdata",
				tt.name+".bin",
			)

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf(
					"read C fixture %s: %v",
					path,
					err,
				)
			}

			if len(raw) != EventSize {
				t.Fatalf(
					"fixture size = %d, want %d",
					len(raw),
					EventSize,
				)
			}

			got, err := Decode(raw)
			if err != nil {
				t.Fatalf("Decode failed: %v", err)
			}

			if got != tt.want {
				t.Fatalf(
					"C-to-Go ABI mismatch\n"+
						" got: %+v\n"+
						"want: %+v",
					got,
					tt.want,
				)
			}

			t.Logf(
				"ABI v%d: %d bytes, "+
					"protocol=%d, valid=0x%02x, "+
					"VLAN=%d, tags=%d",
				EventABIVersion,
				len(raw),
				got.Protocol,
				got.Valid,
				got.VLANID,
				got.VLANTagCount,
			)
		})
	}
}
