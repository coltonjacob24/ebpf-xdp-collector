package packet

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNormalizeCFixtures(t *testing.T) {
	tests := []struct {
		name string
		want Metadata
	}{
		{
			name: "ipv4_tcp",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "6",
				FilterName:    "123",
				TCPSourcePort: "54321",
				TCPDestPort:   "443",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "ipv4_udp",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "17",
				FilterName:    "na",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "12345",
				UDPDestPort:   "53",
			},
		},
		{
			name: "ipv4_icmp",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "1",
				FilterName:    "101",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "arp",
			want: Metadata{
				SourceIP:      "na",
				DestIP:        "na",
				Protocol:      "na",
				FilterName:    "200",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "ipv6_tcp",
			want: Metadata{
				SourceIP:      "na",
				DestIP:        "na",
				Protocol:      "6",
				FilterName:    "300",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "gre_ipv4_tcp",
			want: Metadata{
				SourceIP:      "192.0.2.100",
				DestIP:        "198.51.100.200",
				Protocol:      "6",
				FilterName:    "400",
				TCPSourcePort: "54321",
				TCPDestPort:   "8443",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "gre_ipv6_udp",
			want: Metadata{
				SourceIP:      "2001:db8:10::1",
				DestIP:        "2001:db8:20::2",
				Protocol:      "17",
				FilterName:    "600",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "12345",
				UDPDestPort:   "53",
			},
		},
		{
			name: "gre_unknown_ethertype",
			want: Metadata{
				SourceIP:      "na",
				DestIP:        "na",
				Protocol:      "34997",
				FilterName:    "401",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "vlan_zero",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "17",
				FilterName:    "0",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "1234",
				UDPDestPort:   "53",
			},
		},
		{
			name: "tcp_port_zero",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "6",
				FilterName:    "na",
				TCPSourcePort: "0",
				TCPDestPort:   "443",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "ipv4_fragment",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "6",
				FilterName:    "500",
				TCPSourcePort: "na",
				TCPDestPort:   "na",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
		{
			name: "qinq_tcp",
			want: Metadata{
				SourceIP:      "192.0.2.10",
				DestIP:        "198.51.100.20",
				Protocol:      "6",
				FilterName:    "200",
				TCPSourcePort: "12345",
				TCPDestPort:   "443",
				UDPSourcePort: "na",
				UDPDestPort:   "na",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := os.ReadFile(
				filepath.Join(
					"testdata",
					tt.name+".bin",
				),
			)

			if err != nil {
				t.Fatalf("Read fixture: %v", err)
			}

			event, err := Decode(raw)
			if err != nil {
				t.Fatalf("Decode fixture: %v", err)
			}

			got := Normalize(event)

			if got != tt.want {
				t.Fatalf(
					"Metadata mismatch\n"+
						" got: %+v\n"+
						"want: %+v",
					got,
					tt.want,
				)
			}

			t.Logf("%+v", got)
		})
	}
}

func TestNormalizeUnavailableMetadata(t *testing.T) {
	event := Event{
		SourceAddr:    testAddress("192.0.2.10"),
		DestAddr:      testAddress("198.51.100.20"),
		AddressFamily: AddressFamilyIPv4,
		Protocol:      6,
		TCPSourcePort: 54321,
		TCPDestPort:   443,
		UDPSourcePort: 12345,
		UDPDestPort:   53,
		Valid:         0,
	}

	want := Metadata{
		SourceIP:      "na",
		DestIP:        "na",
		Protocol:      "na",
		FilterName:    "na",
		TCPSourcePort: "na",
		TCPDestPort:   "na",
		UDPSourcePort: "na",
		UDPDestPort:   "na",
	}

	if got := Normalize(event); got != want {
		t.Fatalf(
			"Unavailable metadata leaked\n"+
				" got: %+v\n"+
				"want: %+v",
			got,
			want,
		)
	}
}

func TestNormalizeProtocolZero(t *testing.T) {
	event := Event{
		Protocol:      0,
		AddressFamily: AddressFamilyIPv4,
		EventType:     EventTypeIP,
		ProtocolKind:  ProtocolKindIP,
		Valid:         ValidProtocol,
	}

	got := Normalize(event)

	if got.Protocol != "0" {
		t.Errorf(
			"Protocol = %q, want 0",
			got.Protocol,
		)
	}

	event.Valid = 0
	got = Normalize(event)

	if got.Protocol != "na" {
		t.Errorf(
			"Protocol = %q, want na",
			got.Protocol,
		)
	}
}

func TestNormalizeUDPPortZero(t *testing.T) {
	event := baseIPv4Event()

	event.Protocol = 17
	event.UDPSourcePort = 0
	event.UDPDestPort = 0
	event.Valid |= ValidUDP

	got := Normalize(event)

	if got.UDPSourcePort != "0" ||
		got.UDPDestPort != "0" {
		t.Errorf(
			"Valid zero ports lost: %+v",
			got,
		)
	}
}

func TestNormalizeMaximumValues(t *testing.T) {
	event := baseIPv4Event()

	event.TCPSourcePort = 65535
	event.TCPDestPort = 65535
	event.VLANID = 4094
	event.VLANTagCount = 1
	event.Valid |= ValidTCP

	got := Normalize(event)

	if got.TCPSourcePort != "65535" ||
		got.TCPDestPort != "65535" ||
		got.FilterName != "4094" {
		t.Errorf(
			"Maximum values incorrect: %+v",
			got,
		)
	}
}

func TestNormalizeZeroIPv4Address(t *testing.T) {
	event := baseIPv4Event()

	event.SourceAddr = [16]byte{}
	event.DestAddr = [16]byte{}

	got := Normalize(event)

	if got.SourceIP != "0.0.0.0" ||
		got.DestIP != "0.0.0.0" {
		t.Errorf(
			"Valid zero addresses lost: %+v",
			got,
		)
	}
}

func TestNormalizeZeroIPv6Address(t *testing.T) {
	event := Event{
		AddressFamily: AddressFamilyIPv6,
		EventType:     EventTypeIP,
		ProtocolKind:  ProtocolKindIP,
		Protocol:      59,
		Valid:         ValidAddress | ValidProtocol,
	}

	got := Normalize(event)

	if got.SourceIP != "::" ||
		got.DestIP != "::" {
		t.Errorf(
			"Valid IPv6 zero addresses lost: %+v",
			got,
		)
	}
}

func TestNormalizeUntaggedARP(t *testing.T) {
	event := Event{
		EventType: EventTypeARP,
	}

	got := Normalize(event)

	if got.FilterName != "na" ||
		got.Protocol != "na" ||
		got.SourceIP != "na" ||
		got.DestIP != "na" {
		t.Errorf(
			"Unexpected ARP metadata: %+v",
			got,
		)
	}
}

func TestFormatAddressUnknownFamily(t *testing.T) {
	got := formatAddress([16]byte{}, 255)

	if got != "na" {
		t.Errorf(
			"Unknown family returned %q",
			got,
		)
	}
}

func TestFormatAddressIPv4MappedIPv6(t *testing.T) {
	address := [16]byte{
		10: 0xff,
		11: 0xff,
		12: 192,
		13: 0,
		14: 2,
		15: 10,
	}

	got := formatAddress(
		address,
		AddressFamilyIPv6,
	)

	if got != "::ffff:192.0.2.10" {
		t.Errorf(
			"Unexpected mapped IPv6 address: %q",
			got,
		)
	}
}

var benchmarkMetadata Metadata

func loadBenchmarkFixture(
	b *testing.B,
	name string,
) []byte {
	b.Helper()

	raw, err := os.ReadFile(
		filepath.Join("testdata", name+".bin"),
	)

	if err != nil {
		b.Fatal(err)
	}

	return raw
}

func benchmarkNormalizeFixture(
	b *testing.B,
	name string,
) {
	b.Helper()

	raw := loadBenchmarkFixture(b, name)

	event, err := Decode(raw)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		benchmarkMetadata = Normalize(event)
	}
}

func BenchmarkNormalizeIPv4TCP(b *testing.B) {
	benchmarkNormalizeFixture(b, "ipv4_tcp")
}

func BenchmarkNormalizeIPv4UDP(b *testing.B) {
	benchmarkNormalizeFixture(b, "ipv4_udp")
}

func BenchmarkNormalizeARP(b *testing.B) {
	benchmarkNormalizeFixture(b, "arp")
}

func BenchmarkNormalizeIPv6(b *testing.B) {
	benchmarkNormalizeFixture(b, "ipv6_tcp")
}

func BenchmarkNormalizeGREIPv6UDP(b *testing.B) {
	benchmarkNormalizeFixture(b, "gre_ipv6_udp")
}

func benchmarkDecodeNormalizeFixture(
	b *testing.B,
	name string,
) {
	b.Helper()

	raw := loadBenchmarkFixture(b, name)

	b.ReportAllocs()
	b.SetBytes(EventSize)
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		event, err := Decode(raw)
		if err != nil {
			b.Fatal(err)
		}

		benchmarkMetadata = Normalize(event)
	}
}

func BenchmarkDecodeNormalizeIPv4TCP(
	b *testing.B,
) {
	benchmarkDecodeNormalizeFixture(
		b,
		"ipv4_tcp",
	)
}

func BenchmarkDecodeNormalizeGREIPv6UDP(
	b *testing.B,
) {
	benchmarkDecodeNormalizeFixture(
		b,
		"gre_ipv6_udp",
	)
}
