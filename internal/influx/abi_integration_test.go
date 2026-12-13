package influx

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/clock"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/packet"
)

func TestABIFixtureLineProtocol(t *testing.T) {
	const kernelTimestamp int64 = 1234567890123456789
	const epochTimestamp int64 = 1797000000000000123

	converter, err := clock.NewConverter(
		kernelTimestamp,
		epochTimestamp,
		0,
	)
	if err != nil {
		t.Fatalf("create clock converter: %v", err)
	}

	tests := []struct {
		name   string
		values [8]string
	}{
		{
			name: "ipv4_tcp",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "123",
				"54321", "443", "na", "na",
			},
		},
		{
			name: "ipv4_udp",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"17", "na",
				"na", "na", "12345", "53",
			},
		},
		{
			name: "ipv4_icmp",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"1", "101",
				"na", "na", "na", "na",
			},
		},
		{
			name: "arp",
			values: [8]string{
				"na", "na", "na", "200",
				"na", "na", "na", "na",
			},
		},
		{
			name: "ipv6_tcp",
			values: [8]string{
				"na", "na", "6", "300",
				"na", "na", "na", "na",
			},
		},
		{
			name: "gre_ipv4_tcp",
			values: [8]string{
				"192.0.2.100", "198.51.100.200",
				"6", "400",
				"54321", "8443", "na", "na",
			},
		},
		{
			name: "gre_ipv6_udp",
			values: [8]string{
				"2001:db8:10::1", "2001:db8:20::2",
				"17", "600",
				"na", "na", "12345", "53",
			},
		},
		{
			name: "gre_unknown_ethertype",
			values: [8]string{
				"na", "na", "34997", "401",
				"na", "na", "na", "na",
			},
		},
		{
			name: "vlan_zero",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"17", "0",
				"na", "na", "1234", "53",
			},
		},
		{
			name: "tcp_port_zero",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "na",
				"0", "443", "na", "na",
			},
		},
		{
			name: "ipv4_fragment",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "500",
				"na", "na", "na", "na",
			},
		},
		{
			name: "qinq_tcp",
			values: [8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "200",
				"12345", "443", "na", "na",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fixturePath := filepath.Join(
				"..",
				"packet",
				"testdata",
				tt.name+".bin",
			)

			raw, err := os.ReadFile(fixturePath)
			if err != nil {
				t.Fatalf("read ABI fixture: %v", err)
			}

			if len(raw) != packet.EventSize {
				t.Fatalf(
					"fixture size: got %d, want %d",
					len(raw),
					packet.EventSize,
				)
			}

			event, err := packet.Decode(raw)
			if err != nil {
				t.Fatalf("decode ABI fixture: %v", err)
			}

			metadata := packet.Normalize(event)

			timestamp, epochTime, err :=
				converter.Convert(event.TimestampNS)

			if err != nil {
				t.Fatalf("convert timestamp: %v", err)
			}

			if epochTime != epochTimestamp {
				t.Fatalf(
					"epoch timestamp: got %d, want %d",
					epochTime,
					epochTimestamp,
				)
			}

			packetEvent := PacketEvent{
				Timestamp: timestamp,
				EpochTime: epochTime,

				SourceIP: metadata.SourceIP,
				DestIP:   metadata.DestIP,
				Protocol: metadata.Protocol,
				VLANID:   metadata.FilterName,

				TCPSourcePort: metadata.TCPSourcePort,
				TCPDestPort:   metadata.TCPDestPort,
				UDPSourcePort: metadata.UDPSourcePort,
				UDPDestPort:   metadata.UDPDestPort,
			}

			point := newPacketPoint(packetEvent)

			encoded, err := point.MarshalBinary(
				influxdb3.Nanosecond,
			)
			if err != nil {
				t.Fatalf("serialize ABI fixture: %v", err)
			}

			line := strings.TrimSpace(string(encoded))
			parts := strings.Fields(line)

			if len(parts) != 3 {
				t.Fatalf("invalid line protocol: %q", line)
			}

			tags := strings.Split(parts[0], ",")

			if tags[0] != "network1" {
				t.Fatalf(
					"measurement: got %q, want network1",
					tags[0],
				)
			}

			expectedTags := map[string]string{
				"ip_src":     tt.values[0],
				"ip_dst":     tt.values[1],
				"proto":      tt.values[2],
				"FilterName": tt.values[3],
			}

			assertLineProtocolPairs(
				t,
				tags[1:],
				expectedTags,
			)

			expectedTimestamp := strconv.FormatInt(
				epochTimestamp, 10,
			)

			expectedFields := map[string]string{
				"tcp_srcport": strconv.Quote(tt.values[4]),
				"tcp_dstport": strconv.Quote(tt.values[5]),
				"udp_srcport": strconv.Quote(tt.values[6]),
				"udp_dstport": strconv.Quote(tt.values[7]),
				"epoch_time":  expectedTimestamp + "i",
			}

			assertLineProtocolPairs(
				t,
				strings.Split(parts[1], ","),
				expectedFields,
			)

			if parts[2] != expectedTimestamp {
				t.Fatalf(
					"point timestamp: got %q, want %q",
					parts[2],
					expectedTimestamp,
				)
			}

			t.Logf("Fixture: %s", fixturePath)
			t.Logf("Line protocol: %s", line)
		})
	}
}
