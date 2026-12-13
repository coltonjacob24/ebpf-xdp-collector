package influx

import (
	"strconv"
	"strings"
	"testing"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"
)

const testEpochTime int64 = 1797000000000000123

func testPacketEvent() PacketEvent {
	return PacketEvent{
		Timestamp: time.Unix(0, testEpochTime).UTC(),
		EpochTime: testEpochTime,

		SourceIP: "192.0.2.10",
		DestIP:   "198.51.100.20",
		Protocol: "6",
		VLANID:   "123",

		TCPSourcePort: "54321",
		TCPDestPort:   "443",
		UDPSourcePort: "na",
		UDPDestPort:   "na",
	}
}

func TestNewPacketPointMeasurement(t *testing.T) {
	point := newPacketPoint(testPacketEvent())

	if got := point.GetMeasurement(); got != "network1" {
		t.Fatalf(
			"measurement: got %q, want %q",
			got,
			"network1",
		)
	}
}

func TestNewPacketPointTags(t *testing.T) {
	point := newPacketPoint(testPacketEvent())

	expected := map[string]string{
		"ip_src":     "192.0.2.10",
		"ip_dst":     "198.51.100.20",
		"proto":      "6",
		"FilterName": "123",
	}

	if got := len(point.GetTagNames()); got != len(expected) {
		t.Fatalf(
			"tag count: got %d, want %d",
			got,
			len(expected),
		)
	}

	for name, want := range expected {
		got, exists := point.GetTag(name)

		if !exists {
			t.Errorf("missing tag %q", name)
			continue
		}

		if got != want {
			t.Errorf(
				"tag %q: got %q, want %q",
				name,
				got,
				want,
			)
		}
	}
}

func TestNewPacketPointFields(t *testing.T) {
	point := newPacketPoint(testPacketEvent())

	expected := map[string]string{
		"tcp_srcport": "54321",
		"tcp_dstport": "443",
		"udp_srcport": "na",
		"udp_dstport": "na",
	}

	if got := len(point.GetFieldNames()); got != 5 {
		t.Fatalf("field count: got %d, want 5", got)
	}

	for name, want := range expected {
		got := point.GetStringField(name)

		if got == nil {
			t.Errorf(
				"field %q missing or not a string",
				name,
			)
			continue
		}

		if *got != want {
			t.Errorf(
				"field %q: got %q, want %q",
				name,
				*got,
				want,
			)
		}
	}

	epoch := point.GetIntegerField("epoch_time")

	if epoch == nil {
		t.Fatal(
			"epoch_time missing or not a signed integer",
		)
	}

	if *epoch != testEpochTime {
		t.Fatalf(
			"epoch_time: got %d, want %d",
			*epoch,
			testEpochTime,
		)
	}
}

func TestNewPacketPointLineProtocol(t *testing.T) {
	point := newPacketPoint(testPacketEvent())

	encoded, err := point.MarshalBinary(
		influxdb3.Nanosecond,
	)
	if err != nil {
		t.Fatalf("serialize point: %v", err)
	}

	line := strings.TrimSpace(string(encoded))

	t.Logf("Serialized line protocol:\n%s", line)

	parts := strings.Fields(line)

	if len(parts) != 3 {
		t.Fatalf(
			"expected 3 line protocol sections, got %d",
			len(parts),
		)
	}

	// Measurement and tags.
	tags := strings.Split(parts[0], ",")

	if tags[0] != "network1" {
		t.Fatalf(
			"measurement: got %q, want network1",
			tags[0],
		)
	}

	expectedTags := map[string]string{
		"ip_src":     "192.0.2.10",
		"ip_dst":     "198.51.100.20",
		"proto":      "6",
		"FilterName": "123",
	}

	assertLineProtocolPairs(
		t,
		tags[1:],
		expectedTags,
	)

	// Fields, including exact serialized types.
	expectedFields := map[string]string{
		"tcp_srcport": `"54321"`,
		"tcp_dstport": `"443"`,
		"udp_srcport": `"na"`,
		"udp_dstport": `"na"`,
		"epoch_time": strconv.FormatInt(
			testEpochTime, 10,
		) + "i",
	}

	assertLineProtocolPairs(
		t,
		strings.Split(parts[1], ","),
		expectedFields,
	)

	// Point timestamp.
	expectedTimestamp := strconv.FormatInt(
		testEpochTime, 10,
	)

	if parts[2] != expectedTimestamp {
		t.Fatalf(
			"point timestamp: got %q, want %q",
			parts[2],
			expectedTimestamp,
		)
	}

	if len(parts[2]) != 19 {
		t.Fatalf(
			"expected 19-digit timestamp, got %q",
			parts[2],
		)
	}
}

func assertLineProtocolPairs(
	t *testing.T,
	pairs []string,
	expected map[string]string,
) {
	t.Helper()

	actual := make(map[string]string, len(pairs))

	for _, pair := range pairs {
		key, value, ok := strings.Cut(pair, "=")

		if !ok || key == "" {
			t.Fatalf("invalid key/value pair: %q", pair)
		}

		if _, exists := actual[key]; exists {
			t.Fatalf("duplicate key: %q", key)
		}

		actual[key] = value
	}

	if len(actual) != len(expected) {
		t.Fatalf(
			"key count: got %d, want %d",
			len(actual),
			len(expected),
		)
	}

	for key, want := range expected {
		got, exists := actual[key]

		if !exists {
			t.Errorf("missing key %q", key)
			continue
		}

		if got != want {
			t.Errorf(
				"key %q: got %q, want %q",
				key,
				got,
				want,
			)
		}
	}
}

func TestNewPacketPointTimestampEquality(t *testing.T) {
	event := testPacketEvent()
	point := newPacketPoint(event)

	encoded, err := point.MarshalBinary(
		influxdb3.Nanosecond,
	)
	if err != nil {
		t.Fatalf("serialize point: %v", err)
	}

	parts := strings.Fields(string(encoded))

	if len(parts) != 3 {
		t.Fatalf("invalid line protocol: %q", encoded)
	}

	pointTimestamp, err := strconv.ParseInt(
		parts[2], 10, 64,
	)
	if err != nil {
		t.Fatalf("parse point timestamp: %v", err)
	}

	var epochTime int64
	found := false

	for _, field := range strings.Split(parts[1], ",") {
		name, value, ok := strings.Cut(field, "=")

		if !ok || name != "epoch_time" {
			continue
		}

		if !strings.HasSuffix(value, "i") {
			t.Fatalf(
				"epoch_time is not a signed integer: %q",
				value,
			)
		}

		epochTime, err = strconv.ParseInt(
			strings.TrimSuffix(value, "i"),
			10,
			64,
		)
		if err != nil {
			t.Fatalf("parse epoch_time: %v", err)
		}

		found = true
		break
	}

	if !found {
		t.Fatal("serialized epoch_time field not found")
	}

	if pointTimestamp != epochTime {
		t.Fatalf(
			"timestamp mismatch: point=%d epoch_time=%d",
			pointTimestamp,
			epochTime,
		)
	}

	if pointTimestamp != event.EpochTime {
		t.Fatalf(
			"timestamp changed: got %d, want %d",
			pointTimestamp,
			event.EpochTime,
		)
	}

	t.Logf("Point timestamp: %d", pointTimestamp)
	t.Logf("epoch_time:      %d", epochTime)
	t.Logf("Difference:      %d ns", pointTimestamp-epochTime)
}

func TestNewPacketPointMetadataVariants(t *testing.T) {
	tests := []struct {
		name   string
		values [8]string
	}{
		{
			name: "IPv4 TCP",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"6",
				"123",
				"54321",
				"443",
				"na",
				"na",
			},
		},
		{
			name: "IPv4 UDP",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"17",
				"na",
				"na",
				"na",
				"12345",
				"53",
			},
		},
		{
			name: "IPv4 ICMP",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"1",
				"101",
				"na",
				"na",
				"na",
				"na",
			},
		},
		{
			name: "Tagged ARP",
			values: [8]string{
				"na", "na", "na", "200",
				"na", "na", "na", "na",
			},
		},
		{
			name: "Untagged ARP",
			values: [8]string{
				"na", "na", "na", "na",
				"na", "na", "na", "na",
			},
		},
		{
			name: "Standalone IPv6",
			values: [8]string{
				"na", "na", "6", "300",
				"na", "na", "na", "na",
			},
		},
		{
			name: "GRE inner IPv4 TCP",
			values: [8]string{
				"192.0.2.100",
				"198.51.100.200",
				"6",
				"400",
				"54321",
				"8443",
				"na",
				"na",
			},
		},
		{
			name: "GRE inner IPv6 UDP",
			values: [8]string{
				"2001:db8:10::1",
				"2001:db8:20::2",
				"17",
				"600",
				"na",
				"na",
				"12345",
				"53",
			},
		},
		{
			name: "GRE unknown EtherType",
			values: [8]string{
				"na", "na", "34997", "401",
				"na", "na", "na", "na",
			},
		},
		{
			name: "VLAN ID zero",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"17",
				"0",
				"na",
				"na",
				"1234",
				"53",
			},
		},
		{
			name: "TCP source port zero",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"6",
				"na",
				"0",
				"443",
				"na",
				"na",
			},
		},
		{
			name: "UDP source port zero",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"17",
				"na",
				"na",
				"na",
				"0",
				"53",
			},
		},
		{
			name: "IPv4 fragment",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"6",
				"500",
				"na",
				"na",
				"na",
				"na",
			},
		},
		{
			name: "QinQ TCP",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"6",
				"200",
				"12345",
				"443",
				"na",
				"na",
			},
		},
		{
			name: "Protocol zero",
			values: [8]string{
				"na", "na", "0", "na",
				"na", "na", "na", "na",
			},
		},
		{
			name: "Maximum TCP ports",
			values: [8]string{
				"192.0.2.10",
				"198.51.100.20",
				"6",
				"4094",
				"65535",
				"65535",
				"na",
				"na",
			},
		},
		{
			name: "Maximum EtherType",
			values: [8]string{
				"na", "na", "65535", "na",
				"na", "na", "na", "na",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			event := PacketEvent{
				Timestamp: time.Unix(
					0, testEpochTime,
				).UTC(),
				EpochTime: testEpochTime,

				SourceIP: tt.values[0],
				DestIP:   tt.values[1],
				Protocol: tt.values[2],
				VLANID:   tt.values[3],

				TCPSourcePort: tt.values[4],
				TCPDestPort:   tt.values[5],
				UDPSourcePort: tt.values[6],
				UDPDestPort:   tt.values[7],
			}

			point := newPacketPoint(event)

			encoded, err := point.MarshalBinary(
				influxdb3.Nanosecond,
			)
			if err != nil {
				t.Fatalf("serialize point: %v", err)
			}

			line := strings.TrimSpace(string(encoded))
			parts := strings.Fields(line)

			if len(parts) != 3 {
				t.Fatalf(
					"invalid line protocol: %q",
					line,
				)
			}

			tags := strings.Split(parts[0], ",")

			if tags[0] != "network1" {
				t.Fatalf(
					"unexpected measurement: %q",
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

			expectedFields := map[string]string{
				"tcp_srcport": strconv.Quote(tt.values[4]),
				"tcp_dstport": strconv.Quote(tt.values[5]),
				"udp_srcport": strconv.Quote(tt.values[6]),
				"udp_dstport": strconv.Quote(tt.values[7]),
				"epoch_time": strconv.FormatInt(
					testEpochTime, 10,
				) + "i",
			}

			assertLineProtocolPairs(
				t,
				strings.Split(parts[1], ","),
				expectedFields,
			)

			expectedTimestamp := strconv.FormatInt(
				testEpochTime, 10,
			)

			if parts[2] != expectedTimestamp {
				t.Fatalf(
					"timestamp: got %q, want %q",
					parts[2],
					expectedTimestamp,
				)
			}

			t.Logf("%s", line)
		})
	}
}

func TestNewPacketPointNanosecondPrecision(t *testing.T) {
	timestamps := []int64{
		1797000000000000000,
		1797000000000000001,
		1797000000000000002,
		1797000000000000123,
		1797000000000000999,
		1797000000000001000,
		1797000000999999999,
		1797000001000000000,
	}

	for _, epoch := range timestamps {
		t.Run(strconv.FormatInt(epoch, 10), func(t *testing.T) {
			event := testPacketEvent()

			event.Timestamp = time.Unix(0, epoch).UTC()
			event.EpochTime = epoch

			point := newPacketPoint(event)

			encoded, err := point.MarshalBinary(
				influxdb3.Nanosecond,
			)
			if err != nil {
				t.Fatalf("serialize point: %v", err)
			}

			parts := strings.Fields(string(encoded))

			if len(parts) != 3 {
				t.Fatalf(
					"invalid line protocol: %q",
					encoded,
				)
			}

			expected := strconv.FormatInt(epoch, 10)

			if parts[2] != expected {
				t.Fatalf(
					"point timestamp: got %q, want %q",
					parts[2],
					expected,
				)
			}

			expectedFields := map[string]string{
				"tcp_srcport": `"54321"`,
				"tcp_dstport": `"443"`,
				"udp_srcport": `"na"`,
				"udp_dstport": `"na"`,
				"epoch_time":  expected + "i",
			}

			assertLineProtocolPairs(
				t,
				strings.Split(parts[1], ","),
				expectedFields,
			)

			t.Logf(
				"Nanosecond timestamp preserved: %s",
				expected,
			)
		})
	}
}

func BenchmarkNewPacketPoint(b *testing.B) {
	event := testPacketEvent()

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		point := newPacketPoint(event)

		if point == nil {
			b.Fatal("point is nil")
		}
	}
}

func BenchmarkPacketPointMarshalBinary(b *testing.B) {
	event := testPacketEvent()
	point := newPacketPoint(event)

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		encoded, err := point.MarshalBinary(
			influxdb3.Nanosecond,
		)
		if err != nil {
			b.Fatal(err)
		}

		if len(encoded) == 0 {
			b.Fatal("empty serialized point")
		}
	}
}

func BenchmarkPacketPointConstructionAndSerialization(
	b *testing.B,
) {
	event := testPacketEvent()

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		point := newPacketPoint(event)

		encoded, err := point.MarshalBinary(
			influxdb3.Nanosecond,
		)
		if err != nil {
			b.Fatal(err)
		}

		if len(encoded) == 0 {
			b.Fatal("empty serialized point")
		}
	}
}
