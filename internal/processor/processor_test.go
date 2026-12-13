package processor

import (
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/clock"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/packet"
)

const (
	fixtureMonotonicNS int64 = 1234567890123456789
	fixtureEpochNS     int64 = 1797000000000000123
)

// captureWriter records accepted events for assertions.
type captureWriter struct {
	mu     sync.Mutex
	events []influx.PacketEvent
	err    error
}

func (w *captureWriter) Write(
	event influx.PacketEvent,
) error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.err != nil {
		return w.err
	}

	w.events = append(w.events, event)

	return nil
}

func (w *captureWriter) snapshot() []influx.PacketEvent {
	w.mu.Lock()
	defer w.mu.Unlock()

	return append(
		[]influx.PacketEvent(nil),
		w.events...,
	)
}

func testClock(t testing.TB) clock.Converter {
	t.Helper()

	converter, err := clock.NewConverter(
		fixtureMonotonicNS,
		fixtureEpochNS,
		0,
	)

	if err != nil {
		t.Fatal(err)
	}

	return converter
}

func loadFixture(
	t testing.TB,
	name string,
) []byte {
	t.Helper()

	path := filepath.Join(
		"..",
		"packet",
		"testdata",
		name+".bin",
	)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	if len(raw) != packet.EventSize {
		t.Fatalf(
			"fixture size = %d, want %d",
			len(raw),
			packet.EventSize,
		)
	}

	return raw
}

func assertStats(
	t *testing.T,
	p *Processor,
	want Stats,
) {
	t.Helper()

	if got := p.Stats(); got != want {
		t.Fatalf(
			"Stats mismatch\n got: %+v\nwant: %+v",
			got,
			want,
		)
	}
}

func TestProcessorIPv4TCP(t *testing.T) {
	writer := &captureWriter{}

	p := New(writer, testClock(t))

	p.HandleEvent(loadFixture(t, "ipv4_tcp"))

	events := writer.snapshot()

	if len(events) != 1 {
		t.Fatalf(
			"received %d events, want 1",
			len(events),
		)
	}

	got := events[0]

	if got.SourceIP != "192.0.2.10" ||
		got.DestIP != "198.51.100.20" ||
		got.Protocol != "6" ||
		got.VLANID != "123" ||
		got.TCPSourcePort != "54321" ||
		got.TCPDestPort != "443" ||
		got.UDPSourcePort != "na" ||
		got.UDPDestPort != "na" {
		t.Fatalf("Unexpected metadata: %+v", got)
	}

	if got.EpochTime != fixtureEpochNS {
		t.Fatalf(
			"epoch_time = %d, want %d",
			got.EpochTime,
			fixtureEpochNS,
		)
	}

	if got.Timestamp.UnixNano() != got.EpochTime {
		t.Fatal("Point and field timestamps differ")
	}

	assertStats(t, p, Stats{
		Events: 1,
	})
}

func TestProcessorCFixtures(t *testing.T) {
	tests := []struct {
		name string
		want [8]string
	}{
		{
			"ipv4_tcp",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "123",
				"54321", "443", "na", "na",
			},
		},
		{
			"ipv4_udp",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"17", "na",
				"na", "na", "12345", "53",
			},
		},
		{
			"ipv4_icmp",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"1", "101",
				"na", "na", "na", "na",
			},
		},
		{
			"arp",
			[8]string{
				"na", "na", "na", "200",
				"na", "na", "na", "na",
			},
		},
		{
			"ipv6_tcp",
			[8]string{
				"na", "na", "6", "300",
				"na", "na", "na", "na",
			},
		},
		{
			"gre_ipv4_tcp",
			[8]string{
				"192.0.2.100", "198.51.100.200",
				"6", "400",
				"54321", "8443", "na", "na",
			},
		},
		{
			"gre_ipv6_udp",
			[8]string{
				"2001:db8:10::1", "2001:db8:20::2",
				"17", "600",
				"na", "na", "12345", "53",
			},
		},
		{
			"gre_unknown_ethertype",
			[8]string{
				"na", "na", "34997", "401",
				"na", "na", "na", "na",
			},
		},
		{
			"vlan_zero",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"17", "0",
				"na", "na", "1234", "53",
			},
		},
		{
			"tcp_port_zero",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "na",
				"0", "443", "na", "na",
			},
		},
		{
			"ipv4_fragment",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "500",
				"na", "na", "na", "na",
			},
		},
		{
			"qinq_tcp",
			[8]string{
				"192.0.2.10", "198.51.100.20",
				"6", "200",
				"12345", "443", "na", "na",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			writer := &captureWriter{}
			p := New(writer, testClock(t))

			p.HandleEvent(loadFixture(t, tt.name))

			events := writer.snapshot()

			if len(events) != 1 {
				t.Fatalf(
					"received %d events, want 1",
					len(events),
				)
			}

			event := events[0]

			got := [8]string{
				event.SourceIP,
				event.DestIP,
				event.Protocol,
				event.VLANID,
				event.TCPSourcePort,
				event.TCPDestPort,
				event.UDPSourcePort,
				event.UDPDestPort,
			}

			if got != tt.want {
				t.Fatalf(
					"Metadata mismatch\n"+
						" got: %v\n"+
						"want: %v",
					got,
					tt.want,
				)
			}

			if event.EpochTime != fixtureEpochNS ||
				event.Timestamp.UnixNano() != fixtureEpochNS {
				t.Fatalf(
					"Timestamp mismatch: point=%d field=%d",
					event.Timestamp.UnixNano(),
					event.EpochTime,
				)
			}

			assertStats(t, p, Stats{
				Events: 1,
			})

			t.Logf(
				"point=%d epoch_time=%d metadata=%v",
				event.Timestamp.UnixNano(),
				event.EpochTime,
				got,
			)
		})
	}
}

func TestProcessorRejectsInvalidSize(t *testing.T) {
	writer := &captureWriter{}
	p := New(writer, testClock(t))

	for _, size := range []int{
		0, 31, 32, 63, 65, 128,
	} {
		p.HandleEvent(make([]byte, size))
	}

	if len(writer.snapshot()) != 0 {
		t.Fatal("Invalid records reached writer")
	}

	assertStats(t, p, Stats{
		Events:      6,
		ParseErrors: 6,
	})
}

func TestProcessorRejectsInvalidMetadata(t *testing.T) {
	writer := &captureWriter{}
	p := New(writer, testClock(t))

	raw := loadFixture(t, "ipv4_tcp")

	// Set an unsupported validity flag.
	raw[62] |= 0x80

	p.HandleEvent(raw)

	if len(writer.snapshot()) != 0 {
		t.Fatal("Invalid metadata reached writer")
	}

	assertStats(t, p, Stats{
		Events:      1,
		ParseErrors: 1,
	})
}

func TestProcessorTimestampOverflow(t *testing.T) {
	writer := &captureWriter{}
	p := New(writer, testClock(t))

	raw := loadFixture(t, "ipv4_tcp")

	binary.LittleEndian.PutUint64(
		raw[0:8],
		math.MaxUint64,
	)

	p.HandleEvent(raw)

	if len(writer.snapshot()) != 0 {
		t.Fatal("Invalid timestamp reached writer")
	}

	assertStats(t, p, Stats{
		Events:          1,
		TimestampErrors: 1,
	})
}

func TestProcessorWriterError(t *testing.T) {
	writer := &captureWriter{
		err: errors.New("simulated writer failure"),
	}

	p := New(writer, testClock(t))

	p.HandleEvent(loadFixture(t, "ipv4_tcp"))

	assertStats(t, p, Stats{
		Events:      1,
		WriteErrors: 1,
	})
}

func TestProcessorDiscardWriter(t *testing.T) {
	p := New(
		NewDiscardWriter(),
		testClock(t),
	)

	p.HandleEvent(loadFixture(t, "ipv4_tcp"))

	assertStats(t, p, Stats{
		Events: 1,
	})
}

func TestProcessorMixedEvents(t *testing.T) {
	writer := &captureWriter{}
	p := New(writer, testClock(t))

	p.HandleEvent(loadFixture(t, "ipv4_tcp"))
	p.HandleEvent(make([]byte, 32))
	p.HandleEvent(loadFixture(t, "arp"))

	invalidTime := loadFixture(t, "ipv4_udp")

	binary.LittleEndian.PutUint64(
		invalidTime[0:8],
		math.MaxUint64,
	)

	p.HandleEvent(invalidTime)

	p.HandleEvent(loadFixture(t, "gre_ipv6_udp"))

	if len(writer.snapshot()) != 3 {
		t.Fatal("Expected three accepted events")
	}

	assertStats(t, p, Stats{
		Events:          5,
		ParseErrors:     1,
		TimestampErrors: 1,
	})
}

func TestProcessorConcurrentEvents(t *testing.T) {
	writer := &captureWriter{}
	p := New(writer, testClock(t))

	raw := loadFixture(t, "ipv4_tcp")

	const (
		workers         = 8
		eventsPerWorker = 1000
	)

	var wg sync.WaitGroup

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < eventsPerWorker; j++ {
				p.HandleEvent(raw)
			}
		}()
	}

	wg.Wait()

	want := workers * eventsPerWorker

	if len(writer.snapshot()) != want {
		t.Fatalf("Expected %d accepted events", want)
	}

	assertStats(t, p, Stats{
		Events: uint64(want),
	})
}

func benchmarkProcessor(
	b *testing.B,
	name string,
) {
	b.Helper()

	raw := loadFixture(b, name)

	p := New(
		NewDiscardWriter(),
		testClock(b),
	)

	b.ReportAllocs()
	b.SetBytes(packet.EventSize)
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		p.HandleEvent(raw)
	}
}

func BenchmarkProcessorIPv4TCP(b *testing.B) {
	benchmarkProcessor(b, "ipv4_tcp")
}

func BenchmarkProcessorIPv4UDP(b *testing.B) {
	benchmarkProcessor(b, "ipv4_udp")
}

func BenchmarkProcessorARP(b *testing.B) {
	benchmarkProcessor(b, "arp")
}

func BenchmarkProcessorIPv6(b *testing.B) {
	benchmarkProcessor(b, "ipv6_tcp")
}

func BenchmarkProcessorGREIPv6UDP(b *testing.B) {
	benchmarkProcessor(b, "gre_ipv6_udp")
}
