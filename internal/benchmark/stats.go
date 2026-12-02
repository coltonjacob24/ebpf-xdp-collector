package benchmark

import (
    "fmt"
    "time"

    "github.com/coltonjacob24/ebpf-xdp-collector/internal/ebpf"
)

type StatsDelta struct {
    Duration             time.Duration
    PacketsSeen          uint64
    PacketsParsed        uint64
    RingbufReserveFailed uint64
    EventsSubmitted      uint64
}

func CalculateDelta(
    before ebpf.XDPStats,
    after ebpf.XDPStats,
    elapsed time.Duration,
) (StatsDelta, error) {
    if elapsed <= 0 {
        return StatsDelta{}, fmt.Errorf("elapsed time must be positive")
    }

    if after.PacketsSeen < before.PacketsSeen ||
        after.PacketsParsed < before.PacketsParsed ||
        after.RingbufReserveFailed < before.RingbufReserveFailed ||
        after.EventsSubmitted < before.EventsSubmitted {
        return StatsDelta{}, fmt.Errorf("XDP counters decreased between snapshots")
    }

    return StatsDelta{
        Duration:             elapsed,
        PacketsSeen:          after.PacketsSeen - before.PacketsSeen,
        PacketsParsed:        after.PacketsParsed - before.PacketsParsed,
        RingbufReserveFailed: after.RingbufReserveFailed - before.RingbufReserveFailed,
        EventsSubmitted:      after.EventsSubmitted - before.EventsSubmitted,
    }, nil
}

func (s StatsDelta) PacketsPerSecond() float64 {
    return float64(s.PacketsSeen) / s.Duration.Seconds()
}

func (s StatsDelta) EventsPerSecond() float64 {
    return float64(s.EventsSubmitted) / s.Duration.Seconds()
}
