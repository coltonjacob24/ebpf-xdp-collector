package processor

import (
	"sync/atomic"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/clock"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/influx"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/packet"
)

// EventWriter abstracts the destination of processed
// packet metadata.
//
// Implementations include the InfluxDB writer,
// diagnostic discard writer, and test writers.
type EventWriter interface {
	Write(event influx.PacketEvent) error
}

// Processor converts binary kernel events into
// normalized database-compatible packet metadata.
type Processor struct {
	writer    EventWriter
	converter clock.Converter

	events          atomic.Uint64
	parseErrors     atomic.Uint64
	timestampErrors atomic.Uint64
	writeErrors     atomic.Uint64
}

// Stats contains cumulative processor counters.
type Stats struct {
	Events          uint64
	ParseErrors     uint64
	TimestampErrors uint64
	WriteErrors     uint64
}

// New constructs a processor using an initialized
// clock converter.
//
// Clock calibration must succeed before constructing
// the production processor.
func New(
	writer EventWriter,
	converter clock.Converter,
) *Processor {
	return &Processor{
		writer:    writer,
		converter: converter,
	}
}

// HandleEvent processes one ABI v3 ring-buffer record.
//
// Invalid events are rejected without reaching the
// writer. Per-event logging is intentionally avoided.
func (p *Processor) HandleEvent(raw []byte) {
	p.events.Add(1)

	event, err := packet.Decode(raw)
	if err != nil {
		p.parseErrors.Add(1)
		return
	}

	timestamp, epochTime, err :=
		p.converter.Convert(event.TimestampNS)

	if err != nil {
		p.timestampErrors.Add(1)
		return
	}

	metadata := packet.Normalize(event)

	point := influx.PacketEvent{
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

	if err := p.writer.Write(point); err != nil {
		p.writeErrors.Add(1)
	}
}

// Stats returns a snapshot of cumulative counters.
func (p *Processor) Stats() Stats {
	return Stats{
		Events:          p.events.Load(),
		ParseErrors:     p.parseErrors.Load(),
		TimestampErrors: p.timestampErrors.Load(),
		WriteErrors:     p.writeErrors.Load(),
	}
}
