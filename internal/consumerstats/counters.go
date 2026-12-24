package consumerstats

import "sync/atomic"

// Snapshot contains cumulative consumer statistics.
//
// A snapshot taken during active consumption is not
// guaranteed to represent a single atomic transaction.
type Snapshot struct {
	Received    uint64
	Written     uint64
	WriteErrors uint64
}

// Counters maintains concurrency-safe consumer statistics.
//
// The zero value is ready for use.
// Counters must not be copied after first use.
type Counters struct {
	received    atomic.Uint64
	written     atomic.Uint64
	writeErrors atomic.Uint64
}

// RecordReceived records an event removed from a channel.
func (c *Counters) RecordReceived() {
	c.received.Add(1)
}

// RecordWritten records a successful complete write.
func (c *Counters) RecordWritten() {
	c.written.Add(1)
}

// RecordWriteError records a failed or incomplete write.
func (c *Counters) RecordWriteError() {
	c.writeErrors.Add(1)
}

// Snapshot returns the current cumulative counters.
func (c *Counters) Snapshot() Snapshot {
	return Snapshot{
		Received:    c.received.Load(),
		Written:     c.written.Load(),
		WriteErrors: c.writeErrors.Load(),
	}
}
