package telemetry

import "sync/atomic"

// Stats represents a snapshot of telemetry statistics.
type Stats struct {
	LogsAccepted   uint64
	LogsDropped    uint64
	LogsRejected   uint64
	LogsReceived   uint64
	LogsWritten    uint64
	LogWriteErrors uint64

	ErrorsAccepted   uint64
	ErrorsDropped    uint64
	ErrorsRejected   uint64
	ErrorsReceived   uint64
	ErrorsWritten    uint64
	ErrorWriteErrors uint64

	Closed bool
}

// counters contains concurrency-safe submission statistics.
type counters struct {
	logsAccepted atomic.Uint64
	logsDropped  atomic.Uint64
	logsRejected atomic.Uint64

	errorsAccepted atomic.Uint64
	errorsDropped  atomic.Uint64
	errorsRejected atomic.Uint64
}
