package telemetry

import "sync/atomic"

// Stats contains cumulative telemetry statistics.
//
// Live snapshots are concurrency-safe but are not
// guaranteed to represent a single atomic transaction.
type Stats struct {
	LogsAttempted uint64
	LogsFiltered  uint64
	LogsInvalid   uint64
	LogsForwarded uint64
	LogsDiscarded uint64

	ErrorsAttempted uint64
	ErrorsForwarded uint64
	ErrorsDiscarded uint64

	LogsAccepted   uint64
	LogsDropped    uint64
	LogsRejected   uint64
	LogsReceived   uint64
	LogsWritten    uint64
	LogWriteErrors uint64

	LogQueueDepth    int
	LogQueueCapacity int
	LogQueuePeak     uint64

	ErrorsAccepted   uint64
	ErrorsDropped    uint64
	ErrorsRejected   uint64
	ErrorsReceived   uint64
	ErrorsWritten    uint64
	ErrorWriteErrors uint64

	ErrorQueueDepth    int
	ErrorQueueCapacity int
	ErrorQueuePeak     uint64

	Closed   bool
	Finished bool
}

// counters maintains cumulative submission statistics
// and observed channel high-water marks.
type counters struct {
	logsAccepted atomic.Uint64
	logsDropped  atomic.Uint64
	logsRejected atomic.Uint64
	logQueuePeak atomic.Uint64

	errorsAccepted atomic.Uint64
	errorsDropped  atomic.Uint64
	errorsRejected atomic.Uint64
	errorQueuePeak atomic.Uint64
}

// updatePeak records a new observed high-water mark
// without allowing concurrent updates to decrease it.
func updatePeak(peak *atomic.Uint64, depth int) {
	value := uint64(depth)

	for {
		current := peak.Load()

		if value <= current {
			return
		}

		if peak.CompareAndSwap(current, value) {
			return
		}
	}
}
