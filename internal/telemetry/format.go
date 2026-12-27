package telemetry

import "fmt"

// FormatStats formats a telemetry statistics snapshot using the
// collector's stable, machine-readable key=value representation.
//
// The supplied label identifies the reporting context.
//
// Live snapshots are observational and may contain counters sampled
// at different instants. Final snapshots should be collected after
// all diagnostic producers and consumers have stopped.
func FormatStats(label string, stats Stats) string {
	return fmt.Sprintf(
		"%s "+
			"logs_attempted=%d "+
			"logs_filtered=%d "+
			"logs_invalid=%d "+
			"logs_forwarded=%d "+
			"logs_discarded=%d "+
			"logs_accepted=%d "+
			"logs_dropped=%d "+
			"logs_rejected=%d "+
			"logs_received=%d "+
			"logs_written=%d "+
			"log_write_errors=%d "+
			"log_queue_depth=%d "+
			"log_queue_capacity=%d "+
			"log_queue_peak=%d "+
			"errors_attempted=%d "+
			"errors_forwarded=%d "+
			"errors_discarded=%d "+
			"errors_accepted=%d "+
			"errors_dropped=%d "+
			"errors_rejected=%d "+
			"errors_received=%d "+
			"errors_written=%d "+
			"error_write_errors=%d "+
			"error_queue_depth=%d "+
			"error_queue_capacity=%d "+
			"error_queue_peak=%d "+
			"closed=%t "+
			"finished=%t",
		label,
		stats.LogsAttempted,
		stats.LogsFiltered,
		stats.LogsInvalid,
		stats.LogsForwarded,
		stats.LogsDiscarded,
		stats.LogsAccepted,
		stats.LogsDropped,
		stats.LogsRejected,
		stats.LogsReceived,
		stats.LogsWritten,
		stats.LogWriteErrors,
		stats.LogQueueDepth,
		stats.LogQueueCapacity,
		stats.LogQueuePeak,
		stats.ErrorsAttempted,
		stats.ErrorsForwarded,
		stats.ErrorsDiscarded,
		stats.ErrorsAccepted,
		stats.ErrorsDropped,
		stats.ErrorsRejected,
		stats.ErrorsReceived,
		stats.ErrorsWritten,
		stats.ErrorWriteErrors,
		stats.ErrorQueueDepth,
		stats.ErrorQueueCapacity,
		stats.ErrorQueuePeak,
		stats.Closed,
		stats.Finished,
	)
}
