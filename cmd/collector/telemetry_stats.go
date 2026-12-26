package main

import (
	"fmt"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// formatTelemetryStats formats a cumulative telemetry
// snapshot as a single machine-readable diagnostic record.
//
// Live snapshots are concurrency-safe but are not
// transactionally consistent.
func formatTelemetryStats(
	label string,
	stats telemetry.Stats,
) string {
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

// reportTelemetryStats submits a telemetry health snapshot.
//
// The snapshot is taken before the report is submitted,
// excluding the report's own accounting.
func reportTelemetryStats(
	diag *diagnostics,
	label string,
) bool {
	if diag.discard ||
		!diag.reporter.Enabled(logging.INFO) {
		// Preserve suppression accounting without
		// collecting or formatting an unused snapshot.
		return diag.Log(
			logging.INFO,
			"telemetry",
			"%s",
			label,
		)
	}

	stats := diag.Stats()

	return diag.reporter.TryLogLazy(
		logging.INFO,
		"telemetry",
		func() string {
			return formatTelemetryStats(label, stats)
		},
	)
}
