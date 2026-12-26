package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// reconciles verifies that the supplied components account
// for the total without allowing unsigned integer overflow.
func reconciles(total uint64, components ...uint64) bool {
	for _, component := range components {
		if component > total {
			return false
		}

		total -= component
	}

	return total == 0
}

// validateTelemetryAccounting verifies a quiescent
// telemetry snapshot.
//
// Accounting validity does not imply that every event
// was successfully persisted.
func validateTelemetryAccounting(
	mode config.TelemetryMode,
	stats telemetry.Stats,
	producersStopped bool,
) error {
	if !producersStopped {
		return errors.New(
			"telemetry accounting unavailable: diagnostic producers may still be active",
		)
	}

	var violations []error

	check := func(valid bool, message string) {
		if !valid {
			violations = append(
				violations,
				errors.New(message),
			)
		}
	}

	// Reporter-level accounting.
	check(
		reconciles(
			stats.LogsAttempted,
			stats.LogsFiltered,
			stats.LogsInvalid,
			stats.LogsForwarded,
		),
		"log attempt accounting mismatch",
	)

	check(
		stats.ErrorsAttempted == stats.ErrorsForwarded,
		"error attempt accounting mismatch",
	)

	// Destination-level accounting.
	check(
		reconciles(
			stats.LogsForwarded,
			stats.LogsDiscarded,
			stats.LogsAccepted,
			stats.LogsDropped,
			stats.LogsRejected,
		),
		"log forwarding accounting mismatch",
	)

	check(
		reconciles(
			stats.ErrorsForwarded,
			stats.ErrorsDiscarded,
			stats.ErrorsAccepted,
			stats.ErrorsDropped,
			stats.ErrorsRejected,
		),
		"error forwarding accounting mismatch",
	)

	// Consumer-level accounting.
	check(
		stats.LogsAccepted == stats.LogsReceived,
		"accepted log events were not fully drained",
	)

	check(
		stats.ErrorsAccepted == stats.ErrorsReceived,
		"accepted error events were not fully drained",
	)

	check(
		reconciles(
			stats.LogsReceived,
			stats.LogsWritten,
			stats.LogWriteErrors,
		),
		"log consumer accounting mismatch",
	)

	check(
		reconciles(
			stats.ErrorsReceived,
			stats.ErrorsWritten,
			stats.ErrorWriteErrors,
		),
		"error consumer accounting mismatch",
	)

	// Both modes must have empty queues at shutdown.
	check(
		stats.LogQueueDepth == 0,
		"log queue is not empty",
	)

	check(
		stats.ErrorQueueDepth == 0,
		"error queue is not empty",
	)

	switch mode {
	case config.TelemetryFile:
		check(
			stats.Closed,
			"telemetry manager is not closed",
		)

		check(
			stats.Finished,
			"telemetry manager has not finished",
		)

		check(
			stats.LogsDiscarded == 0 &&
				stats.ErrorsDiscarded == 0,
			"unexpected intentional discards in file mode",
		)

		check(
			stats.LogQueueCapacity > 0 &&
				stats.LogQueuePeak <= uint64(
					stats.LogQueueCapacity,
				),
			"invalid log queue capacity or peak",
		)

		check(
			stats.ErrorQueueCapacity > 0 &&
				stats.ErrorQueuePeak <= uint64(
					stats.ErrorQueueCapacity,
				),
			"invalid error queue capacity or peak",
		)

	case config.TelemetryDiscard:
		check(
			!stats.Closed && !stats.Finished,
			"unexpected manager lifecycle in discard mode",
		)

		check(
			stats.LogsForwarded == stats.LogsDiscarded &&
				stats.ErrorsForwarded == stats.ErrorsDiscarded,
			"discard accounting mismatch",
		)

		check(
			stats.LogsAccepted == 0 &&
				stats.LogsDropped == 0 &&
				stats.LogsRejected == 0 &&
				stats.LogsReceived == 0 &&
				stats.LogsWritten == 0 &&
				stats.LogWriteErrors == 0,
			"unexpected log manager activity in discard mode",
		)

		check(
			stats.ErrorsAccepted == 0 &&
				stats.ErrorsDropped == 0 &&
				stats.ErrorsRejected == 0 &&
				stats.ErrorsReceived == 0 &&
				stats.ErrorsWritten == 0 &&
				stats.ErrorWriteErrors == 0,
			"unexpected error manager activity in discard mode",
		)

		check(
			stats.LogQueueCapacity == 0 &&
				stats.LogQueuePeak == 0 &&
				stats.ErrorQueueCapacity == 0 &&
				stats.ErrorQueuePeak == 0,
			"unexpected queue allocation in discard mode",
		)

	default:
		violations = append(
			violations,
			fmt.Errorf(
				"unsupported telemetry mode %q",
				mode,
			),
		)
	}

	return errors.Join(violations...)
}

// reportTelemetryShutdown emits an independent,
// post-close telemetry snapshot.
//
// This report deliberately bypasses the diagnostic
// channels so that it cannot modify its own accounting.
func reportTelemetryShutdown(
	output io.Writer,
	mode config.TelemetryMode,
	stats telemetry.Stats,
	producersStopped bool,
	closeErr error,
) error {
	accountingErr := validateTelemetryAccounting(
		mode,
		stats,
		producersStopped,
	)

	level := "INFO"

	if accountingErr != nil || closeErr != nil {
		level = "ERROR"
	} else if stats.LogsDropped != 0 ||
		stats.ErrorsDropped != 0 ||
		stats.LogsRejected != 0 ||
		stats.ErrorsRejected != 0 ||
		stats.LogsInvalid != 0 ||
		stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		level = "WARN"
	}

	label := fmt.Sprintf(
		"shutdown mode=%s "+
			"accounting_valid=%t "+
			"producers_stopped=%t "+
			"telemetry_close_ok=%t",
		mode,
		accountingErr == nil,
		producersStopped,
		closeErr == nil,
	)

	record := fmt.Sprintf(
		"%s [%s] [telemetry] %s\n",
		time.Now().UTC().Format(time.RFC3339Nano),
		level,
		formatTelemetryStats(label, stats),
	)

	n, outputErr := io.WriteString(output, record)

	if outputErr == nil && n != len(record) {
		outputErr = io.ErrShortWrite
	}

	if outputErr != nil {
		outputErr = fmt.Errorf(
			"write final telemetry summary: %w",
			outputErr,
		)
	}

	return errors.Join(accountingErr, outputErr)
}
