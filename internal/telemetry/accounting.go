package telemetry

import (
	"errors"
	"fmt"
)

// reconciles determines whether the supplied components
// account for the total without risking unsigned integer
// overflow through addition.
func reconciles(total uint64, components ...uint64) bool {
	for _, component := range components {
		if component > total {
			return false
		}

		total -= component
	}

	return total == 0
}

// ValidateAccounting verifies final telemetry accounting.
//
// All diagnostic producers must have stopped before
// the supplied statistics snapshot is collected.
//
// Accounted drops, rejections, and write failures do not
// independently constitute accounting inconsistencies.
func ValidateAccounting(
	mode Mode,
	stats Stats,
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

	check(
		stats.LogQueueDepth == 0,
		"log queue is not empty",
	)

	check(
		stats.ErrorQueueDepth == 0,
		"error queue is not empty",
	)

	switch mode {
	case ModeFile:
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
				stats.LogQueuePeak <= uint64(stats.LogQueueCapacity),
			"invalid log queue capacity or peak",
		)

		check(
			stats.ErrorQueueCapacity > 0 &&
				stats.ErrorQueuePeak <= uint64(stats.ErrorQueueCapacity),
			"invalid error queue capacity or peak",
		)

	case ModeDiscard:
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
