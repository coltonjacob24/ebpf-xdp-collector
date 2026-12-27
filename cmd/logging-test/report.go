package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

type workloadResult struct {
	Stats            telemetry.Stats
	Reporting        reportingStats
	ProducerDuration time.Duration
	ShutdownDuration time.Duration
	TotalDuration    time.Duration
}

func validateWorkload(
	cfg workloadConfig,
	result workloadResult,
) error {
	logs, errs := cfg.expectedEvents()
	stats := result.Stats

	var violations []error

	if stats.LogsAttempted < logs ||
		stats.LogsAttempted-logs !=
			result.Reporting.totalAttempts() {

		violations = append(
			violations,
			fmt.Errorf(
				"log attempts mismatch: workload=%d reporting=%d actual=%d",
				logs,
				result.Reporting.totalAttempts(),
				stats.LogsAttempted,
			),
		)
	}

	if stats.ErrorsAttempted != errs {
		violations = append(
			violations,
			fmt.Errorf(
				"error attempts mismatch: expected=%d actual=%d",
				errs, stats.ErrorsAttempted,
			),
		)
	}

	if stats.LogsRejected != 0 ||
		stats.ErrorsRejected != 0 {

		violations = append(
			violations,
			errors.New("unexpected rejected events"),
		)
	}

	if stats.LogsInvalid != 0 {
		violations = append(
			violations,
			errors.New("invalid log submissions"),
		)
	}

	if stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {

		violations = append(
			violations,
			errors.New("diagnostic write failures"),
		)
	}

	return errors.Join(violations...)
}

func eventRate(
	count uint64,
	duration time.Duration,
) float64 {
	if duration <= 0 {
		return 0
	}

	return float64(count) / duration.Seconds()
}

func percentage(
	count uint64,
	total uint64,
) float64 {
	if total == 0 {
		return 0
	}

	return 100 * float64(count) / float64(total)
}

func printWorkloadResult(
	output io.Writer,
	cfg workloadConfig,
	result workloadResult,
) error {
	logs, errs := cfg.expectedEvents()

	stats := result.Stats
	reports := result.Reporting

	_, err := fmt.Fprintf(output,
		"\n=== WORKLOAD RESULTS ===\n"+
			"mode=%s\n"+
			"expected_workload_logs=%d\n"+
			"expected_workload_errors=%d\n"+
			"periodic_attempted=%d\n"+
			"periodic_reporter_success=%d\n"+
			"saturation_attempted=%d\n"+
			"saturation_reporter_success=%d\n"+
			"producer_duration=%s\n"+
			"shutdown_duration=%s\n"+
			"total_duration=%s\n"+
			"workload_submission_rate=%.2f\n"+
			"effective_write_rate=%.2f\n"+
			"log_queue_drop_percent=%.4f\n"+
			"error_queue_drop_percent=%.4f\n"+
			"%s\n",
		cfg.Mode,
		logs,
		errs,
		reports.PeriodicAttempted,
		reports.PeriodicAccepted,
		reports.SaturationAttempted,
		reports.SaturationAccepted,
		result.ProducerDuration,
		result.ShutdownDuration,
		result.TotalDuration,
		eventRate(
			logs+errs,
			result.ProducerDuration,
		),
		eventRate(
			stats.LogsWritten+stats.ErrorsWritten,
			result.TotalDuration,
		),
		percentage(
			stats.LogsDropped,
			stats.LogsForwarded,
		),
		percentage(
			stats.ErrorsDropped,
			stats.ErrorsForwarded,
		),
		telemetry.FormatStats("final", stats),
	)

	return err
}
