package main

import (
	"fmt"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// saturationMonitor tracks diagnostic channel losses
// between reporting intervals.
//
// Its zero value is ready for use.
//
// The monitor must be owned by a single goroutine.
// It is not safe for concurrent calls to Check.
type saturationMonitor struct {
	previousLogsDropped   uint64
	previousErrorsDropped uint64
}

// saturationDelta describes newly observed diagnostic
// losses and their cumulative totals.
type saturationDelta struct {
	LogsDropped        uint64
	ErrorsDropped      uint64
	TotalLogsDropped   uint64
	TotalErrorsDropped uint64
}

// counterDelta calculates the increase in a cumulative
// counter without allowing unsigned integer underflow.
//
// A regressed counter establishes a new baseline.
func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}

	return current - previous
}

// Observe calculates diagnostic losses since the
// previous observation and advances the baseline.
func (m *saturationMonitor) Observe(
	stats telemetry.Stats,
) saturationDelta {
	delta := saturationDelta{
		LogsDropped: counterDelta(
			stats.LogsDropped,
			m.previousLogsDropped,
		),
		ErrorsDropped: counterDelta(
			stats.ErrorsDropped,
			m.previousErrorsDropped,
		),
		TotalLogsDropped:   stats.LogsDropped,
		TotalErrorsDropped: stats.ErrorsDropped,
	}

	m.previousLogsDropped = stats.LogsDropped
	m.previousErrorsDropped = stats.ErrorsDropped

	return delta
}

// HasDrops indicates whether new diagnostic losses
// were observed during the reporting interval.
func (d saturationDelta) HasDrops() bool {
	return d.LogsDropped > 0 ||
		d.ErrorsDropped > 0
}

// Check observes the supplied telemetry snapshot and
// attempts at most one saturation warning.
//
// The first return value indicates whether a warning
// was attempted. The second indicates whether the
// diagnostic reporter accepted the submission.
//
// The baseline advances regardless of submission
// success. Failed warnings are never retried here.
func (m *saturationMonitor) Check(
	stats telemetry.Stats,
	reporter telemetry.Reporter,
) (attempted, accepted bool) {
	delta := m.Observe(stats)

	if !delta.HasDrops() {
		return false, false
	}

	accepted = reporter.TryLog(
		logging.NewEvent(
			logging.WARN,
			"telemetry",
			formatSaturationWarning(delta),
		),
	)

	return true, accepted
}

// reportSaturation checks the current diagnostic
// counters independently of INFO-level reporting.
func reportSaturation(
	diag *diagnostics,
	monitor *saturationMonitor,
) (attempted, accepted bool) {
	if diag.discard {
		return false, false
	}

	return monitor.Check(
		diag.Stats(),
		diag.Reporter(),
	)
}

// formatSaturationWarning produces a single-line,
// machine-readable warning.
func formatSaturationWarning(
	delta saturationDelta,
) string {
	return fmt.Sprintf(
		"diagnostic saturation: "+
			"interval_logs_dropped=%d "+
			"interval_errors_dropped=%d "+
			"total_logs_dropped=%d "+
			"total_errors_dropped=%d",
		delta.LogsDropped,
		delta.ErrorsDropped,
		delta.TotalLogsDropped,
		delta.TotalErrorsDropped,
	)
}
