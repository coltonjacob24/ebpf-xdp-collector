package telemetry

import (
	"fmt"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// SaturationMonitor tracks changes in diagnostic channel drop
// counters between reporting intervals.
//
// Its zero value is ready for use.
//
// A monitor must be owned by a single goroutine or externally
// synchronized. It is not independently concurrency-safe.
type SaturationMonitor struct {
	previousLogsDropped   uint64
	previousErrorsDropped uint64
}

// SaturationDelta describes newly observed diagnostic drops
// and the corresponding cumulative drop counters.
type SaturationDelta struct {
	LogsDropped        uint64
	ErrorsDropped      uint64
	TotalLogsDropped   uint64
	TotalErrorsDropped uint64
}

// counterDelta calculates a counter increase without allowing
// unsigned integer underflow if a counter regresses.
func counterDelta(current, previous uint64) uint64 {
	if current < previous {
		return 0
	}

	return current - previous
}

// Observe calculates the drop delta since the previous observation
// and advances the monitor's baseline.
func (m *SaturationMonitor) Observe(stats Stats) SaturationDelta {
	delta := SaturationDelta{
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

// HasDrops reports whether either channel experienced newly
// observed diagnostic drops.
func (d SaturationDelta) HasDrops() bool {
	return d.LogsDropped > 0 || d.ErrorsDropped > 0
}

// Check observes the current statistics and submits one combined
// warning if new diagnostic drops have occurred.
//
// attempted indicates that a warning submission was attempted.
// accepted contains the result returned by the reporter.
//
// The observation baseline advances even if the warning is
// rejected. Warnings are not retried immediately.
func (m *SaturationMonitor) Check(
	stats Stats,
	reporter Reporter,
) (attempted, accepted bool) {
	delta := m.Observe(stats)

	if !delta.HasDrops() {
		return false, false
	}

	accepted = reporter.TryLog(
		logging.NewEvent(
			logging.WARN,
			"telemetry",
			FormatSaturationWarning(delta),
		),
	)

	return true, accepted
}

// FormatSaturationWarning produces the stable diagnostic
// saturation warning representation.
func FormatSaturationWarning(delta SaturationDelta) string {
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
