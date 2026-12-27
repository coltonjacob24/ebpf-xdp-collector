package main

import (
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// reportTelemetryStats submits a periodic diagnostic
// statistics record.
//
// Filtering and intentional discard accounting are
// preserved without unnecessarily collecting or
// formatting a statistics snapshot.
func reportTelemetryStats(
	diag *diagnostics,
	label string,
) bool {
	if diag.discard ||
		!diag.reporter.Enabled(logging.INFO) {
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
			return telemetry.FormatStats(
				label,
				stats,
			)
		},
	)
}
