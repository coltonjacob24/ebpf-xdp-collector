package main

import (
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// formatTelemetryStats delegates to the shared telemetry formatter.
//
// Retained temporarily for compatibility with the collector's
// shutdown reporting and existing tests.
func formatTelemetryStats(label string, stats telemetry.Stats) string {
	return telemetry.FormatStats(label, stats)
}

// reportTelemetryStats submits a periodic telemetry statistics report.
//
// Filtering and discard mode avoid unnecessary snapshot collection
// and message formatting while preserving submission accounting.
func reportTelemetryStats(diag *diagnostics, label string) bool {
	if diag.discard || !diag.reporter.Enabled(logging.INFO) {
		return diag.Log(logging.INFO, "telemetry", "%s", label)
	}

	stats := diag.Stats()

	return diag.reporter.TryLogLazy(
		logging.INFO,
		"telemetry",
		func() string {
			return telemetry.FormatStats(label, stats)
		},
	)
}
