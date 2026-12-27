package main

import "github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"

// reportSaturation checks the current diagnostic
// counters independently of INFO-level reporting.
//
// Discard mode does not allocate diagnostic channels
// and therefore does not require saturation monitoring.
func reportSaturation(
	diag *diagnostics,
	monitor *telemetry.SaturationMonitor,
) (attempted, accepted bool) {
	if diag.discard {
		return false, false
	}

	return monitor.Check(
		diag.Stats(),
		diag.Reporter(),
	)
}
