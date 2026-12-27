package main

import (
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

type reportingStats struct {
	PeriodicAttempted   uint64
	PeriodicAccepted    uint64
	SaturationAttempted uint64
	SaturationAccepted  uint64
}

func (s reportingStats) totalAttempts() uint64 {
	return s.PeriodicAttempted +
		s.SaturationAttempted
}

func reportPeriodic(
	d *workloadDiagnostics,
	monitor *telemetry.SaturationMonitor,
	stats *reportingStats,
) {
	stats.PeriodicAttempted++

	accepted := d.reporter.TryLogLazy(
		logging.INFO,
		"telemetry",
		func() string {
			return telemetry.FormatStats(
				"periodic", d.Stats(),
			)
		},
	)

	if accepted {
		stats.PeriodicAccepted++
	}

	if d.manager == nil {
		return
	}

	reportSaturation(
		d.Stats(),
		d.reporter,
		monitor,
		stats,
	)
}

// reportSaturation evaluates a statistics snapshot and
// accounts for the resulting warning submission.
func reportSaturation(
	snapshot telemetry.Stats,
	reporter telemetry.Reporter,
	monitor *telemetry.SaturationMonitor,
	stats *reportingStats,
) {
	attempted, accepted := monitor.Check(
		snapshot,
		reporter,
	)

	if attempted {
		stats.SaturationAttempted++
	}

	if accepted {
		stats.SaturationAccepted++
	}
}

func executeMonitoredWorkload(
	cfg workloadConfig,
	d *workloadDiagnostics,
) (time.Duration, reportingStats) {
	var reports reportingStats

	if cfg.StatsInterval == 0 {
		return executeWorkload(
			cfg, d.reporter,
		), reports
	}

	done := make(chan time.Duration, 1)

	ticker := time.NewTicker(cfg.StatsInterval)
	defer ticker.Stop()

	var monitor telemetry.SaturationMonitor

	go func() {
		done <- executeWorkload(cfg, d.reporter)
	}()

	for {
		select {
		case duration := <-done:
			return duration, reports

		case <-ticker.C:
			reportPeriodic(
				d, &monitor, &reports,
			)
		}
	}
}
