package main

import (
	"fmt"
	"os"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// diagnostics owns the application's reporting configuration
// and telemetry lifecycle.
type diagnostics struct {
	manager         *telemetry.Manager
	reporter        *telemetry.FilterReporter
	discardReporter *telemetry.CountingDiscardReporter
	discard         bool
}

// newDiagnostics initializes application diagnostic reporting.
func newDiagnostics(cfg *config.Config) (*diagnostics, error) {
	level, err := logging.ParseLevel(cfg.LogLevel)
	if err != nil {
		return nil, err
	}

	d := &diagnostics{}

	var reporter telemetry.Reporter

	switch cfg.Telemetry.Mode {
	case config.TelemetryFile:
		manager, err := telemetry.New(
			cfg.Telemetry.ManagerConfig(),
		)
		if err != nil {
			return nil, fmt.Errorf(
				"initialize telemetry manager: %w",
				err,
			)
		}

		d.manager = manager
		reporter = manager

	case config.TelemetryDiscard:
		d.discard = true
		d.discardReporter = telemetry.NewCountingDiscardReporter()
		reporter = d.discardReporter

	default:
		return nil, fmt.Errorf(
			"unsupported telemetry mode %q",
			cfg.Telemetry.Mode,
		)
	}

	filter, err := telemetry.NewFilterReporter(
		reporter,
		level,
	)
	if err != nil {
		if d.manager != nil {
			_ = d.manager.Close()
		}

		return nil, err
	}

	d.reporter = filter

	return d, nil
}

// Log submits a formatted diagnostic message.
//
// Suppressed messages are counted without formatting.
func (d *diagnostics) Log(
	level logging.Level,
	component string,
	format string,
	args ...any,
) bool {
	return d.reporter.TryLogLazy(
		level,
		component,
		func() string {
			return fmt.Sprintf(format, args...)
		},
	)
}

// Error submits an application error.
//
// Critical and fatal errors fall back to stderr if
// asynchronous reporting is unavailable.
func (d *diagnostics) Error(
	severity apperrors.Severity,
	component string,
	operation string,
	err error,
) bool {
	if err == nil {
		return true
	}

	accepted := d.reporter.TryError(
		apperrors.NewEvent(
			severity,
			component,
			operation,
			err,
		),
	)

	if (!accepted || d.discard) &&
		(severity == apperrors.Critical ||
			severity == apperrors.Fatal) {
		fmt.Fprintf(
			os.Stderr,
			"[%s] [%s] [%s] %v\n",
			severity,
			component,
			operation,
			err,
		)
	}

	return accepted
}

// Reporter exposes diagnostic submission without
// transferring ownership of telemetry resources.
func (d *diagnostics) Reporter() telemetry.Reporter {
	return d.reporter
}

// Close drains diagnostic channels and releases files.
func (d *diagnostics) Close() error {
	if d.manager == nil {
		return nil
	}

	return d.manager.Close()
}

// Stats combines reporter and manager statistics.
//
// Discard mode reports intentional suppression without
// creating a telemetry manager or persistent files.
func (d *diagnostics) Stats() telemetry.Stats {
	var stats telemetry.Stats

	if d.manager != nil {
		stats = d.manager.Stats()
	}

	reporterStats := d.reporter.Stats()

	stats.LogsAttempted = reporterStats.LogsAttempted
	stats.LogsFiltered = reporterStats.LogsFiltered
	stats.LogsInvalid = reporterStats.LogsInvalid
	stats.LogsForwarded = reporterStats.LogsForwarded

	stats.ErrorsAttempted = reporterStats.ErrorsAttempted
	stats.ErrorsForwarded = reporterStats.ErrorsForwarded

	if d.discardReporter != nil {
		discardStats := d.discardReporter.Stats()

		stats.LogsDiscarded = discardStats.LogsDiscarded
		stats.ErrorsDiscarded = discardStats.ErrorsDiscarded
	}

	return stats
}
