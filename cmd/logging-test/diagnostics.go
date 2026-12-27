package main

import (
	"fmt"
	"path/filepath"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

type workloadDiagnostics struct {
	manager  *telemetry.Manager
	reporter *telemetry.FilterReporter
	discard  *telemetry.CountingDiscardReporter
}

func newWorkloadDiagnostics(
	cfg workloadConfig,
) (*workloadDiagnostics, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}

	d := &workloadDiagnostics{}

	var sink telemetry.Reporter

	switch cfg.Mode {
	case telemetry.ModeFile:
		manager, err := telemetry.New(telemetry.Config{
			LogFile: filepath.Join(
				cfg.Directory, "collector.log",
			),
			ErrorFile: filepath.Join(
				cfg.Directory, "error.log",
			),
			LogChannelSize:   cfg.LogBuffer,
			ErrorChannelSize: cfg.ErrorBuffer,
		})

		if err != nil {
			return nil, fmt.Errorf(
				"initialize telemetry manager: %w", err,
			)
		}

		d.manager = manager
		sink = manager

	case telemetry.ModeDiscard:
		d.discard = telemetry.NewCountingDiscardReporter()
		sink = d.discard

	default:
		return nil, fmt.Errorf(
			"unsupported telemetry mode %q", cfg.Mode,
		)
	}

	reporter, err := telemetry.NewFilterReporter(
		sink, cfg.LogLevel,
	)

	if err != nil {
		if d.manager != nil {
			_ = d.manager.Close()
		}

		return nil, err
	}

	d.reporter = reporter

	return d, nil
}

func (d *workloadDiagnostics) Stats() telemetry.Stats {
	return telemetry.Snapshot(
		d.manager,
		d.reporter,
		d.discard,
	)
}

func (d *workloadDiagnostics) Close() error {
	if d.manager == nil {
		return nil
	}

	return d.manager.Close()
}
