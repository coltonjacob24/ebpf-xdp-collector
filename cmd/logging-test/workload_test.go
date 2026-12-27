package main

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func testWorkloadConfig(t *testing.T) workloadConfig {
	t.Helper()

	cfg, err := parseConfig(nil, io.Discard)

	if err != nil {
		t.Fatal(err)
	}

	cfg.Directory = filepath.Join(
		t.TempDir(), "logs",
	)

	cfg.Producers = 4
	cfg.Messages = 100
	cfg.ErrorEvery = 10
	cfg.Interval = 0
	cfg.StatsInterval = 0

	cfg.LogBuffer = 1024
	cfg.ErrorBuffer = 1024

	return cfg
}

func runTestWorkload(
	t *testing.T,
	cfg workloadConfig,
) telemetry.Stats {
	t.Helper()

	d, err := newWorkloadDiagnostics(cfg)

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})

	duration := executeWorkload(cfg, d.reporter)

	if duration <= 0 {
		t.Fatal("invalid workload duration")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	stats := d.Stats()

	logs, errs := cfg.expectedEvents()

	if stats.LogsAttempted != logs ||
		stats.ErrorsAttempted != errs {

		t.Fatalf(
			"unexpected attempt counts: %+v",
			stats,
		)
	}

	if err := telemetry.ValidateAccounting(
		cfg.Mode, stats, true,
	); err != nil {
		t.Fatal(err)
	}

	return stats
}

func TestWorkloadFileMode(t *testing.T) {
	cfg := testWorkloadConfig(t)

	stats := runTestWorkload(t, cfg)

	if stats.LogsWritten != 400 ||
		stats.ErrorsWritten != 40 ||
		stats.LogsDropped != 0 ||
		stats.ErrorsDropped != 0 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestWorkloadDiscardMode(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.Mode = telemetry.ModeDiscard

	stats := runTestWorkload(t, cfg)

	if stats.LogsDiscarded != 400 ||
		stats.ErrorsDiscarded != 40 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}

	_, err := os.Stat(cfg.Directory)

	if !os.IsNotExist(err) {
		t.Fatalf(
			"discard mode unexpectedly created output: %v",
			err,
		)
	}
}

func TestWorkloadFiltering(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.LogLevel = logging.WARN
	cfg.EventLevel = logging.INFO

	stats := runTestWorkload(t, cfg)

	if stats.LogsFiltered != 400 ||
		stats.LogsForwarded != 0 ||
		stats.LogsWritten != 0 ||
		stats.ErrorsWritten != 40 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestWorkloadErrorsDisabled(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.ErrorEvery = 0

	stats := runTestWorkload(t, cfg)

	if stats.LogsWritten != 400 ||
		stats.ErrorsAttempted != 0 ||
		stats.ErrorsWritten != 0 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestWorkloadConcurrentDiscard(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.Mode = telemetry.ModeDiscard
	cfg.Producers = 16
	cfg.Messages = 10000
	cfg.ErrorEvery = 1

	stats := runTestWorkload(t, cfg)

	if stats.LogsDiscarded != 160000 ||
		stats.ErrorsDiscarded != 160000 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}
}

func TestWorkloadConstrainedBuffers(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.Producers = 8
	cfg.Messages = 1000
	cfg.ErrorEvery = 1
	cfg.LogBuffer = 1
	cfg.ErrorBuffer = 1

	stats := runTestWorkload(t, cfg)

	if stats.LogsRejected != 0 ||
		stats.ErrorsRejected != 0 ||
		stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {

		t.Fatalf("unexpected statistics: %+v", stats)
	}

	if stats.LogQueuePeak > 1 ||
		stats.ErrorQueuePeak > 1 {

		t.Fatalf("invalid queue peaks: %+v", stats)
	}
}

func TestWorkloadInitializationFailure(t *testing.T) {
	cfg := testWorkloadConfig(t)

	path := filepath.Join(t.TempDir(), "file")

	if err := os.WriteFile(
		path, []byte("not a directory"), 0600,
	); err != nil {
		t.Fatal(err)
	}

	cfg.Directory = path

	d, err := newWorkloadDiagnostics(cfg)

	if err == nil {
		_ = d.Close()
		t.Fatal("expected initialization failure")
	}
}

func TestWorkloadInvalidConfiguration(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.Producers = 0

	d, err := newWorkloadDiagnostics(cfg)

	if err == nil {
		_ = d.Close()
		t.Fatal("expected configuration failure")
	}
}
