package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func TestRunFileMode(t *testing.T) {
	var output, diagnostics bytes.Buffer

	err := run([]string{
		"-producers=2",
		"-messages=100",
		"-interval=0",
		"-stats-interval=0",
		"-dir=" + t.TempDir(),
	}, &output, &diagnostics)

	if err != nil {
		t.Fatal(err)
	}

	for _, expected := range []string{
		"expected_workload_logs=200",
		"expected_workload_errors=20",
		"logs_attempted=200",
		"errors_attempted=20",
		"logs_written=200",
		"errors_written=20",
		"RESULT: PASS",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q", expected)
		}
	}

	if !strings.Contains(
		diagnostics.String(),
		"accounting_valid=true",
	) {
		t.Fatal(diagnostics.String())
	}
}

func TestRunDiscardMode(t *testing.T) {
	var output, diagnostics bytes.Buffer

	err := run([]string{
		"-mode=discard",
		"-producers=4",
		"-messages=100",
		"-interval=0",
		"-stats-interval=0",
	}, &output, &diagnostics)

	if err != nil {
		t.Fatal(err)
	}

	for _, expected := range []string{
		"logs_discarded=400",
		"errors_discarded=40",
		"RESULT: PASS",
	} {
		if !strings.Contains(output.String(), expected) {
			t.Fatalf("missing %q", expected)
		}
	}
}

func TestRunInvalidConfiguration(t *testing.T) {
	err := run(
		[]string{"-producers=0"},
		io.Discard,
		io.Discard,
	)

	if err == nil {
		t.Fatal("expected configuration error")
	}
}

func TestRunHelp(t *testing.T) {
	var output bytes.Buffer

	err := run(
		[]string{"-help"},
		io.Discard,
		&output,
	)

	if !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRunInitializationFailure(t *testing.T) {
	err := run([]string{
		"-dir=/dev/null/logging-test",
	}, io.Discard, io.Discard)

	if err == nil {
		t.Fatal("expected initialization failure")
	}
}

func TestRunWriteFailure(t *testing.T) {
	dir := t.TempDir()

	if err := createFullDeviceLink(dir); err != nil {
		t.Fatal(err)
	}

	var output, diagnostics bytes.Buffer

	err := run([]string{
		"-producers=1",
		"-messages=10",
		"-interval=0",
		"-stats-interval=0",
		"-error-every=0",
		"-dir=" + dir,
	}, &output, &diagnostics)

	if err == nil {
		t.Fatal("expected write failure")
	}

	if strings.Contains(output.String(), "RESULT: PASS") {
		t.Fatal("unexpected successful result")
	}

	if !strings.Contains(
		diagnostics.String(),
		"telemetry_close_ok=false",
	) {
		t.Fatal(diagnostics.String())
	}
}

func TestRunPeriodicReporting(t *testing.T) {
	cfg := testWorkloadConfig(t)

	cfg.Producers = 2
	cfg.Messages = 30
	cfg.Interval = 2 * time.Millisecond
	cfg.StatsInterval = time.Millisecond

	d, err := newWorkloadDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	duration, reports :=
		executeMonitoredWorkload(cfg, d)

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if reports.PeriodicAttempted == 0 {
		t.Fatal("no periodic reports attempted")
	}

	result := workloadResult{
		Stats:            d.Stats(),
		Reporting:        reports,
		ProducerDuration: duration,
	}

	if err := validateWorkload(cfg, result); err != nil {
		t.Fatal(err)
	}

	if err := telemetry.ValidateAccounting(
		cfg.Mode, result.Stats, true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestRunReportingDisabled(t *testing.T) {
	cfg := testWorkloadConfig(t)
	cfg.StatsInterval = 0
	cfg.Mode = telemetry.ModeDiscard

	d, err := newWorkloadDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	_, reports := executeMonitoredWorkload(cfg, d)

	if reports != (reportingStats{}) {
		t.Fatalf("unexpected reports: %+v", reports)
	}
}

func TestRunPeriodicDiscard(t *testing.T) {
	cfg := testWorkloadConfig(t)
	cfg.Mode = telemetry.ModeDiscard
	cfg.Directory = filepath.Join(t.TempDir(), "unused")

	d, err := newWorkloadDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	var monitor telemetry.SaturationMonitor
	var reports reportingStats

	reportPeriodic(d, &monitor, &reports)

	stats := d.Stats()

	if reports.PeriodicAttempted != 1 ||
		reports.PeriodicAccepted != 1 ||
		reports.SaturationAttempted != 0 ||
		stats.LogsDiscarded != 1 {

		t.Fatalf(
			"unexpected reports=%+v stats=%+v",
			reports, stats,
		)
	}
}
