package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func TestFormatTelemetryStats(t *testing.T) {
	stats := telemetry.Stats{
		LogsAttempted:      1,
		LogsFiltered:       2,
		LogsInvalid:        3,
		LogsForwarded:      4,
		LogsDiscarded:      5,
		LogsAccepted:       6,
		LogsDropped:        7,
		LogsRejected:       8,
		LogsReceived:       9,
		LogsWritten:        10,
		LogWriteErrors:     11,
		LogQueueDepth:      12,
		LogQueueCapacity:   13,
		LogQueuePeak:       14,
		ErrorsAttempted:    15,
		ErrorsForwarded:    16,
		ErrorsDiscarded:    17,
		ErrorsAccepted:     18,
		ErrorsDropped:      19,
		ErrorsRejected:     20,
		ErrorsReceived:     21,
		ErrorsWritten:      22,
		ErrorWriteErrors:   23,
		ErrorQueueDepth:    24,
		ErrorQueueCapacity: 25,
		ErrorQueuePeak:     26,
		Closed:             true,
		Finished:           false,
	}

	expected := "periodic " +
		"logs_attempted=1 " +
		"logs_filtered=2 " +
		"logs_invalid=3 " +
		"logs_forwarded=4 " +
		"logs_discarded=5 " +
		"logs_accepted=6 " +
		"logs_dropped=7 " +
		"logs_rejected=8 " +
		"logs_received=9 " +
		"logs_written=10 " +
		"log_write_errors=11 " +
		"log_queue_depth=12 " +
		"log_queue_capacity=13 " +
		"log_queue_peak=14 " +
		"errors_attempted=15 " +
		"errors_forwarded=16 " +
		"errors_discarded=17 " +
		"errors_accepted=18 " +
		"errors_dropped=19 " +
		"errors_rejected=20 " +
		"errors_received=21 " +
		"errors_written=22 " +
		"error_write_errors=23 " +
		"error_queue_depth=24 " +
		"error_queue_capacity=25 " +
		"error_queue_peak=26 " +
		"closed=true " +
		"finished=false"

	got := telemetry.FormatStats("periodic", stats)

	if got != expected {
		t.Fatalf(
			"unexpected output:\ngot:  %s\nwant: %s",
			got,
			expected,
		)
	}

	if strings.ContainsAny(got, "\r\n") {
		t.Fatal("report contains a line break")
	}

	if fields := strings.Fields(got); len(fields) != 29 {
		t.Fatalf("unexpected field count: %d", len(fields))
	}

	t.Logf("Formatted telemetry: %s", got)
}

func TestFormatTelemetryStatsZero(t *testing.T) {
	got := telemetry.FormatStats(
		"periodic",
		telemetry.Stats{},
	)

	fields := strings.Fields(got)

	if len(fields) != 29 {
		t.Fatalf("unexpected field count: %d", len(fields))
	}

	if fields[0] != "periodic" {
		t.Fatalf("unexpected label: %q", fields[0])
	}

	for _, field := range fields[1:] {
		key, value, ok := strings.Cut(field, "=")

		if !ok || key == "" {
			t.Fatalf("invalid field: %q", field)
		}

		switch key {
		case "closed", "finished":
			if value != "false" {
				t.Errorf("unexpected lifecycle field: %s", field)
			}

		default:
			if value != "0" {
				t.Errorf("unexpected nonzero field: %s", field)
			}
		}
	}

	t.Logf("Zero-valued telemetry: %s", got)
}

func TestReportTelemetryStatsFile(t *testing.T) {
	cfg := diagnosticTestConfig(t)

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})

	if !d.Log(logging.DEBUG, "test", "filtered debug") {
		t.Fatal("filtered submission returned false")
	}

	if !d.Log(logging.INFO, "test", "accepted info") {
		t.Fatal("initial log rejected")
	}

	if !d.Error(
		apperrors.Recoverable,
		"test",
		"reporting",
		errors.New("test error"),
	) {
		t.Fatal("initial error rejected")
	}

	if !reportTelemetryStats(d, "periodic") {
		t.Fatal("telemetry report rejected")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(cfg.Telemetry.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	lines := strings.Split(
		strings.TrimSpace(string(data)),
		"\n",
	)

	if len(lines) != 2 {
		t.Fatalf("expected 2 log records, got %d", len(lines))
	}

	report := lines[1]

	expectedFields := []string{
		"[INFO] [telemetry] periodic ",
		"logs_attempted=2 ",
		"logs_filtered=1 ",
		"logs_invalid=0 ",
		"logs_forwarded=1 ",
		"logs_discarded=0 ",
		"logs_accepted=1 ",
		"logs_dropped=0 ",
		"logs_rejected=0 ",
		"errors_attempted=1 ",
		"errors_forwarded=1 ",
		"errors_accepted=1 ",
		"errors_dropped=0 ",
		"closed=false ",
		"finished=false",
	}

	for _, field := range expectedFields {
		if !strings.Contains(report, field) {
			t.Errorf(
				"missing field %q in report:\n%s",
				field,
				report,
			)
		}
	}

	// The report itself must be counted only after
	// the snapshot contained within it was taken.
	stats := d.Stats()

	if stats.LogsAttempted != 3 ||
		stats.LogsFiltered != 1 ||
		stats.LogsForwarded != 2 ||
		stats.LogsAccepted != 2 ||
		stats.LogsWritten != 2 {
		t.Errorf("unexpected final log stats: %+v", stats)
	}

	if stats.ErrorsAccepted != 1 ||
		stats.ErrorsWritten != 1 {
		t.Errorf("unexpected final error stats: %+v", stats)
	}

	if !stats.Closed || !stats.Finished {
		t.Errorf("telemetry did not finish: %+v", stats)
	}

	t.Logf("Persisted telemetry report: %s", report)
	t.Logf("Final telemetry accounting: %+v", stats)
}

func TestReportTelemetryStatsFiltered(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.LogLevel = "warn"

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})

	if !reportTelemetryStats(d, "periodic") {
		t.Fatal("filtered report returned false")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	stats := d.Stats()

	if stats.LogsAttempted != 1 ||
		stats.LogsFiltered != 1 ||
		stats.LogsForwarded != 0 ||
		stats.LogsAccepted != 0 ||
		stats.LogsWritten != 0 {
		t.Errorf("unexpected filtered stats: %+v", stats)
	}

	data, err := os.ReadFile(cfg.Telemetry.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	if len(data) != 0 {
		t.Fatalf("filtered report was written: %s", data)
	}

	t.Logf("Filtered report accounting: %+v", stats)
}

func TestReportTelemetryStatsDiscard(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.Telemetry.Mode = config.TelemetryDiscard

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})

	for i := 0; i < 100; i++ {
		if !reportTelemetryStats(d, "periodic") {
			t.Fatal("discarded report returned false")
		}
	}

	stats := d.Stats()

	if stats.LogsAttempted != 100 ||
		stats.LogsForwarded != 100 ||
		stats.LogsDiscarded != 100 ||
		stats.LogsAccepted != 0 ||
		stats.LogsWritten != 0 {
		t.Errorf("unexpected discard stats: %+v", stats)
	}

	for _, path := range []string{
		cfg.Telemetry.LogFile,
		cfg.Telemetry.ErrorFile,
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("discard mode created file: %s", path)
		}
	}

	t.Logf("Discarded report accounting: %+v", stats)
}

func TestReportTelemetryStatsAfterClose(t *testing.T) {
	cfg := diagnosticTestConfig(t)

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if reportTelemetryStats(d, "periodic") {
		t.Fatal("closed manager accepted telemetry report")
	}

	stats := d.Stats()

	if stats.LogsAttempted != 1 ||
		stats.LogsForwarded != 1 ||
		stats.LogsRejected != 1 ||
		stats.LogsAccepted != 0 ||
		stats.LogsWritten != 0 {
		t.Errorf("unexpected rejection stats: %+v", stats)
	}

	if !stats.Closed || !stats.Finished {
		t.Errorf("unexpected lifecycle stats: %+v", stats)
	}

	t.Logf("Rejected report accounting: %+v", stats)
}
