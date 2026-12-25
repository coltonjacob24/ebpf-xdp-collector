package main

import (
	"errors"
	"os"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func TestDiagnosticsAccountingFile(t *testing.T) {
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

	// Submit through the application diagnostics methods.
	d.Log(logging.DEBUG, "test", "filtered debug")
	d.Log(logging.INFO, "test", "accepted info")
	d.Log(logging.WARN, "test", "accepted warning")

	if d.Log("INVALID", "test", "invalid") {
		t.Error("invalid log level accepted")
	}

	d.Error(
		apperrors.Recoverable,
		"test",
		"accounting",
		errors.New("application error"),
	)

	// Submit through the interface used by InfluxDB.
	reporter := d.Reporter()

	reporter.TryLog(logging.NewEvent(
		logging.DEBUG, "influx", "filtered batch",
	))

	reporter.TryLog(logging.NewEvent(
		logging.INFO, "influx", "accepted batch",
	))

	reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"influx",
		"write_batch",
		errors.New("database error"),
	))

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	stats := d.Stats()

	if stats.LogsAttempted != 6 ||
		stats.LogsFiltered != 2 ||
		stats.LogsInvalid != 1 ||
		stats.LogsForwarded != 3 ||
		stats.LogsAccepted != 3 ||
		stats.LogsWritten != 3 ||
		stats.LogsDiscarded != 0 {
		t.Errorf("incorrect log accounting: %+v", stats)
	}

	if stats.ErrorsAttempted != 2 ||
		stats.ErrorsForwarded != 2 ||
		stats.ErrorsAccepted != 2 ||
		stats.ErrorsWritten != 2 ||
		stats.ErrorsDiscarded != 0 {
		t.Errorf("incorrect error accounting: %+v", stats)
	}

	if stats.LogsDropped != 0 ||
		stats.ErrorsDropped != 0 ||
		stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		t.Errorf("unexpected diagnostic loss: %+v", stats)
	}

	t.Logf("File mode accounting: %+v", stats)
}

func TestDiagnosticsAccountingDiscard(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.Telemetry.Mode = config.TelemetryDiscard

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	d.Log(logging.DEBUG, "test", "filtered")
	d.Log(logging.INFO, "test", "discarded")
	d.Log(logging.WARN, "test", "discarded")

	if d.Log("INVALID", "test", "invalid") {
		t.Error("invalid log level accepted")
	}

	d.Error(
		apperrors.Recoverable,
		"test",
		"discard",
		errors.New("discarded error"),
	)

	reporter := d.Reporter()

	reporter.TryLog(logging.NewEvent(
		logging.INFO, "influx", "discarded batch",
	))

	reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"influx",
		"write_batch",
		errors.New("discarded database error"),
	))

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	stats := d.Stats()

	if stats.LogsAttempted != 5 ||
		stats.LogsFiltered != 1 ||
		stats.LogsInvalid != 1 ||
		stats.LogsForwarded != 3 ||
		stats.LogsDiscarded != 3 {
		t.Errorf("incorrect log accounting: %+v", stats)
	}

	if stats.ErrorsAttempted != 2 ||
		stats.ErrorsForwarded != 2 ||
		stats.ErrorsDiscarded != 2 {
		t.Errorf("incorrect error accounting: %+v", stats)
	}

	if stats.LogsAccepted != 0 ||
		stats.ErrorsAccepted != 0 ||
		stats.LogsWritten != 0 ||
		stats.ErrorsWritten != 0 {
		t.Errorf("discard mode used file manager: %+v", stats)
	}

	for _, path := range []string{
		cfg.Telemetry.LogFile,
		cfg.Telemetry.ErrorFile,
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("discard mode created file: %s", path)
		}
	}

	t.Logf("Discard mode accounting: %+v", stats)
}

func TestDiagnosticsAccountingAfterClose(t *testing.T) {
	cfg := diagnosticTestConfig(t)

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if d.Log(logging.INFO, "test", "late log") {
		t.Error("closed manager accepted log")
	}

	if d.Error(
		apperrors.Recoverable,
		"test",
		"late",
		errors.New("late error"),
	) {
		t.Error("closed manager accepted error")
	}

	stats := d.Stats()

	if stats.LogsAttempted != 1 ||
		stats.LogsForwarded != 1 ||
		stats.LogsRejected != 1 ||
		stats.LogsAccepted != 0 {
		t.Errorf("incorrect log rejection accounting: %+v", stats)
	}

	if stats.ErrorsAttempted != 1 ||
		stats.ErrorsForwarded != 1 ||
		stats.ErrorsRejected != 1 ||
		stats.ErrorsAccepted != 0 {
		t.Errorf("incorrect error rejection accounting: %+v", stats)
	}

	t.Logf("Post-shutdown accounting: %+v", stats)
}
