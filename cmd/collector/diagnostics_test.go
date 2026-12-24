package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func diagnosticTestConfig(t *testing.T) *config.Config {
	t.Helper()

	dir := t.TempDir()

	return &config.Config{
		LogLevel: "info",

		Telemetry: config.TelemetryConfig{
			Mode: config.TelemetryFile,

			LogFile: filepath.Join(
				dir, "collector.log",
			),

			ErrorFile: filepath.Join(
				dir, "error.log",
			),

			LogChannelSize:   256,
			ErrorChannelSize: 256,
		},
	}
}

func TestDiagnosticsFileMode(t *testing.T) {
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

	if !d.Log(
		logging.INFO,
		"collector",
		"started on %s",
		"ens160",
	) {
		t.Fatal("log submission failed")
	}

	if !d.Error(
		apperrors.Recoverable,
		"collector",
		"test",
		errors.New("test failure"),
	) {
		t.Fatal("error submission failed")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	logData, err := os.ReadFile(cfg.Telemetry.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	errData, err := os.ReadFile(cfg.Telemetry.ErrorFile)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(
		string(logData),
		"[INFO] [collector] started on ens160",
	) {
		t.Errorf("unexpected log data: %s", logData)
	}

	if !strings.Contains(
		string(errData),
		"[RECOVERABLE] [collector] [test] test failure",
	) {
		t.Errorf("unexpected error data: %s", errData)
	}

	stats := d.Stats()

	if stats.LogsWritten != 1 ||
		stats.ErrorsWritten != 1 {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}

func TestDiagnosticsFiltering(t *testing.T) {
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

	d.Log(logging.DEBUG, "test", "debug message")
	d.Log(logging.INFO, "test", "info message")
	d.Log(logging.WARN, "test", "warning message")

	d.Error(
		apperrors.Recoverable,
		"test",
		"operation",
		errors.New("recoverable error"),
	)

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	stats := d.Stats()

	if stats.LogsAccepted != 1 ||
		stats.LogsWritten != 1 ||
		stats.ErrorsWritten != 1 {
		t.Errorf("unexpected statistics: %+v", stats)
	}

	data, err := os.ReadFile(cfg.Telemetry.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(data), "debug message") ||
		strings.Contains(string(data), "info message") {
		t.Fatal("filtered messages reached the log file")
	}

	if !strings.Contains(string(data), "warning message") {
		t.Fatal("warning message was not written")
	}
}

func TestDiagnosticsDiscardMode(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.Telemetry.Mode = config.TelemetryDiscard

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if !d.Log(logging.INFO, "test", "discarded") {
		t.Fatal("discard reporter rejected log")
	}

	if !d.Error(
		apperrors.Recoverable,
		"test",
		"discard",
		errors.New("discarded"),
	) {
		t.Fatal("discard reporter rejected error")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		cfg.Telemetry.LogFile,
		cfg.Telemetry.ErrorFile,
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("discard mode created file: %s", path)
		}
	}
}

func TestDiagnosticsInvalidLevel(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.LogLevel = "invalid"

	if _, err := newDiagnostics(cfg); err == nil {
		t.Fatal("expected invalid log level error")
	}
}

func TestDiagnosticsInvalidMode(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.Telemetry.Mode = "invalid"

	if _, err := newDiagnostics(cfg); err == nil {
		t.Fatal("expected invalid telemetry mode error")
	}
}

func TestDiagnosticsOpenFailure(t *testing.T) {
	cfg := diagnosticTestConfig(t)
	cfg.Telemetry.LogFile = t.TempDir()

	if _, err := newDiagnostics(cfg); err == nil {
		t.Fatal("expected file initialization error")
	}
}

func TestDiagnosticsAfterClose(t *testing.T) {
	cfg := diagnosticTestConfig(t)

	d, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if d.Log(logging.INFO, "test", "late message") {
		t.Fatal("closed diagnostics accepted log")
	}

	if d.Error(
		apperrors.Recoverable,
		"test",
		"late submission",
		errors.New("late error"),
	) {
		t.Fatal("closed diagnostics accepted error")
	}

	stats := d.Stats()

	if stats.LogsRejected != 1 ||
		stats.ErrorsRejected != 1 {
		t.Errorf("unexpected statistics: %+v", stats)
	}
}
