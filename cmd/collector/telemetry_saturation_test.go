package main

import (
	"os"
	"strings"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// saturationTestReporter records submission attempts.
//
// It is intentionally single-threaded because the
// saturation monitor has single-goroutine ownership.
type saturationTestReporter struct {
	logs   []logging.LogEvent
	reject bool
}

func (r *saturationTestReporter) TryLog(
	event logging.LogEvent,
) bool {
	r.logs = append(r.logs, event)

	return !r.reject
}

func (r *saturationTestReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	return !r.reject
}

var _ telemetry.Reporter = (*saturationTestReporter)(nil)

func TestCounterDelta(t *testing.T) {
	tests := []struct {
		name     string
		current  uint64
		previous uint64
		expected uint64
	}{
		{"zero", 0, 0, 0},
		{"unchanged", 100, 100, 0},
		{"increase", 150, 100, 50},
		{"regression", 3, 500, 0},
		{"reset", 0, 500, 0},
		{"maximum", ^uint64(0), 0, ^uint64(0)},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := counterDelta(
				tt.current,
				tt.previous,
			)

			if got != tt.expected {
				t.Errorf(
					"got %d, expected %d",
					got,
					tt.expected,
				)
			}
		})
	}
}

func TestSaturationMonitorNoDrops(t *testing.T) {
	var monitor saturationMonitor

	reporter := &saturationTestReporter{}

	attempted, accepted := monitor.Check(
		telemetry.Stats{},
		reporter,
	)

	if attempted || accepted {
		t.Fatal("unexpected warning")
	}

	if len(reporter.logs) != 0 {
		t.Fatal("unexpected log submission")
	}
}

func TestSaturationMonitorChannelDrops(t *testing.T) {
	tests := []struct {
		name   string
		logs   uint64
		errors uint64
	}{
		{"logs_only", 120, 0},
		{"errors_only", 0, 3},
		{"both_channels", 120, 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var monitor saturationMonitor

			reporter := &saturationTestReporter{}

			attempted, accepted := monitor.Check(
				telemetry.Stats{
					LogsDropped:   tt.logs,
					ErrorsDropped: tt.errors,
				},
				reporter,
			)

			if !attempted || !accepted {
				t.Fatal("expected accepted warning")
			}

			if len(reporter.logs) != 1 {
				t.Fatalf(
					"expected one warning, got %d",
					len(reporter.logs),
				)
			}

			event := reporter.logs[0]

			if event.Level != logging.WARN ||
				event.Component != "telemetry" ||
				event.Timestamp.IsZero() {
				t.Errorf(
					"unexpected warning event: %+v",
					event,
				)
			}

			expected := formatSaturationWarning(
				saturationDelta{
					LogsDropped:        tt.logs,
					ErrorsDropped:      tt.errors,
					TotalLogsDropped:   tt.logs,
					TotalErrorsDropped: tt.errors,
				},
			)

			if event.Message != expected {
				t.Errorf(
					"unexpected warning: %s",
					event.Message,
				)
			}

			t.Log(event.Message)
		})
	}
}

func TestSaturationMonitorHistoricalDrops(t *testing.T) {
	var monitor saturationMonitor

	reporter := &saturationTestReporter{}

	stats := telemetry.Stats{
		LogsDropped:   120,
		ErrorsDropped: 3,
	}

	attempted, accepted := monitor.Check(
		stats,
		reporter,
	)

	if !attempted || !accepted {
		t.Fatal("initial warning was not accepted")
	}

	for i := 0; i < 100; i++ {
		attempted, accepted = monitor.Check(
			stats,
			reporter,
		)

		if attempted || accepted {
			t.Fatal("historical losses repeated")
		}
	}

	if len(reporter.logs) != 1 {
		t.Fatalf(
			"expected one warning, got %d",
			len(reporter.logs),
		)
	}
}

func TestSaturationMonitorSustainedDrops(t *testing.T) {
	var monitor saturationMonitor

	reporter := &saturationTestReporter{}

	for i := uint64(1); i <= 100; i++ {
		attempted, accepted := monitor.Check(
			telemetry.Stats{
				LogsDropped:   i * 120,
				ErrorsDropped: i * 3,
			},
			reporter,
		)

		if !attempted || !accepted {
			t.Fatalf(
				"warning failed at interval %d",
				i,
			)
		}
	}

	if len(reporter.logs) != 100 {
		t.Fatalf(
			"expected 100 warnings, got %d",
			len(reporter.logs),
		)
	}

	expected := "diagnostic saturation: " +
		"interval_logs_dropped=120 " +
		"interval_errors_dropped=3 " +
		"total_logs_dropped=12000 " +
		"total_errors_dropped=300"

	if reporter.logs[99].Message != expected {
		t.Errorf(
			"unexpected final warning: %s",
			reporter.logs[99].Message,
		)
	}

	t.Log(reporter.logs[99].Message)
}

func TestSaturationMonitorRejectedWarning(t *testing.T) {
	var monitor saturationMonitor

	reporter := &saturationTestReporter{
		reject: true,
	}

	stats := telemetry.Stats{
		LogsDropped:   120,
		ErrorsDropped: 3,
	}

	attempted, accepted := monitor.Check(
		stats,
		reporter,
	)

	if !attempted || accepted {
		t.Fatal("expected rejected warning")
	}

	if len(reporter.logs) != 1 {
		t.Fatal("warning was retried")
	}

	// Historical losses must not be reported again,
	// even though the original warning was rejected.
	attempted, accepted = monitor.Check(
		stats,
		reporter,
	)

	if attempted || accepted {
		t.Fatal("rejected warning was retried")
	}

	// Simulate the failed warning itself contributing
	// one additional log-channel drop.
	stats.LogsDropped++

	reporter.reject = false

	attempted, accepted = monitor.Check(
		stats,
		reporter,
	)

	if !attempted || !accepted {
		t.Fatal("expected new warning")
	}

	if len(reporter.logs) != 2 {
		t.Fatal("unexpected warning attempt count")
	}

	expected := "diagnostic saturation: " +
		"interval_logs_dropped=1 " +
		"interval_errors_dropped=0 " +
		"total_logs_dropped=121 " +
		"total_errors_dropped=3"

	if reporter.logs[1].Message != expected {
		t.Errorf(
			"unexpected recovery warning: %s",
			reporter.logs[1].Message,
		)
	}

	t.Log(reporter.logs[1].Message)
}

func TestSaturationMonitorCounterRegression(t *testing.T) {
	var monitor saturationMonitor

	reporter := &saturationTestReporter{}

	monitor.Check(
		telemetry.Stats{
			LogsDropped:   500,
			ErrorsDropped: 100,
		},
		reporter,
	)

	attempted, accepted := monitor.Check(
		telemetry.Stats{
			LogsDropped:   3,
			ErrorsDropped: 1,
		},
		reporter,
	)

	if attempted || accepted {
		t.Fatal("counter regression generated warning")
	}

	attempted, accepted = monitor.Check(
		telemetry.Stats{
			LogsDropped:   8,
			ErrorsDropped: 3,
		},
		reporter,
	)

	if !attempted || !accepted {
		t.Fatal("expected warning after regression")
	}

	expected := "diagnostic saturation: " +
		"interval_logs_dropped=5 " +
		"interval_errors_dropped=2 " +
		"total_logs_dropped=8 " +
		"total_errors_dropped=3"

	if len(reporter.logs) != 2 ||
		reporter.logs[1].Message != expected {
		t.Fatalf(
			"unexpected warnings: %+v",
			reporter.logs,
		)
	}
}

func TestFormatSaturationWarning(t *testing.T) {
	delta := saturationDelta{
		LogsDropped:        120,
		ErrorsDropped:      3,
		TotalLogsDropped:   240,
		TotalErrorsDropped: 6,
	}

	expected := "diagnostic saturation: " +
		"interval_logs_dropped=120 " +
		"interval_errors_dropped=3 " +
		"total_logs_dropped=240 " +
		"total_errors_dropped=6"

	got := formatSaturationWarning(delta)

	if got != expected {
		t.Errorf(
			"got %q, expected %q",
			got,
			expected,
		)
	}

	if strings.ContainsAny(got, "\r\n") {
		t.Fatal("warning contains a line break")
	}
}

func TestSaturationMonitorWarnLevel(t *testing.T) {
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

	var monitor saturationMonitor

	// INFO reports should be suppressed.
	if !reportTelemetryStats(d, "periodic") {
		t.Fatal("filtered report returned false")
	}

	// Inject a synthetic loss snapshot while using
	// the actual configured diagnostic reporter.
	attempted, accepted := monitor.Check(
		telemetry.Stats{
			LogsDropped:   120,
			ErrorsDropped: 3,
		},
		d.Reporter(),
	)

	if !attempted || !accepted {
		t.Fatal("WARN submission failed")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(cfg.Telemetry.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	output := string(data)

	if !strings.Contains(
		output,
		"[WARN] [telemetry] diagnostic saturation:",
	) {
		t.Fatalf("missing warning: %s", output)
	}

	if strings.Contains(output, "[INFO]") {
		t.Fatal("INFO record bypassed filtering")
	}

	stats := d.Stats()

	if stats.LogsAttempted != 2 ||
		stats.LogsFiltered != 1 ||
		stats.LogsForwarded != 1 ||
		stats.LogsAccepted != 1 ||
		stats.LogsWritten != 1 {
		t.Errorf("unexpected accounting: %+v", stats)
	}

	t.Log(output)
}

func TestReportSaturationFile(t *testing.T) {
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

	var monitor saturationMonitor

	attempted, accepted := reportSaturation(
		d,
		&monitor,
	)

	if attempted || accepted {
		t.Fatal("unexpected saturation warning")
	}

	if err := d.Close(); err != nil {
		t.Fatal(err)
	}

	if stats := d.Stats(); stats.LogsAttempted != 0 {
		t.Errorf("unexpected accounting: %+v", stats)
	}
}

func TestReportSaturationDiscard(t *testing.T) {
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

	var monitor saturationMonitor

	for i := 0; i < 100; i++ {
		attempted, accepted := reportSaturation(
			d,
			&monitor,
		)

		if attempted || accepted {
			t.Fatal("discard mode generated warning")
		}
	}

	if stats := d.Stats(); stats.LogsAttempted != 0 {
		t.Errorf("unexpected accounting: %+v", stats)
	}

	for _, path := range []string{
		cfg.Telemetry.LogFile,
		cfg.Telemetry.ErrorFile,
	} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf(
				"discard mode created file: %s",
				path,
			)
		}
	}
}
