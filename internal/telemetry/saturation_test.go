package telemetry

import (
	"math"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

type saturationTestReporter struct {
	logs   []logging.LogEvent
	accept bool
}

func (r *saturationTestReporter) TryLog(
	event logging.LogEvent,
) bool {
	r.logs = append(r.logs, event)
	return r.accept
}

func (r *saturationTestReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	return r.accept
}

func TestCounterDelta(t *testing.T) {
	tests := []struct {
		name     string
		current  uint64
		previous uint64
		want     uint64
	}{
		{"zero", 0, 0, 0},
		{"unchanged", 100, 100, 0},
		{"increase", 120, 100, 20},
		{"regression", 10, 100, 0},
		{"reset", 0, 100, 0},
		{"maximum", math.MaxUint64, 0, math.MaxUint64},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := counterDelta(tt.current, tt.previous)

			if got != tt.want {
				t.Errorf(
					"counterDelta(%d, %d) = %d; want %d",
					tt.current,
					tt.previous,
					got,
					tt.want,
				)
			}
		})
	}
}

func TestSaturationMonitorObserve(t *testing.T) {
	var monitor SaturationMonitor

	tests := []struct {
		name  string
		stats Stats
		want  SaturationDelta
	}{
		{
			name: "healthy",
		},
		{
			name: "first_drops",
			stats: Stats{
				LogsDropped:   120,
				ErrorsDropped: 3,
			},
			want: SaturationDelta{120, 3, 120, 3},
		},
		{
			name: "unchanged",
			stats: Stats{
				LogsDropped:   120,
				ErrorsDropped: 3,
			},
			want: SaturationDelta{0, 0, 120, 3},
		},
		{
			name: "log_increase",
			stats: Stats{
				LogsDropped:   150,
				ErrorsDropped: 3,
			},
			want: SaturationDelta{30, 0, 150, 3},
		},
		{
			name: "error_increase",
			stats: Stats{
				LogsDropped:   150,
				ErrorsDropped: 8,
			},
			want: SaturationDelta{0, 5, 150, 8},
		},
		{
			name:  "counter_reset",
			stats: Stats{},
			want:  SaturationDelta{},
		},
		{
			name: "after_reset",
			stats: Stats{
				LogsDropped:   4,
				ErrorsDropped: 2,
			},
			want: SaturationDelta{4, 2, 4, 2},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := monitor.Observe(tt.stats)

			if got != tt.want {
				t.Errorf("got %+v; want %+v", got, tt.want)
			}

			wantDrops := tt.want.LogsDropped > 0 ||
				tt.want.ErrorsDropped > 0

			if got.HasDrops() != wantDrops {
				t.Errorf(
					"HasDrops() = %t; want %t",
					got.HasDrops(),
					wantDrops,
				)
			}
		})
	}
}

func TestSaturationMonitorCheck(t *testing.T) {
	var monitor SaturationMonitor

	reporter := &saturationTestReporter{
		accept: true,
	}

	attempted, accepted := monitor.Check(
		Stats{},
		reporter,
	)

	if attempted || accepted || len(reporter.logs) != 0 {
		t.Fatal("healthy interval generated a warning")
	}

	stats := Stats{
		LogsDropped:   120,
		ErrorsDropped: 3,
	}

	attempted, accepted = monitor.Check(stats, reporter)

	if !attempted || !accepted {
		t.Fatal("expected accepted saturation warning")
	}

	if len(reporter.logs) != 1 {
		t.Fatalf("expected one warning; got %d", len(reporter.logs))
	}

	event := reporter.logs[0]

	if event.Level != logging.WARN {
		t.Errorf("unexpected warning level: %s", event.Level)
	}

	if event.Component != "telemetry" {
		t.Errorf("unexpected component: %s", event.Component)
	}

	if event.Timestamp.IsZero() {
		t.Error("warning timestamp is missing")
	}

	want := "diagnostic saturation: " +
		"interval_logs_dropped=120 " +
		"interval_errors_dropped=3 " +
		"total_logs_dropped=120 " +
		"total_errors_dropped=3"

	if event.Message != want {
		t.Errorf("got %q; want %q", event.Message, want)
	}

	attempted, accepted = monitor.Check(stats, reporter)

	if attempted || accepted || len(reporter.logs) != 1 {
		t.Fatal("historical drops generated another warning")
	}
}

func TestSaturationMonitorRejectedWarning(t *testing.T) {
	var monitor SaturationMonitor

	reporter := &saturationTestReporter{
		accept: false,
	}

	stats := Stats{
		LogsDropped:   120,
		ErrorsDropped: 3,
	}

	attempted, accepted := monitor.Check(stats, reporter)

	if !attempted || accepted {
		t.Fatal("expected attempted but rejected warning")
	}

	attempted, accepted = monitor.Check(stats, reporter)

	if attempted || accepted || len(reporter.logs) != 1 {
		t.Fatal("rejected warning was immediately retried")
	}

	reporter.accept = true
	stats.LogsDropped++

	attempted, accepted = monitor.Check(stats, reporter)

	if !attempted || !accepted {
		t.Fatal("expected warning for newly observed drop")
	}

	if len(reporter.logs) != 2 {
		t.Fatalf("expected two warning attempts; got %d", len(reporter.logs))
	}

	want := "diagnostic saturation: " +
		"interval_logs_dropped=1 " +
		"interval_errors_dropped=0 " +
		"total_logs_dropped=121 " +
		"total_errors_dropped=3"

	if reporter.logs[1].Message != want {
		t.Errorf(
			"got %q; want %q",
			reporter.logs[1].Message,
			want,
		)
	}
}

func TestSaturationMonitorSustainedDrops(t *testing.T) {
	var monitor SaturationMonitor

	reporter := &saturationTestReporter{
		accept: true,
	}

	const intervals = 100

	for i := uint64(1); i <= intervals; i++ {
		stats := Stats{
			LogsDropped:   i * 120,
			ErrorsDropped: i * 3,
		}

		attempted, accepted := monitor.Check(stats, reporter)

		if !attempted || !accepted {
			t.Fatalf("interval %d: expected accepted warning", i)
		}
	}

	if len(reporter.logs) != intervals {
		t.Fatalf(
			"got %d warnings; want %d",
			len(reporter.logs),
			intervals,
		)
	}

	want := "diagnostic saturation: " +
		"interval_logs_dropped=120 " +
		"interval_errors_dropped=3 " +
		"total_logs_dropped=12000 " +
		"total_errors_dropped=300"

	if reporter.logs[intervals-1].Message != want {
		t.Errorf(
			"got %q; want %q",
			reporter.logs[intervals-1].Message,
			want,
		)
	}
}

func TestFormatSaturationWarning(t *testing.T) {
	delta := SaturationDelta{
		LogsDropped:        12,
		ErrorsDropped:      4,
		TotalLogsDropped:   150,
		TotalErrorsDropped: 20,
	}

	want := "diagnostic saturation: " +
		"interval_logs_dropped=12 " +
		"interval_errors_dropped=4 " +
		"total_logs_dropped=150 " +
		"total_errors_dropped=20"

	if got := FormatSaturationWarning(delta); got != want {
		t.Errorf("got %q; want %q", got, want)
	}
}
