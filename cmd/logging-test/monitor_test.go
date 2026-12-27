package main

import (
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

type monitorTestReporter struct {
	events []logging.LogEvent
	accept bool
}

func (r *monitorTestReporter) TryLog(
	event logging.LogEvent,
) bool {
	r.events = append(r.events, event)
	return r.accept
}

func (r *monitorTestReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	return r.accept
}

func TestReportSaturationRecovery(t *testing.T) {
	var monitor telemetry.SaturationMonitor
	var reports reportingStats

	reporter := &monitorTestReporter{}

	stages := []struct {
		name          string
		logsDropped   uint64
		errorsDropped uint64
		accept        bool
		wantAttempted uint64
		wantAccepted  uint64
	}{
		{
			"healthy",
			0, 0, true,
			0, 0,
		},
		{
			"first_saturation",
			100, 50, true,
			1, 1,
		},
		{
			"first_recovery",
			100, 50, true,
			1, 1,
		},
		{
			"rejected_warning",
			140, 65, false,
			2, 1,
		},
		{
			"no_immediate_retry",
			140, 65, true,
			2, 1,
		},
		{
			"error_only_saturation",
			140, 75, true,
			3, 2,
		},
		{
			"final_recovery",
			140, 75, true,
			3, 2,
		},
	}

	for _, stage := range stages {
		t.Run(stage.name, func(t *testing.T) {
			reporter.accept = stage.accept

			snapshot := telemetry.Stats{
				LogsDropped:   stage.logsDropped,
				ErrorsDropped: stage.errorsDropped,
			}

			reportSaturation(
				snapshot,
				reporter,
				&monitor,
				&reports,
			)

			if reports.SaturationAttempted !=
				stage.wantAttempted {
				t.Errorf(
					"attempted=%d; want %d",
					reports.SaturationAttempted,
					stage.wantAttempted,
				)
			}

			if reports.SaturationAccepted !=
				stage.wantAccepted {
				t.Errorf(
					"accepted=%d; want %d",
					reports.SaturationAccepted,
					stage.wantAccepted,
				)
			}

			if uint64(len(reporter.events)) !=
				stage.wantAttempted {
				t.Errorf(
					"recorded events=%d; want %d",
					len(reporter.events),
					stage.wantAttempted,
				)
			}

			if reports.PeriodicAttempted != 0 ||
				reports.PeriodicAccepted != 0 {
				t.Error(
					"saturation reporting modified periodic counters",
				)
			}
		})
	}

	expectedMessages := []string{
		"diagnostic saturation: " +
			"interval_logs_dropped=100 " +
			"interval_errors_dropped=50 " +
			"total_logs_dropped=100 " +
			"total_errors_dropped=50",

		"diagnostic saturation: " +
			"interval_logs_dropped=40 " +
			"interval_errors_dropped=15 " +
			"total_logs_dropped=140 " +
			"total_errors_dropped=65",

		"diagnostic saturation: " +
			"interval_logs_dropped=0 " +
			"interval_errors_dropped=10 " +
			"total_logs_dropped=140 " +
			"total_errors_dropped=75",
	}

	if len(reporter.events) != len(expectedMessages) {
		t.Fatalf(
			"recorded events=%d; want %d",
			len(reporter.events),
			len(expectedMessages),
		)
	}

	for i, event := range reporter.events {
		if event.Level != logging.WARN {
			t.Errorf(
				"event %d: unexpected level %s",
				i, event.Level,
			)
		}

		if event.Component != "telemetry" {
			t.Errorf(
				"event %d: unexpected component %s",
				i, event.Component,
			)
		}

		if event.Timestamp.IsZero() {
			t.Errorf(
				"event %d: missing timestamp",
				i,
			)
		}

		if event.Message != expectedMessages[i] {
			t.Errorf(
				"event %d: got %q; want %q",
				i,
				event.Message,
				expectedMessages[i],
			)
		}
	}

	if reports.totalAttempts() != 3 {
		t.Errorf(
			"total attempts=%d; want 3",
			reports.totalAttempts(),
		)
	}
}

func TestReportSaturationPreservesPeriodicCounters(
	t *testing.T,
) {
	var monitor telemetry.SaturationMonitor

	reports := reportingStats{
		PeriodicAttempted: 10,
		PeriodicAccepted:  7,
	}

	reporter := &monitorTestReporter{
		accept: true,
	}

	reportSaturation(
		telemetry.Stats{
			LogsDropped: 25,
		},
		reporter,
		&monitor,
		&reports,
	)

	want := reportingStats{
		PeriodicAttempted:   10,
		PeriodicAccepted:    7,
		SaturationAttempted: 1,
		SaturationAccepted:  1,
	}

	if reports != want {
		t.Errorf(
			"got %+v; want %+v",
			reports,
			want,
		)
	}

	if reports.totalAttempts() != 11 {
		t.Errorf(
			"total attempts=%d; want 11",
			reports.totalAttempts(),
		)
	}
}
