package main

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func validShutdownStats() telemetry.Stats {
	return telemetry.Stats{
		LogsAttempted:    100,
		LogsFiltered:     20,
		LogsInvalid:      0,
		LogsForwarded:    80,
		LogsAccepted:     80,
		LogsReceived:     80,
		LogsWritten:      80,
		LogQueueCapacity: 256,
		LogQueuePeak:     32,

		ErrorsAttempted:    10,
		ErrorsForwarded:    10,
		ErrorsAccepted:     10,
		ErrorsReceived:     10,
		ErrorsWritten:      10,
		ErrorQueueCapacity: 128,
		ErrorQueuePeak:     8,

		Closed:   true,
		Finished: true,
	}
}

func TestReconciles(t *testing.T) {
	max := ^uint64(0)

	tests := []struct {
		name       string
		total      uint64
		components []uint64
		want       bool
	}{
		{"zero", 0, nil, true},
		{"exact", 100, []uint64{20, 30, 50}, true},
		{"under", 100, []uint64{20, 30}, false},
		{"over", 100, []uint64{60, 50}, false},
		{"maximum", max, []uint64{max - 1, 1}, true},
		{"overflow", 0, []uint64{max, 1}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := reconciles(
				tt.total,
				tt.components...,
			)

			if got != tt.want {
				t.Fatalf(
					"reconciles=%t; want %t",
					got,
					tt.want,
				)
			}
		})
	}
}

func TestValidateTelemetryAccountingFile(t *testing.T) {
	stats := validShutdownStats()

	if err := validateTelemetryAccounting(
		config.TelemetryFile,
		stats,
		true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestValidateTelemetryAccountingLosses(t *testing.T) {
	stats := validShutdownStats()

	stats.LogsAccepted = 65
	stats.LogsDropped = 10
	stats.LogsRejected = 5
	stats.LogsReceived = 65
	stats.LogsWritten = 60
	stats.LogWriteErrors = 5

	stats.ErrorsAccepted = 7
	stats.ErrorsDropped = 2
	stats.ErrorsRejected = 1
	stats.ErrorsReceived = 7
	stats.ErrorsWritten = 6
	stats.ErrorWriteErrors = 1

	if err := validateTelemetryAccounting(
		config.TelemetryFile,
		stats,
		true,
	); err != nil {
		t.Fatalf(
			"accounted losses must not invalidate accounting: %v",
			err,
		)
	}
}

func TestValidateTelemetryAccountingDiscard(t *testing.T) {
	stats := telemetry.Stats{
		LogsAttempted:   100,
		LogsFiltered:    20,
		LogsInvalid:     5,
		LogsForwarded:   75,
		LogsDiscarded:   75,
		ErrorsAttempted: 10,
		ErrorsForwarded: 10,
		ErrorsDiscarded: 10,
	}

	if err := validateTelemetryAccounting(
		config.TelemetryDiscard,
		stats,
		true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestValidateTelemetryAccountingViolations(t *testing.T) {
	tests := []struct {
		name   string
		change func(*telemetry.Stats)
		want   string
	}{
		{
			"log_attempts",
			func(s *telemetry.Stats) {
				s.LogsAttempted++
			},
			"log attempt accounting mismatch",
		},
		{
			"error_attempts",
			func(s *telemetry.Stats) {
				s.ErrorsAttempted++
			},
			"error attempt accounting mismatch",
		},
		{
			"log_forwarding",
			func(s *telemetry.Stats) {
				s.LogsDropped++
			},
			"log forwarding accounting mismatch",
		},
		{
			"error_forwarding",
			func(s *telemetry.Stats) {
				s.ErrorsDropped++
			},
			"error forwarding accounting mismatch",
		},
		{
			"log_drain",
			func(s *telemetry.Stats) {
				s.LogsReceived--
			},
			"accepted log events were not fully drained",
		},
		{
			"error_drain",
			func(s *telemetry.Stats) {
				s.ErrorsReceived--
			},
			"accepted error events were not fully drained",
		},
		{
			"log_consumer",
			func(s *telemetry.Stats) {
				s.LogsWritten--
			},
			"log consumer accounting mismatch",
		},
		{
			"error_consumer",
			func(s *telemetry.Stats) {
				s.ErrorsWritten--
			},
			"error consumer accounting mismatch",
		},
		{
			"log_queue",
			func(s *telemetry.Stats) {
				s.LogQueueDepth = 1
			},
			"log queue is not empty",
		},
		{
			"error_queue",
			func(s *telemetry.Stats) {
				s.ErrorQueueDepth = 1
			},
			"error queue is not empty",
		},
		{
			"not_closed",
			func(s *telemetry.Stats) {
				s.Closed = false
			},
			"telemetry manager is not closed",
		},
		{
			"not_finished",
			func(s *telemetry.Stats) {
				s.Finished = false
			},
			"telemetry manager has not finished",
		},
		{
			"unexpected_discard",
			func(s *telemetry.Stats) {
				s.LogsDiscarded++
			},
			"unexpected intentional discards",
		},
		{
			"log_peak",
			func(s *telemetry.Stats) {
				s.LogQueuePeak = 257
			},
			"invalid log queue capacity or peak",
		},
		{
			"error_peak",
			func(s *telemetry.Stats) {
				s.ErrorQueuePeak = 129
			},
			"invalid error queue capacity or peak",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := validShutdownStats()
			tt.change(&stats)

			err := validateTelemetryAccounting(
				config.TelemetryFile,
				stats,
				true,
			)

			if err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf(
					"error=%v; want %q",
					err,
					tt.want,
				)
			}
		})
	}
}

func TestValidateTelemetryAccountingActiveProducers(
	t *testing.T,
) {
	err := validateTelemetryAccounting(
		config.TelemetryFile,
		validShutdownStats(),
		false,
	)

	if err == nil ||
		!strings.Contains(
			err.Error(),
			"diagnostic producers may still be active",
		) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateTelemetryAccountingInvalidMode(
	t *testing.T,
) {
	err := validateTelemetryAccounting(
		config.TelemetryMode("invalid"),
		telemetry.Stats{},
		true,
	)

	if err == nil {
		t.Fatal("expected unsupported mode error")
	}
}

func TestReportTelemetryShutdownFile(t *testing.T) {
	cfg := diagnosticTestConfig(t)

	diag, err := newDiagnostics(cfg)
	if err != nil {
		t.Fatal(err)
	}

	diag.Log(logging.DEBUG, "test", "filtered")

	if !diag.Log(logging.INFO, "test", "accepted") {
		t.Fatal("log submission rejected")
	}

	if !diag.Error(
		apperrors.Recoverable,
		"test",
		"shutdown",
		errors.New("test error"),
	) {
		t.Fatal("error submission rejected")
	}

	if err := diag.Close(); err != nil {
		t.Fatal(err)
	}

	before := diag.Stats()

	var output bytes.Buffer

	err = reportTelemetryShutdown(
		&output,
		config.TelemetryFile,
		before,
		true,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	after := diag.Stats()

	if before != after {
		t.Fatal("shutdown summary modified telemetry counters")
	}

	for _, want := range []string{
		"[INFO] [telemetry] shutdown",
		"mode=file",
		"accounting_valid=true",
		"producers_stopped=true",
		"telemetry_close_ok=true",
		"logs_attempted=2",
		"logs_filtered=1",
		"logs_written=1",
		"errors_written=1",
		"closed=true",
		"finished=true",
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf(
				"missing %q in %s",
				want,
				output.String(),
			)
		}
	}

	if strings.Count(output.String(), "\n") != 1 {
		t.Fatal("expected exactly one summary record")
	}

	t.Log(output.String())
}

func TestReportTelemetryShutdownOutcomes(t *testing.T) {
	tests := []struct {
		name             string
		change           func(*telemetry.Stats)
		producersStopped bool
		closeErr         error
		wantLevel        string
		wantError        bool
	}{
		{
			name:             "healthy",
			producersStopped: true,
			wantLevel:        "INFO",
		},
		{
			name: "accounted_drop",
			change: func(s *telemetry.Stats) {
				s.LogsAccepted--
				s.LogsReceived--
				s.LogsWritten--
				s.LogsDropped++
			},
			producersStopped: true,
			wantLevel:        "WARN",
		},
		{
			name:             "close_failure",
			producersStopped: true,
			closeErr:         errors.New("sync failure"),
			wantLevel:        "ERROR",
		},
		{
			name: "accounting_failure",
			change: func(s *telemetry.Stats) {
				s.LogsAttempted++
			},
			producersStopped: true,
			wantLevel:        "ERROR",
			wantError:        true,
		},
		{
			name:             "active_producers",
			producersStopped: false,
			wantLevel:        "ERROR",
			wantError:        true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := validShutdownStats()

			if tt.change != nil {
				tt.change(&stats)
			}

			var output bytes.Buffer

			err := reportTelemetryShutdown(
				&output,
				config.TelemetryFile,
				stats,
				tt.producersStopped,
				tt.closeErr,
			)

			if (err != nil) != tt.wantError {
				t.Fatalf("unexpected error: %v", err)
			}

			want := "[" + tt.wantLevel + "]"

			if !strings.Contains(output.String(), want) {
				t.Fatalf(
					"missing %s: %s",
					want,
					output.String(),
				)
			}

			t.Log(output.String())
		})
	}
}

type shutdownFailWriter struct {
	err error
}

func (w shutdownFailWriter) Write(
	p []byte,
) (int, error) {
	return 0, w.err
}

type shutdownShortWriter struct{}

func (shutdownShortWriter) Write(
	p []byte,
) (int, error) {
	return len(p) - 1, nil
}

func TestReportTelemetryShutdownOutputFailure(t *testing.T) {
	expected := errors.New("output unavailable")

	err := reportTelemetryShutdown(
		shutdownFailWriter{err: expected},
		config.TelemetryFile,
		validShutdownStats(),
		true,
		nil,
	)

	if !errors.Is(err, expected) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestReportTelemetryShutdownShortWrite(t *testing.T) {
	err := reportTelemetryShutdown(
		shutdownShortWriter{},
		config.TelemetryFile,
		validShutdownStats(),
		true,
		nil,
	)

	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("unexpected error: %v", err)
	}
}
