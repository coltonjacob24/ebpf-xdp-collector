package telemetry

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

type shutdownTestFailWriter struct {
	err error
}

func (w shutdownTestFailWriter) Write(
	p []byte,
) (int, error) {
	return 0, w.err
}

type shutdownTestShortWriter struct{}

func (shutdownTestShortWriter) Write(
	p []byte,
) (int, error) {
	return len(p) - 1, nil
}

func TestReportShutdownOutcomes(t *testing.T) {
	tests := []struct {
		name             string
		mode             Mode
		stats            Stats
		producersStopped bool
		closeErr         error
		wantLevel        string
		wantAccounting   bool
		wantErr          bool
	}{
		{
			name:             "healthy",
			mode:             ModeFile,
			stats:            validFileAccountingStats(),
			producersStopped: true,
			wantLevel:        "INFO",
			wantAccounting:   true,
		},
		{
			name:             "discard",
			mode:             ModeDiscard,
			stats:            validDiscardAccountingStats(),
			producersStopped: true,
			wantLevel:        "INFO",
			wantAccounting:   true,
		},
		{
			name: "accounted_drop",
			mode: ModeFile,
			stats: func() Stats {
				s := validFileAccountingStats()
				s.LogsDropped++
				s.LogsAccepted--
				s.LogsReceived--
				s.LogsWritten--
				return s
			}(),
			producersStopped: true,
			wantLevel:        "WARN",
			wantAccounting:   true,
		},
		{
			name:             "close_failure",
			mode:             ModeFile,
			stats:            validFileAccountingStats(),
			producersStopped: true,
			closeErr:         errors.New("close failed"),
			wantLevel:        "ERROR",
			wantAccounting:   true,
		},
		{
			name: "accounting_failure",
			mode: ModeFile,
			stats: func() Stats {
				s := validFileAccountingStats()
				s.LogsAttempted++
				return s
			}(),
			producersStopped: true,
			wantLevel:        "ERROR",
			wantAccounting:   false,
			wantErr:          true,
		},
		{
			name:             "active_producers",
			mode:             ModeFile,
			stats:            validFileAccountingStats(),
			producersStopped: false,
			wantLevel:        "ERROR",
			wantAccounting:   false,
			wantErr:          true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var output bytes.Buffer

			err := ReportShutdown(
				&output,
				tt.mode,
				tt.stats,
				tt.producersStopped,
				tt.closeErr,
			)

			if (err != nil) != tt.wantErr {
				t.Fatalf(
					"unexpected error result: %v",
					err,
				)
			}

			record := output.String()

			if strings.Count(record, "\n") != 1 ||
				!strings.HasSuffix(record, "\n") {
				t.Fatalf("expected one complete record: %q", record)
			}

			if !strings.Contains(
				record,
				"["+tt.wantLevel+"] [telemetry] shutdown",
			) {
				t.Errorf("unexpected severity: %s", record)
			}

			accounting := "accounting_valid=false"
			if tt.wantAccounting {
				accounting = "accounting_valid=true"
			}

			producers := "producers_stopped=false"
			if tt.producersStopped {
				producers = "producers_stopped=true"
			}

			closeStatus := "telemetry_close_ok=false"
			if tt.closeErr == nil {
				closeStatus = "telemetry_close_ok=true"
			}

			for _, want := range []string{
				"mode=" + string(tt.mode),
				accounting,
				producers,
				closeStatus,
			} {
				if !strings.Contains(record, want) {
					t.Errorf("missing %q: %s", want, record)
				}
			}

			timestamp, _, ok := strings.Cut(record, " ")
			if !ok {
				t.Fatal("missing timestamp")
			}

			if _, err := time.Parse(
				time.RFC3339Nano,
				timestamp,
			); err != nil {
				t.Errorf("invalid timestamp: %v", err)
			}

			t.Log(record)
		})
	}
}

func TestReportShutdownOutputFailure(t *testing.T) {
	expected := errors.New("output failed")

	err := ReportShutdown(
		shutdownTestFailWriter{err: expected},
		ModeFile,
		validFileAccountingStats(),
		true,
		nil,
	)

	if !errors.Is(err, expected) {
		t.Fatalf("got %v; want %v", err, expected)
	}
}

func TestReportShutdownShortWrite(t *testing.T) {
	err := ReportShutdown(
		shutdownTestShortWriter{},
		ModeFile,
		validFileAccountingStats(),
		true,
		nil,
	)

	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("got %v; want io.ErrShortWrite", err)
	}
}

func TestReportShutdownCombinedFailure(t *testing.T) {
	stats := validFileAccountingStats()
	stats.LogsAttempted++

	expected := errors.New("output failed")

	err := ReportShutdown(
		shutdownTestFailWriter{err: expected},
		ModeFile,
		stats,
		true,
		nil,
	)

	if !errors.Is(err, expected) {
		t.Fatalf("missing output error: %v", err)
	}

	if !strings.Contains(
		err.Error(),
		"log attempt accounting mismatch",
	) {
		t.Fatalf("missing accounting error: %v", err)
	}
}
