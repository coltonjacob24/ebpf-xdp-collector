package telemetry

import (
	"math"
	"strings"
	"testing"
)

func validFileAccountingStats() Stats {
	return Stats{
		LogsAttempted:      100,
		LogsFiltered:       20,
		LogsForwarded:      80,
		LogsAccepted:       80,
		LogsReceived:       80,
		LogsWritten:        80,
		LogQueueCapacity:   256,
		LogQueuePeak:       32,
		ErrorsAttempted:    10,
		ErrorsForwarded:    10,
		ErrorsAccepted:     10,
		ErrorsReceived:     10,
		ErrorsWritten:      10,
		ErrorQueueCapacity: 128,
		ErrorQueuePeak:     8,
		Closed:             true,
		Finished:           true,
	}
}

func validDiscardAccountingStats() Stats {
	return Stats{
		LogsAttempted:   100,
		LogsFiltered:    20,
		LogsForwarded:   80,
		LogsDiscarded:   80,
		ErrorsAttempted: 10,
		ErrorsForwarded: 10,
		ErrorsDiscarded: 10,
	}
}

func TestReconciles(t *testing.T) {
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
		{
			"maximum",
			math.MaxUint64,
			[]uint64{math.MaxUint64 - 1, 1},
			true,
		},
		{
			"overflow",
			0,
			[]uint64{math.MaxUint64, 1},
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := reconciles(tt.total, tt.components...)

			if got != tt.want {
				t.Errorf("got %t; want %t", got, tt.want)
			}
		})
	}
}

func TestValidateAccountingHealthy(t *testing.T) {
	tests := []struct {
		name  string
		mode  Mode
		stats Stats
	}{
		{"file", ModeFile, validFileAccountingStats()},
		{"discard", ModeDiscard, validDiscardAccountingStats()},
		{"empty_discard", ModeDiscard, Stats{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := ValidateAccounting(
				tt.mode,
				tt.stats,
				true,
			); err != nil {
				t.Fatalf("unexpected accounting failure: %v", err)
			}
		})
	}
}

func TestValidateAccountingLosses(t *testing.T) {
	stats := validFileAccountingStats()

	stats.LogsInvalid = 1
	stats.LogsFiltered = 19

	stats.LogsDropped = 10
	stats.LogsRejected = 2
	stats.LogsAccepted = 68
	stats.LogsReceived = 68
	stats.LogsWritten = 65
	stats.LogWriteErrors = 3

	stats.ErrorsDropped = 2
	stats.ErrorsRejected = 1
	stats.ErrorsAccepted = 7
	stats.ErrorsReceived = 7
	stats.ErrorsWritten = 6
	stats.ErrorWriteErrors = 1

	if err := ValidateAccounting(
		ModeFile,
		stats,
		true,
	); err != nil {
		t.Fatalf("accounted losses rejected: %v", err)
	}
}

func TestValidateAccountingFileViolations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Stats)
		want   string
	}{
		{
			"log_attempts",
			func(s *Stats) { s.LogsAttempted++ },
			"log attempt accounting mismatch",
		},
		{
			"error_attempts",
			func(s *Stats) { s.ErrorsAttempted++ },
			"error attempt accounting mismatch",
		},
		{
			"log_forwarding",
			func(s *Stats) { s.LogsDropped++ },
			"log forwarding accounting mismatch",
		},
		{
			"error_forwarding",
			func(s *Stats) { s.ErrorsDropped++ },
			"error forwarding accounting mismatch",
		},
		{
			"log_drain",
			func(s *Stats) { s.LogsReceived-- },
			"accepted log events were not fully drained",
		},
		{
			"error_drain",
			func(s *Stats) { s.ErrorsReceived-- },
			"accepted error events were not fully drained",
		},
		{
			"log_consumer",
			func(s *Stats) { s.LogsWritten-- },
			"log consumer accounting mismatch",
		},
		{
			"error_consumer",
			func(s *Stats) { s.ErrorsWritten-- },
			"error consumer accounting mismatch",
		},
		{
			"log_queue",
			func(s *Stats) { s.LogQueueDepth = 1 },
			"log queue is not empty",
		},
		{
			"error_queue",
			func(s *Stats) { s.ErrorQueueDepth = 1 },
			"error queue is not empty",
		},
		{
			"not_closed",
			func(s *Stats) { s.Closed = false },
			"telemetry manager is not closed",
		},
		{
			"not_finished",
			func(s *Stats) { s.Finished = false },
			"telemetry manager has not finished",
		},
		{
			"unexpected_discard",
			func(s *Stats) { s.LogsDiscarded++ },
			"unexpected intentional discards in file mode",
		},
		{
			"log_peak",
			func(s *Stats) { s.LogQueuePeak = 257 },
			"invalid log queue capacity or peak",
		},
		{
			"error_peak",
			func(s *Stats) { s.ErrorQueuePeak = 129 },
			"invalid error queue capacity or peak",
		},
		{
			"log_capacity",
			func(s *Stats) { s.LogQueueCapacity = 0 },
			"invalid log queue capacity or peak",
		},
		{
			"error_capacity",
			func(s *Stats) { s.ErrorQueueCapacity = 0 },
			"invalid error queue capacity or peak",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := validFileAccountingStats()
			tt.mutate(&stats)

			err := ValidateAccounting(
				ModeFile,
				stats,
				true,
			)

			if err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf(
					"got %v; want error containing %q",
					err,
					tt.want,
				)
			}
		})
	}
}

func TestValidateAccountingDiscardViolations(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Stats)
		want   string
	}{
		{
			"manager_lifecycle",
			func(s *Stats) { s.Closed = true },
			"unexpected manager lifecycle in discard mode",
		},
		{
			"discard_mismatch",
			func(s *Stats) { s.LogsDiscarded-- },
			"discard accounting mismatch",
		},
		{
			"log_manager_activity",
			func(s *Stats) { s.LogsAccepted++ },
			"unexpected log manager activity in discard mode",
		},
		{
			"error_manager_activity",
			func(s *Stats) { s.ErrorsAccepted++ },
			"unexpected error manager activity in discard mode",
		},
		{
			"queue_allocation",
			func(s *Stats) { s.LogQueueCapacity = 1 },
			"unexpected queue allocation in discard mode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := validDiscardAccountingStats()
			tt.mutate(&stats)

			err := ValidateAccounting(
				ModeDiscard,
				stats,
				true,
			)

			if err == nil ||
				!strings.Contains(err.Error(), tt.want) {
				t.Fatalf(
					"got %v; want error containing %q",
					err,
					tt.want,
				)
			}
		})
	}
}

func TestValidateAccountingActiveProducers(t *testing.T) {
	err := ValidateAccounting(
		ModeFile,
		validFileAccountingStats(),
		false,
	)

	if err == nil ||
		!strings.Contains(err.Error(), "producers may still be active") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAccountingInvalidMode(t *testing.T) {
	err := ValidateAccounting(
		Mode("unsupported"),
		Stats{},
		true,
	)

	if err == nil ||
		!strings.Contains(err.Error(), "unsupported telemetry mode") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidateAccountingMultipleViolations(t *testing.T) {
	stats := validFileAccountingStats()

	stats.LogsAttempted++
	stats.ErrorsAttempted++
	stats.Closed = false

	err := ValidateAccounting(
		ModeFile,
		stats,
		true,
	)

	if err == nil {
		t.Fatal("expected accounting violations")
	}

	for _, want := range []string{
		"log attempt accounting mismatch",
		"error attempt accounting mismatch",
		"telemetry manager is not closed",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing violation %q: %v", want, err)
		}
	}
}
