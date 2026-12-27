package main

import (
	"errors"
	"io"
	"testing"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func TestReportingRates(t *testing.T) {
	if eventRate(100, 2*time.Second) != 50 {
		t.Fatal("incorrect event rate")
	}

	if eventRate(100, 0) != 0 {
		t.Fatal("incorrect zero-duration rate")
	}

	if percentage(25, 100) != 25 {
		t.Fatal("incorrect percentage")
	}

	if percentage(0, 0) != 0 {
		t.Fatal("incorrect zero-total percentage")
	}
}

func TestValidateWorkloadViolations(t *testing.T) {
	cfg := testWorkloadConfig(t)

	logs, errs := cfg.expectedEvents()

	tests := []struct {
		name   string
		mutate func(*workloadResult)
	}{
		{"missing_logs", func(r *workloadResult) {
			r.Stats.LogsAttempted--
		}},
		{"extra_logs", func(r *workloadResult) {
			r.Stats.LogsAttempted++
		}},
		{"missing_errors", func(r *workloadResult) {
			r.Stats.ErrorsAttempted--
		}},
		{"log_rejected", func(r *workloadResult) {
			r.Stats.LogsRejected++
		}},
		{"error_rejected", func(r *workloadResult) {
			r.Stats.ErrorsRejected++
		}},
		{"invalid_log", func(r *workloadResult) {
			r.Stats.LogsInvalid++
		}},
		{"log_write_failure", func(r *workloadResult) {
			r.Stats.LogWriteErrors++
		}},
		{"error_write_failure", func(r *workloadResult) {
			r.Stats.ErrorWriteErrors++
		}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := workloadResult{
				Stats: telemetry.Stats{
					LogsAttempted:   logs,
					ErrorsAttempted: errs,
				},
			}

			tt.mutate(&result)

			if err := validateWorkload(
				cfg, result,
			); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}

func TestValidateWorkloadReportingCounts(t *testing.T) {
	cfg := testWorkloadConfig(t)

	logs, errs := cfg.expectedEvents()

	result := workloadResult{
		Stats: telemetry.Stats{
			LogsAttempted:   logs + 12,
			ErrorsAttempted: errs,
		},
		Reporting: reportingStats{
			PeriodicAttempted:   10,
			SaturationAttempted: 2,
		},
	}

	if err := validateWorkload(cfg, result); err != nil {
		t.Fatal(err)
	}
}

type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) {
	return 0, errors.New("injected output failure")
}

func TestReportingOutputFailure(t *testing.T) {
	cfg := testWorkloadConfig(t)

	err := printWorkloadResult(
		failingOutput{},
		cfg,
		workloadResult{},
	)

	if err == nil {
		t.Fatal("expected output failure")
	}
}

func TestWorkloadCountOverflow(t *testing.T) {
	cfg, err := parseConfig(nil, io.Discard)

	if err != nil {
		t.Fatal(err)
	}

	maxInt := int(^uint(0) >> 1)

	cfg.Producers = maxInt
	cfg.Messages = maxInt

	if err := cfg.validate(); err == nil {
		t.Fatal("expected multiplication overflow")
	}

	cfg.Producers = maxInt
	cfg.Messages = 2
	cfg.ErrorEvery = 1

	if err := cfg.validate(); err == nil {
		t.Fatal("expected combined count overflow")
	}
}
