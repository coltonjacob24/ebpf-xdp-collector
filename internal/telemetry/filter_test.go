package telemetry

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

type countingReporter struct {
	logs   atomic.Uint64
	errors atomic.Uint64
}

func (r *countingReporter) TryLog(
	_ logging.LogEvent,
) bool {
	r.logs.Add(1)
	return true
}

func (r *countingReporter) TryError(
	_ apperrors.ErrorEvent,
) bool {
	r.errors.Add(1)
	return true
}

func TestFilterReporter(t *testing.T) {
	target := &countingReporter{}

	reporter, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	for _, level := range []logging.Level{
		logging.DEBUG,
		logging.INFO,
		logging.WARN,
	} {
		if !reporter.TryLog(logging.NewEvent(
			level, "test", "message",
		)) {
			t.Fatal("unexpected submission failure")
		}
	}

	if target.logs.Load() != 2 {
		t.Fatal("expected two forwarded logs")
	}

	if reporter.FilteredLogs() != 1 {
		t.Fatal("expected one filtered log")
	}

	if reporter.Enabled(logging.DEBUG) {
		t.Fatal("debug should be disabled")
	}

	if !reporter.Enabled(logging.INFO) {
		t.Fatal("info should be enabled")
	}
}

func TestFilterReporterErrors(t *testing.T) {
	target := &countingReporter{}

	reporter, err := NewFilterReporter(target, logging.WARN)
	if err != nil {
		t.Fatal(err)
	}

	for _, severity := range []apperrors.Severity{
		apperrors.Recoverable,
		apperrors.Critical,
		apperrors.Fatal,
	} {
		if !reporter.TryError(apperrors.NewEvent(
			severity,
			"test",
			"filter",
			errors.New("test error"),
		)) {
			t.Fatal("error submission failed")
		}
	}

	if target.errors.Load() != 3 {
		t.Fatal("all errors must be forwarded")
	}
}

func TestFilterReporterInvalid(t *testing.T) {
	if _, err := NewFilterReporter(
		nil, logging.INFO,
	); err == nil {
		t.Fatal("expected nil reporter error")
	}

	if _, err := NewFilterReporter(
		NewDiscardReporter(), "INVALID",
	); err == nil {
		t.Fatal("expected invalid level error")
	}

	reporter, err := NewFilterReporter(
		NewDiscardReporter(), logging.INFO,
	)
	if err != nil {
		t.Fatal(err)
	}

	if reporter.TryLog(logging.NewEvent(
		"INVALID", "test", "invalid level",
	)) {
		t.Fatal("invalid event level was accepted")
	}
}

func TestFilterReporterConcurrent(t *testing.T) {
	const (
		producers  = 16
		iterations = 10000
	)

	target := &countingReporter{}

	reporter, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	debug := logging.NewEvent(
		logging.DEBUG, "test", "debug",
	)

	info := logging.NewEvent(
		logging.INFO, "test", "info",
	)

	var wg sync.WaitGroup

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				reporter.TryLog(debug)
				reporter.TryLog(info)
			}
		}()
	}

	wg.Wait()

	expected := uint64(producers * iterations)

	if reporter.FilteredLogs() != expected {
		t.Fatal("filtered count mismatch")
	}

	if target.logs.Load() != expected {
		t.Fatal("forwarded count mismatch")
	}
}
