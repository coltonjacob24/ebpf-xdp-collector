package telemetry

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func TestDiscardReporter(t *testing.T) {
	var reporter Reporter = NewDiscardReporter()

	if !reporter.TryLog(logging.NewEvent(
		logging.INFO,
		"test",
		"discarded log",
	)) {
		t.Fatal("discard reporter rejected log")
	}

	if !reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"discard",
		errors.New("discarded error"),
	)) {
		t.Fatal("discard reporter rejected error")
	}
}

func TestDiscardReporterConcurrent(t *testing.T) {
	const (
		producers  = 16
		iterations = 10000
	)

	var reporter Reporter = NewDiscardReporter()
	var wg sync.WaitGroup

	logEvent := logging.NewEvent(
		logging.INFO,
		"concurrency",
		"test log",
	)

	errEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"concurrency",
		"test",
		errors.New("test error"),
	)

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				if !reporter.TryLog(logEvent) {
					t.Error("log submission rejected")
					return
				}

				if !reporter.TryError(errEvent) {
					t.Error("error submission rejected")
					return
				}
			}
		}()
	}

	wg.Wait()
}

func TestManagerReporter(t *testing.T) {
	dir := t.TempDir()

	cfg := DefaultConfig()

	cfg.LogFile = filepath.Join(
		dir, "collector.log",
	)

	cfg.ErrorFile = filepath.Join(
		dir, "error.log",
	)

	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("initialize manager: %v", err)
	}

	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	var reporter Reporter = manager

	if !reporter.TryLog(logging.NewEvent(
		logging.INFO,
		"reporter",
		"interface log test",
	)) {
		t.Fatal("manager rejected log")
	}

	if !reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"reporter",
		"interface test",
		errors.New("interface error test"),
	)) {
		t.Fatal("manager rejected error")
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("close manager: %v", err)
	}

	stats := manager.Stats()

	if stats.LogsAccepted != 1 ||
		stats.LogsWritten != 1 ||
		stats.LogWriteErrors != 0 {
		t.Errorf("unexpected log statistics: %+v", stats)
	}

	if stats.ErrorsAccepted != 1 ||
		stats.ErrorsWritten != 1 ||
		stats.ErrorWriteErrors != 0 {
		t.Errorf("unexpected error statistics: %+v", stats)
	}

	if !stats.Closed {
		t.Error("manager did not close")
	}
}

func TestManagerReporterAfterClose(t *testing.T) {
	dir := t.TempDir()

	cfg := DefaultConfig()
	cfg.LogFile = filepath.Join(dir, "collector.log")
	cfg.ErrorFile = filepath.Join(dir, "error.log")

	manager, err := New(cfg)
	if err != nil {
		t.Fatalf("initialize manager: %v", err)
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("close manager: %v", err)
	}

	var reporter Reporter = manager

	if reporter.TryLog(logging.NewEvent(
		logging.INFO,
		"reporter",
		"late log",
	)) {
		t.Error("closed manager accepted log")
	}

	if reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"reporter",
		"late submission",
		errors.New("late error"),
	)) {
		t.Error("closed manager accepted error")
	}

	stats := manager.Stats()

	if stats.LogsRejected != 1 ||
		stats.ErrorsRejected != 1 {
		t.Errorf("unexpected rejection statistics: %+v", stats)
	}
}
