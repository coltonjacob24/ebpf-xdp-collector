package telemetry

import (
	"errors"
	"path/filepath"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func TestSnapshotNilSources(t *testing.T) {
	got := Snapshot(nil, nil, nil)

	if got != (Stats{}) {
		t.Fatalf("expected zero statistics, got %+v", got)
	}
}

func TestSnapshotFileMode(t *testing.T) {
	dir := t.TempDir()

	manager, err := New(Config{
		LogFile:          filepath.Join(dir, "collector.log"),
		ErrorFile:        filepath.Join(dir, "error.log"),
		LogChannelSize:   32,
		ErrorChannelSize: 32,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	reporter, err := NewFilterReporter(manager, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	reporter.TryLog(logging.NewEvent(
		logging.DEBUG, "test", "filtered",
	))

	if !reporter.TryLog(logging.NewEvent(
		logging.INFO, "test", "accepted",
	)) {
		t.Fatal("log submission rejected")
	}

	if !reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"snapshot",
		errors.New("test error"),
	)) {
		t.Fatal("error submission rejected")
	}

	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}

	got := Snapshot(manager, reporter, nil)

	if got.LogsAttempted != 2 ||
		got.LogsFiltered != 1 ||
		got.LogsForwarded != 1 ||
		got.LogsAccepted != 1 ||
		got.LogsReceived != 1 ||
		got.LogsWritten != 1 {
		t.Fatalf("unexpected log statistics: %+v", got)
	}

	if got.ErrorsAttempted != 1 ||
		got.ErrorsForwarded != 1 ||
		got.ErrorsAccepted != 1 ||
		got.ErrorsReceived != 1 ||
		got.ErrorsWritten != 1 {
		t.Fatalf("unexpected error statistics: %+v", got)
	}

	if err := ValidateAccounting(
		ModeFile, got, true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotDiscardMode(t *testing.T) {
	discard := NewCountingDiscardReporter()

	reporter, err := NewFilterReporter(
		discard, logging.INFO,
	)
	if err != nil {
		t.Fatal(err)
	}

	reporter.TryLog(logging.NewEvent(
		logging.DEBUG, "test", "filtered",
	))

	reporter.TryLog(logging.NewEvent(
		logging.INFO, "test", "discarded",
	))

	reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"snapshot",
		errors.New("discarded error"),
	))

	got := Snapshot(nil, reporter, discard)

	if got.LogsAttempted != 2 ||
		got.LogsFiltered != 1 ||
		got.LogsForwarded != 1 ||
		got.LogsDiscarded != 1 ||
		got.ErrorsAttempted != 1 ||
		got.ErrorsForwarded != 1 ||
		got.ErrorsDiscarded != 1 {
		t.Fatalf("unexpected discard statistics: %+v", got)
	}

	if err := ValidateAccounting(
		ModeDiscard, got, true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotRejectedAfterClose(t *testing.T) {
	dir := t.TempDir()

	manager, err := New(Config{
		LogFile:          filepath.Join(dir, "collector.log"),
		ErrorFile:        filepath.Join(dir, "error.log"),
		LogChannelSize:   8,
		ErrorChannelSize: 8,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()

	reporter, err := NewFilterReporter(
		manager, logging.INFO,
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}

	if reporter.TryLog(logging.NewEvent(
		logging.INFO, "test", "rejected",
	)) {
		t.Fatal("closed manager accepted a log")
	}

	if reporter.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"snapshot",
		errors.New("rejected error"),
	)) {
		t.Fatal("closed manager accepted an error")
	}

	got := Snapshot(manager, reporter, nil)

	if got.LogsAttempted != 1 ||
		got.LogsForwarded != 1 ||
		got.LogsRejected != 1 ||
		got.ErrorsAttempted != 1 ||
		got.ErrorsForwarded != 1 ||
		got.ErrorsRejected != 1 {
		t.Fatalf("unexpected rejection statistics: %+v", got)
	}

	if err := ValidateAccounting(
		ModeFile, got, true,
	); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotDoesNotModifyCounters(t *testing.T) {
	discard := NewCountingDiscardReporter()

	reporter, err := NewFilterReporter(
		discard, logging.INFO,
	)
	if err != nil {
		t.Fatal(err)
	}

	reporter.TryLog(logging.NewEvent(
		logging.INFO, "test", "discarded",
	))

	before := Snapshot(nil, reporter, discard)

	for i := 0; i < 100; i++ {
		after := Snapshot(nil, reporter, discard)

		if before != after {
			t.Fatalf(
				"snapshot modified counters: before=%+v after=%+v",
				before, after,
			)
		}
	}
}
