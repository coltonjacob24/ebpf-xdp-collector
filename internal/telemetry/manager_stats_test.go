package telemetry

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func newStatsTestManager(t *testing.T) *Manager {
	t.Helper()

	dir := t.TempDir()

	cfg := Config{
		LogFile:          filepath.Join(dir, "collector.log"),
		ErrorFile:        filepath.Join(dir, "error.log"),
		LogChannelSize:   256,
		ErrorChannelSize: 128,
	}

	m, err := New(cfg)

	if err != nil {
		t.Fatalf("initialize manager: %v", err)
	}

	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})

	return m
}

func waitForManagerStats(
	t *testing.T,
	m *Manager,
	predicate func(Stats) bool,
) Stats {
	t.Helper()

	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()

	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()

	for {
		stats := m.Stats()

		if predicate(stats) {
			return stats
		}

		select {
		case <-timeout.C:
			t.Fatalf(
				"statistics condition not reached: %+v",
				stats,
			)

		case <-ticker.C:
		}
	}
}

func TestManagerStatsInitial(t *testing.T) {
	m := newStatsTestManager(t)

	expected := Stats{
		LogQueueCapacity:   256,
		ErrorQueueCapacity: 128,
	}

	if got := m.Stats(); got != expected {
		t.Fatalf(
			"stats=%+v expected=%+v",
			got,
			expected,
		)
	}
}

func TestManagerStatsLive(t *testing.T) {
	m := newStatsTestManager(t)

	const (
		logCount   = 100
		errorCount = 50
	)

	for i := 0; i < logCount; i++ {
		if !m.TryLog(logging.NewEvent(
			logging.INFO,
			"test",
			"live log",
		)) {
			t.Fatal("log submission rejected")
		}
	}

	for i := 0; i < errorCount; i++ {
		if !m.TryError(apperrors.NewEvent(
			apperrors.Recoverable,
			"test",
			"live",
			errors.New("live error"),
		)) {
			t.Fatal("error submission rejected")
		}
	}

	stats := waitForManagerStats(
		t,
		m,
		func(s Stats) bool {
			return s.LogsWritten == logCount &&
				s.ErrorsWritten == errorCount
		},
	)

	if stats.Closed || stats.Finished {
		t.Fatal("manager unexpectedly closed")
	}

	if stats.LogsAccepted != logCount ||
		stats.LogsReceived != logCount ||
		stats.LogsWritten != logCount {
		t.Errorf("incorrect log accounting: %+v", stats)
	}

	if stats.ErrorsAccepted != errorCount ||
		stats.ErrorsReceived != errorCount ||
		stats.ErrorsWritten != errorCount {
		t.Errorf("incorrect error accounting: %+v", stats)
	}

	if stats.LogsDropped != 0 ||
		stats.ErrorsDropped != 0 ||
		stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		t.Errorf("unexpected diagnostic loss: %+v", stats)
	}

	if stats.LogQueueDepth != 0 ||
		stats.ErrorQueueDepth != 0 {
		t.Errorf("channels did not drain: %+v", stats)
	}

	t.Logf("Live manager statistics: %+v", stats)
}

func TestManagerStatsQueueSaturation(t *testing.T) {
	m := &Manager{
		logChan: make(chan logging.LogEvent, 4),
		errChan: make(chan apperrors.ErrorEvent, 2),
	}

	logEvent := logging.NewEvent(
		logging.INFO,
		"test",
		"saturation",
	)

	errorEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"saturation",
		errors.New("test error"),
	)

	for i := 0; i < 4; i++ {
		if !m.TryLog(logEvent) {
			t.Fatal("unexpected log rejection")
		}
	}

	for i := 0; i < 2; i++ {
		if !m.TryError(errorEvent) {
			t.Fatal("unexpected error rejection")
		}
	}

	if m.TryLog(logEvent) {
		t.Fatal("accepted log into full channel")
	}

	if m.TryError(errorEvent) {
		t.Fatal("accepted error into full channel")
	}

	stats := m.Stats()

	if stats.LogQueueDepth != 4 ||
		stats.LogQueueCapacity != 4 ||
		stats.LogQueuePeak != 4 {
		t.Errorf("incorrect log queue stats: %+v", stats)
	}

	if stats.ErrorQueueDepth != 2 ||
		stats.ErrorQueueCapacity != 2 ||
		stats.ErrorQueuePeak != 2 {
		t.Errorf("incorrect error queue stats: %+v", stats)
	}

	if stats.LogsAccepted != 4 ||
		stats.LogsDropped != 1 ||
		stats.ErrorsAccepted != 2 ||
		stats.ErrorsDropped != 1 {
		t.Errorf("incorrect submission stats: %+v", stats)
	}

	t.Logf("Saturated channels: %+v", stats)

	// Manually drain the channels. No consumer goroutines
	// or file resources exist in this test.
	for len(m.logChan) > 0 {
		<-m.logChan
	}

	for len(m.errChan) > 0 {
		<-m.errChan
	}

	stats = m.Stats()

	if stats.LogQueueDepth != 0 ||
		stats.ErrorQueueDepth != 0 {
		t.Errorf("channels did not drain: %+v", stats)
	}

	if stats.LogQueuePeak != 4 ||
		stats.ErrorQueuePeak != 2 {
		t.Errorf("high-water marks decreased: %+v", stats)
	}

	close(m.logChan)
	close(m.errChan)

	t.Logf("Drained channels: %+v", stats)
}

func TestManagerStatsAfterShutdown(t *testing.T) {
	m := newStatsTestManager(t)

	logEvent := logging.NewEvent(
		logging.INFO,
		"test",
		"shutdown",
	)

	errorEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"shutdown",
		errors.New("test error"),
	)

	if !m.TryLog(logEvent) {
		t.Fatal("log submission rejected")
	}

	if !m.TryError(errorEvent) {
		t.Fatal("error submission rejected")
	}

	if err := m.Close(); err != nil {
		t.Fatalf("close manager: %v", err)
	}

	stats := m.Stats()

	if !stats.Closed || !stats.Finished {
		t.Errorf("incorrect shutdown state: %+v", stats)
	}

	if stats.LogsAccepted != 1 ||
		stats.LogsReceived != 1 ||
		stats.LogsWritten != 1 {
		t.Errorf("incorrect final log stats: %+v", stats)
	}

	if stats.ErrorsAccepted != 1 ||
		stats.ErrorsReceived != 1 ||
		stats.ErrorsWritten != 1 {
		t.Errorf("incorrect final error stats: %+v", stats)
	}

	if stats.LogQueueDepth != 0 ||
		stats.ErrorQueueDepth != 0 {
		t.Errorf("channels not drained: %+v", stats)
	}

	if m.TryLog(logEvent) {
		t.Error("accepted log after shutdown")
	}

	if m.TryError(errorEvent) {
		t.Error("accepted error after shutdown")
	}

	stats = m.Stats()

	if stats.LogsRejected != 1 ||
		stats.ErrorsRejected != 1 {
		t.Errorf("incorrect rejection stats: %+v", stats)
	}

	t.Logf("Final manager statistics: %+v", stats)
}

func TestUpdatePeakConcurrent(t *testing.T) {
	var peak atomic.Uint64
	var wg sync.WaitGroup

	const (
		workers = 16
		updates = 1000
	)

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func(worker int) {
			defer wg.Done()

			for j := 1; j <= updates; j++ {
				updatePeak(
					&peak,
					worker*updates+j,
				)
			}
		}(i)
	}

	wg.Wait()

	expected := uint64(workers * updates)

	if got := peak.Load(); got != expected {
		t.Fatalf("peak=%d expected=%d", got, expected)
	}

	updatePeak(&peak, 1)
	updatePeak(&peak, 0)

	if got := peak.Load(); got != expected {
		t.Fatalf("peak decreased: %d", got)
	}

	t.Logf("Final observed peak: %d", peak.Load())
}

func TestManagerStatsConcurrent(t *testing.T) {
	const (
		producers = 16
		events    = 10000
		total     = producers * events
	)

	m := newStatsTestManager(t)

	var wg sync.WaitGroup

	stopObserver := make(chan struct{})
	observerDone := make(chan struct{})

	go func() {
		defer close(observerDone)

		var previous Stats

		for {
			select {
			case <-stopObserver:
				return

			default:
				current := m.Stats()

				if current.LogsAccepted < previous.LogsAccepted ||
					current.LogsDropped < previous.LogsDropped ||
					current.LogsReceived < previous.LogsReceived ||
					current.LogsWritten < previous.LogsWritten ||
					current.LogWriteErrors < previous.LogWriteErrors ||
					current.LogQueuePeak < previous.LogQueuePeak ||
					current.ErrorsAccepted < previous.ErrorsAccepted ||
					current.ErrorsDropped < previous.ErrorsDropped ||
					current.ErrorsReceived < previous.ErrorsReceived ||
					current.ErrorsWritten < previous.ErrorsWritten ||
					current.ErrorWriteErrors < previous.ErrorWriteErrors ||
					current.ErrorQueuePeak < previous.ErrorQueuePeak {
					t.Error("cumulative statistics decreased")
					return
				}

				if current.LogQueueDepth >
					current.LogQueueCapacity ||
					current.ErrorQueueDepth >
						current.ErrorQueueCapacity {
					t.Error("queue depth exceeds capacity")
					return
				}

				if current.LogQueuePeak >
					uint64(current.LogQueueCapacity) ||
					current.ErrorQueuePeak >
						uint64(current.ErrorQueueCapacity) {
					t.Error("queue peak exceeds capacity")
					return
				}

				previous = current
			}
		}
	}()

	logEvent := logging.NewEvent(
		logging.INFO,
		"test",
		"concurrent submission",
	)

	errorEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"concurrent",
		errors.New("simulated error"),
	)

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < events; j++ {
				m.TryLog(logEvent)
				m.TryError(errorEvent)
			}
		}()
	}

	wg.Wait()

	closeErr := m.Close()

	close(stopObserver)
	<-observerDone

	if closeErr != nil {
		t.Fatalf("close manager: %v", closeErr)
	}

	stats := m.Stats()

	if stats.LogsAccepted+stats.LogsDropped+
		stats.LogsRejected != total {
		t.Errorf("log submission accounting failed")
	}

	if stats.ErrorsAccepted+stats.ErrorsDropped+
		stats.ErrorsRejected != total {
		t.Errorf("error submission accounting failed")
	}

	if stats.LogsAccepted != stats.LogsReceived ||
		stats.LogsReceived !=
			stats.LogsWritten+stats.LogWriteErrors {
		t.Errorf("log consumer accounting failed")
	}

	if stats.ErrorsAccepted != stats.ErrorsReceived ||
		stats.ErrorsReceived !=
			stats.ErrorsWritten+stats.ErrorWriteErrors {
		t.Errorf("error consumer accounting failed")
	}

	if stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		t.Errorf("unexpected file write failures")
	}

	if stats.LogQueueDepth != 0 ||
		stats.ErrorQueueDepth != 0 {
		t.Errorf("channels not drained")
	}

	if !stats.Closed || !stats.Finished {
		t.Errorf("manager shutdown incomplete")
	}

	t.Logf("Concurrent final statistics: %+v", stats)
}
