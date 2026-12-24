package logging

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/consumerstats"
)

type gatedLogWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *gatedLogWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release

	return len(p), nil
}

func TestLogWithStatsLive(t *testing.T) {
	logChan := make(chan LogEvent, 1)
	done := make(chan Result, 1)

	var counters consumerstats.Counters
	var releaseOnce sync.Once

	writer := &gatedLogWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	release := func() {
		releaseOnce.Do(func() {
			close(writer.release)
		})
	}

	defer release()

	logChan <- NewEvent(INFO, "test", "live statistics")
	close(logChan)

	go func() {
		done <- LogWithStats(
			logChan,
			writer,
			&counters,
		)
	}()

	select {
	case <-writer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("consumer did not enter writer")
	}

	live := counters.Snapshot()

	if live.Received != 1 ||
		live.Written != 0 ||
		live.WriteErrors != 0 {
		t.Fatalf("unexpected live statistics: %+v", live)
	}

	t.Logf("Live statistics: %+v", live)

	release()

	select {
	case result := <-done:
		final := counters.Snapshot()

		if result.Received != 1 ||
			result.Written != 1 ||
			result.WriteErrors != 0 ||
			result.LastError != nil {
			t.Fatalf("unexpected result: %+v", result)
		}

		if final.Received != result.Received ||
			final.Written != result.Written ||
			final.WriteErrors != result.WriteErrors {
			t.Fatalf(
				"snapshot=%+v result=%+v",
				final,
				result,
			)
		}

		t.Logf("Final statistics: %+v", final)

	case <-time.After(5 * time.Second):
		t.Fatal("consumer did not finish")
	}
}

func TestLogWithStatsWriteFailure(t *testing.T) {
	logChan := make(chan LogEvent, 2)
	var counters consumerstats.Counters

	logChan <- NewEvent(INFO, "test", "first")
	logChan <- NewEvent(INFO, "test", "second")
	close(logChan)

	result := LogWithStats(
		logChan,
		failingWriter{},
		&counters,
	)

	expected := consumerstats.Snapshot{
		Received:    2,
		Written:     0,
		WriteErrors: 2,
	}

	if got := counters.Snapshot(); got != expected {
		t.Fatalf("unexpected snapshot: %+v", got)
	}

	if result.Received != 2 ||
		result.Written != 0 ||
		result.WriteErrors != 2 ||
		result.LastError == nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestLogWithStatsShortWrite(t *testing.T) {
	logChan := make(chan LogEvent, 1)
	var counters consumerstats.Counters

	logChan <- NewEvent(INFO, "test", "short write")
	close(logChan)

	result := LogWithStats(
		logChan,
		shortWriter{},
		&counters,
	)

	if got := counters.Snapshot(); got != (consumerstats.Snapshot{
		Received:    1,
		WriteErrors: 1,
	}) {
		t.Fatalf("unexpected snapshot: %+v", got)
	}

	if result.LastError == nil {
		t.Fatal("short write error was not preserved")
	}
}

func TestLogWithStatsNilCounters(t *testing.T) {
	logChan := make(chan LogEvent, 1)
	var output bytes.Buffer

	logChan <- NewEvent(INFO, "test", "private counters")
	close(logChan)

	result := LogWithStats(logChan, &output, nil)

	if result.Received != 1 ||
		result.Written != 1 ||
		result.WriteErrors != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

type recoverableLogWriter struct {
	calls int
}

func (w *recoverableLogWriter) Write(p []byte) (int, error) {
	w.calls++

	if w.calls == 1 {
		return 0, errors.New("simulated temporary failure")
	}

	return len(p), nil
}

func TestLogWithStatsRecovery(t *testing.T) {
	logChan := make(chan LogEvent, 2)
	var counters consumerstats.Counters

	logChan <- NewEvent(INFO, "test", "failed write")
	logChan <- NewEvent(INFO, "test", "successful write")
	close(logChan)

	result := LogWithStats(
		logChan,
		&recoverableLogWriter{},
		&counters,
	)

	expected := consumerstats.Snapshot{
		Received:    2,
		Written:     1,
		WriteErrors: 1,
	}

	if got := counters.Snapshot(); got != expected {
		t.Fatalf("unexpected snapshot: %+v", got)
	}

	if result.LastError == nil {
		t.Fatal("previous write failure was not preserved")
	}
}
