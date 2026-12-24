package errors

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/consumerstats"
)

type gatedErrorWriter struct {
	entered chan struct{}
	release chan struct{}
}

func (w *gatedErrorWriter) Write(p []byte) (int, error) {
	close(w.entered)
	<-w.release

	return len(p), nil
}

func TestErrorWithStatsLive(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)
	done := make(chan Result, 1)

	var counters consumerstats.Counters
	var releaseOnce sync.Once

	writer := &gatedErrorWriter{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}

	release := func() {
		releaseOnce.Do(func() {
			close(writer.release)
		})
	}

	defer release()

	errChan <- NewEvent(
		Recoverable,
		"test",
		"write",
		errors.New("live statistics"),
	)

	close(errChan)

	go func() {
		done <- ErrorWithStats(
			errChan,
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

func TestErrorWithStatsWriteFailure(t *testing.T) {
	errChan := make(chan ErrorEvent, 2)
	var counters consumerstats.Counters

	for i := 0; i < 2; i++ {
		errChan <- NewEvent(
			Recoverable,
			"test",
			"write",
			errors.New("test error"),
		)
	}

	close(errChan)

	result := ErrorWithStats(
		errChan,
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

func TestErrorWithStatsShortWrite(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)
	var counters consumerstats.Counters

	errChan <- NewEvent(
		Recoverable,
		"test",
		"write",
		errors.New("short write"),
	)

	close(errChan)

	result := ErrorWithStats(
		errChan,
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

func TestErrorWithStatsNilCounters(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)
	var output bytes.Buffer

	errChan <- NewEvent(
		Recoverable,
		"test",
		"write",
		errors.New("private counters"),
	)

	close(errChan)

	result := ErrorWithStats(errChan, &output, nil)

	if result.Received != 1 ||
		result.Written != 1 ||
		result.WriteErrors != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
}

type recoverableErrorWriter struct {
	calls int
}

func (w *recoverableErrorWriter) Write(p []byte) (int, error) {
	w.calls++

	if w.calls == 1 {
		return 0, errors.New("simulated temporary failure")
	}

	return len(p), nil
}

func TestErrorWithStatsRecovery(t *testing.T) {
	errChan := make(chan ErrorEvent, 2)
	var counters consumerstats.Counters

	for i := 0; i < 2; i++ {
		errChan <- NewEvent(
			Recoverable,
			"test",
			"write",
			errors.New("test error"),
		)
	}

	close(errChan)

	result := ErrorWithStats(
		errChan,
		&recoverableErrorWriter{},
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
