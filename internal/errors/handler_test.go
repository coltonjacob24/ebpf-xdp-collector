package errors

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewEvent(t *testing.T) {
	expected := errors.New("connection timeout")

	event := NewEvent(
		Recoverable,
		"influx",
		"WriteBatch",
		expected,
	)

	if event.Timestamp.IsZero() {
		t.Fatal("timestamp was not initialized")
	}

	if event.Timestamp.Location() != time.UTC {
		t.Fatal("timestamp is not UTC")
	}

	if event.Severity != Recoverable ||
		event.Component != "influx" ||
		event.Operation != "WriteBatch" ||
		event.Err != expected {
		t.Fatalf("unexpected event: %+v", event)
	}
}

func TestError(t *testing.T) {
	errChan := make(chan ErrorEvent, 2)
	var output bytes.Buffer

	errChan <- NewEvent(
		Recoverable,
		"influx",
		"WriteBatch",
		errors.New("connection timeout"),
	)

	errChan <- NewEvent(
		Critical,
		"ebpf",
		"Attach",
		errors.New("interface unavailable"),
	)

	close(errChan)

	result := Error(errChan, &output)

	if result.Received != 2 ||
		result.Written != 2 ||
		result.WriteErrors != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if !strings.Contains(
		output.String(),
		"[RECOVERABLE] [influx] [WriteBatch] connection timeout",
	) {
		t.Fatal("expected recoverable error not found")
	}

	if !strings.Contains(
		output.String(),
		"[CRITICAL] [ebpf] [Attach] interface unavailable",
	) {
		t.Fatal("expected critical error not found")
	}
}

func TestErrorConcurrent(t *testing.T) {
	const producers = 16
	const messages = 1000

	errChan := make(chan ErrorEvent, 256)
	done := make(chan Result, 1)

	var output bytes.Buffer
	var wg sync.WaitGroup

	go func() {
		done <- Error(errChan, &output)
	}()

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < messages; j++ {
				errChan <- NewEvent(
					Recoverable,
					"producer",
					"test",
					errors.New("concurrent error"),
				)
			}
		}()
	}

	wg.Wait()
	close(errChan)

	result := <-done
	expected := uint64(producers * messages)

	if result.Received != expected ||
		result.Written != expected ||
		result.WriteErrors != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}

	lines := strings.Count(output.String(), "\n")

	if uint64(lines) != expected {
		t.Fatalf("unexpected line count: %d", lines)
	}
}

type failingWriter struct{}

func (failingWriter) Write(p []byte) (int, error) {
	return 0, errors.New("simulated write failure")
}

func TestErrorWriteFailure(t *testing.T) {
	errChan := make(chan ErrorEvent, 2)

	for i := 0; i < 2; i++ {
		errChan <- NewEvent(
			Critical,
			"test",
			"write",
			errors.New("test error"),
		)
	}

	close(errChan)

	result := Error(errChan, failingWriter{})

	if result.Received != 2 ||
		result.Written != 0 ||
		result.WriteErrors != 2 ||
		result.LastError == nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestErrorNil(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)
	var output bytes.Buffer

	errChan <- NewEvent(
		Recoverable,
		"test",
		"operation",
		nil,
	)

	close(errChan)

	result := Error(errChan, &output)

	if result.Written != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if !strings.Contains(output.String(), "<nil error>") {
		t.Fatal("nil error was not handled")
	}
}

func TestErrorSanitization(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)
	var output bytes.Buffer

	errChan <- NewEvent(
		Recoverable,
		"test",
		"operation",
		errors.New("first\nsecond\rthird"),
	)

	close(errChan)

	result := Error(errChan, &output)

	if result.Written != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if strings.Count(output.String(), "\n") != 1 {
		t.Fatal("error record contains embedded line breaks")
	}

	if !strings.Contains(
		output.String(),
		"first second third",
	) {
		t.Fatal("error was not sanitized")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	return len(p) - 1, nil
}

func TestErrorShortWrite(t *testing.T) {
	errChan := make(chan ErrorEvent, 1)

	errChan <- NewEvent(
		Recoverable,
		"test",
		"operation",
		errors.New("short write"),
	)

	close(errChan)

	result := Error(errChan, shortWriter{})

	if result.WriteErrors != 1 ||
		result.Written != 0 ||
		result.LastError == nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}
