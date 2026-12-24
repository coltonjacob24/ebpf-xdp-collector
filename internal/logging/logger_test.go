package logging

import (
	"bytes"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewEvent(t *testing.T) {
	event := NewEvent(INFO, "test", "hello")

	if event.Timestamp.IsZero() {
		t.Fatal("timestamp was not initialized")
	}

	if event.Timestamp.Location() != time.UTC {
		t.Fatal("timestamp is not UTC")
	}

	if event.Level != INFO ||
		event.Component != "test" ||
		event.Message != "hello" {
		t.Fatalf("unexpected event: %+v", event)
	}
}

func TestLog(t *testing.T) {
	logChan := make(chan LogEvent, 2)
	var output bytes.Buffer

	logChan <- NewEvent(INFO, "service", "starting")
	logChan <- NewEvent(WARN, "ebpf", "packet loss")
	close(logChan)

	result := Log(logChan, &output)

	if result.Received != 2 || result.Written != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if result.WriteErrors != 0 {
		t.Fatalf("unexpected write errors: %+v", result)
	}

	if !strings.Contains(
		output.String(),
		"[INFO] [service] starting",
	) {
		t.Fatal("expected INFO message not found")
	}

	if !strings.Contains(
		output.String(),
		"[WARN] [ebpf] packet loss",
	) {
		t.Fatal("expected WARN message not found")
	}
}

func TestLogConcurrent(t *testing.T) {
	const producers = 16
	const messages = 1000

	logChan := make(chan LogEvent, 256)
	done := make(chan Result, 1)

	var output bytes.Buffer
	var wg sync.WaitGroup

	go func() {
		done <- Log(logChan, &output)
	}()

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < messages; j++ {
				logChan <- NewEvent(
					INFO,
					"producer",
					"concurrent message",
				)
			}
		}()
	}

	wg.Wait()
	close(logChan)

	result := <-done
	expected := uint64(producers * messages)

	if result.Received != expected {
		t.Fatalf(
			"received %d, expected %d",
			result.Received,
			expected,
		)
	}

	if result.Written != expected {
		t.Fatalf(
			"written %d, expected %d",
			result.Written,
			expected,
		)
	}

	if result.WriteErrors != 0 {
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

func TestLogWriteFailure(t *testing.T) {
	logChan := make(chan LogEvent, 2)

	logChan <- NewEvent(INFO, "test", "message one")
	logChan <- NewEvent(INFO, "test", "message two")
	close(logChan)

	result := Log(logChan, failingWriter{})

	if result.Received != 2 ||
		result.Written != 0 ||
		result.WriteErrors != 2 ||
		result.LastError == nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestLogSanitization(t *testing.T) {
	logChan := make(chan LogEvent, 1)
	var output bytes.Buffer

	logChan <- NewEvent(
		INFO,
		"test",
		"first\nsecond\rthird",
	)

	close(logChan)

	result := Log(logChan, &output)

	if result.Written != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}

	if strings.Count(output.String(), "\n") != 1 {
		t.Fatal("log record contains embedded line breaks")
	}

	if !strings.Contains(
		output.String(),
		"first second third",
	) {
		t.Fatal("message was not sanitized")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	return len(p) - 1, nil
}

func TestLogShortWrite(t *testing.T) {
	logChan := make(chan LogEvent, 1)

	logChan <- NewEvent(INFO, "test", "short write")
	close(logChan)

	result := Log(logChan, shortWriter{})

	if result.WriteErrors != 1 ||
		result.Written != 0 ||
		result.LastError == nil {
		t.Fatalf("unexpected result: %+v", result)
	}
}
