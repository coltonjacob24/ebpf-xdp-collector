package telemetry

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func testConfig(t *testing.T) Config {
	t.Helper()

	dir := t.TempDir()

	return Config{
		LogFile: filepath.Join(
			dir, "collector.log",
		),
		ErrorFile: filepath.Join(
			dir, "error.log",
		),
		LogChannelSize:   256,
		ErrorChannelSize: 256,
	}
}

func TestManagerFiles(t *testing.T) {
	cfg := testConfig(t)

	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	if !m.TryLog(logging.NewEvent(
		logging.INFO,
		"test",
		"test log message",
	)) {
		t.Fatal("log submission failed")
	}

	if !m.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"operation",
		errors.New("test error message"),
	)) {
		t.Fatal("error submission failed")
	}

	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	logData, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	errData, err := os.ReadFile(cfg.ErrorFile)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(
		string(logData),
		"test log message",
	) {
		t.Fatal("log message not found")
	}

	if !strings.Contains(
		string(errData),
		"test error message",
	) {
		t.Fatal("error message not found")
	}

	stats := m.Stats()

	if stats.LogsAccepted != 1 ||
		stats.LogsWritten != 1 ||
		stats.ErrorsAccepted != 1 ||
		stats.ErrorsWritten != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestManagerConcurrent(t *testing.T) {
	const producers = 16
	const messages = 10000

	cfg := testConfig(t)

	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	defer m.Close()

	var wg sync.WaitGroup

	logEvent := logging.NewEvent(
		logging.INFO,
		"producer",
		"concurrent log",
	)

	errEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"producer",
		"test",
		errors.New("concurrent error"),
	)

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < messages; j++ {
				m.TryLog(logEvent)
				m.TryError(errEvent)
			}
		}()
	}

	wg.Wait()

	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	stats := m.Stats()
	expected := uint64(producers * messages)

	if stats.LogsAccepted+stats.LogsDropped != expected {
		t.Fatalf("log accounting mismatch: %+v", stats)
	}

	if stats.ErrorsAccepted+stats.ErrorsDropped != expected {
		t.Fatalf("error accounting mismatch: %+v", stats)
	}

	if stats.LogsAccepted != stats.LogsReceived ||
		stats.LogsReceived != stats.LogsWritten {
		t.Fatalf("log delivery mismatch: %+v", stats)
	}

	if stats.ErrorsAccepted != stats.ErrorsReceived ||
		stats.ErrorsReceived != stats.ErrorsWritten {
		t.Fatalf("error delivery mismatch: %+v", stats)
	}

	if stats.LogWriteErrors != 0 ||
		stats.ErrorWriteErrors != 0 {
		t.Fatalf("unexpected write errors: %+v", stats)
	}

	t.Logf("Final statistics: %+v", stats)
}

func TestManagerSaturation(t *testing.T) {
	// No consumers are started in this test.
	// This guarantees deterministic saturation.
	m := &Manager{
		logChan: make(chan logging.LogEvent, 1),
		errChan: make(chan apperrors.ErrorEvent, 1),
	}

	logEvent := logging.NewEvent(
		logging.INFO, "test", "message",
	)

	errEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"operation",
		errors.New("test error"),
	)

	if !m.TryLog(logEvent) {
		t.Fatal("first log should be accepted")
	}

	if m.TryLog(logEvent) {
		t.Fatal("second log should be dropped")
	}

	// A full log channel must not prevent error submission.
	if !m.TryError(errEvent) {
		t.Fatal("first error should be accepted")
	}

	if m.TryError(errEvent) {
		t.Fatal("second error should be dropped")
	}

	stats := m.Stats()

	if stats.LogsAccepted != 1 ||
		stats.LogsDropped != 1 ||
		stats.ErrorsAccepted != 1 ||
		stats.ErrorsDropped != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestManagerAfterClose(t *testing.T) {
	m, err := New(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}

	if err := m.Close(); err != nil {
		t.Fatal(err)
	}

	if m.TryLog(logging.NewEvent(
		logging.INFO, "test", "closed",
	)) {
		t.Fatal("accepted log after shutdown")
	}

	if m.TryError(apperrors.NewEvent(
		apperrors.Critical,
		"test",
		"shutdown",
		errors.New("closed"),
	)) {
		t.Fatal("accepted error after shutdown")
	}

	stats := m.Stats()

	if !stats.Closed ||
		stats.LogsRejected != 1 ||
		stats.ErrorsRejected != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}

	// Repeated Close must be safe.
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestManagerConcurrentClose(t *testing.T) {
	m, err := New(testConfig(t))
	if err != nil {
		t.Fatal(err)
	}

	const producers = 16
	const messages = 1000

	var wg sync.WaitGroup

	start := make(chan struct{})

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()
			<-start

			for j := 0; j < messages; j++ {
				m.TryLog(logging.NewEvent(
					logging.INFO,
					"test",
					"shutdown race",
				))

				m.TryError(apperrors.NewEvent(
					apperrors.Recoverable,
					"test",
					"shutdown",
					errors.New("test error"),
				))

				_ = m.Stats()
			}
		}()
	}

	for i := 0; i < 4; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()
			<-start

			if err := m.Close(); err != nil {
				t.Errorf("close failed: %v", err)
			}
		}()
	}

	close(start)
	wg.Wait()

	stats := m.Stats()
	expected := uint64(producers * messages)

	if stats.LogsAccepted+
		stats.LogsDropped+
		stats.LogsRejected != expected {
		t.Fatalf("log accounting mismatch: %+v", stats)
	}

	if stats.ErrorsAccepted+
		stats.ErrorsDropped+
		stats.ErrorsRejected != expected {
		t.Fatalf("error accounting mismatch: %+v", stats)
	}

	if stats.LogsAccepted != stats.LogsWritten ||
		stats.ErrorsAccepted != stats.ErrorsWritten {
		t.Fatalf("shutdown delivery mismatch: %+v", stats)
	}
}

func TestManagerPersistence(t *testing.T) {
	cfg := testConfig(t)

	for _, message := range []string{
		"first execution",
		"second execution",
	} {
		m, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}

		if !m.TryLog(logging.NewEvent(
			logging.INFO, "test", message,
		)) {
			_ = m.Close()
			t.Fatal("submission failed")
		}

		if err := m.Close(); err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(cfg.LogFile)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(
		string(data), "first execution",
	) || !strings.Contains(
		string(data), "second execution",
	) {
		t.Fatal("existing logs were not preserved")
	}
}

func TestManagerInvalidConfig(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Config)
	}{
		{
			name: "invalid log channel",
			modify: func(cfg *Config) {
				cfg.LogChannelSize = 0
			},
		},
		{
			name: "invalid error channel",
			modify: func(cfg *Config) {
				cfg.ErrorChannelSize = -1
			},
		},
		{
			name: "empty path",
			modify: func(cfg *Config) {
				cfg.LogFile = ""
			},
		},
		{
			name: "same output file",
			modify: func(cfg *Config) {
				cfg.ErrorFile = cfg.LogFile
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			tc.modify(&cfg)

			m, err := New(cfg)

			if err == nil {
				_ = m.Close()
				t.Fatal("expected initialization error")
			}
		})
	}
}

func TestManagerOpenFailure(t *testing.T) {
	cfg := testConfig(t)

	// Opening a directory as a writable file must fail.
	cfg.ErrorFile = t.TempDir()

	m, err := New(cfg)
	if err == nil {
		_ = m.Close()
		t.Fatal("expected file initialization failure")
	}
}
