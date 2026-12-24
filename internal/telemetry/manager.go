package telemetry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

// Manager owns the logging and error infrastructure.
//
// A Manager must not be copied after initialization.
type Manager struct {
	logChan chan logging.LogEvent
	errChan chan apperrors.ErrorEvent

	logFile *os.File
	errFile *os.File

	mu     sync.RWMutex
	closed bool

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error

	counters counters

	logResult logging.Result
	errResult apperrors.Result

	finished bool
}

// New creates a telemetry manager and starts both consumers.
func New(cfg Config) (*Manager, error) {
	if cfg.LogChannelSize <= 0 {
		return nil, errors.New(
			"log channel size must be positive",
		)
	}

	if cfg.ErrorChannelSize <= 0 {
		return nil, errors.New(
			"error channel size must be positive",
		)
	}

	if cfg.LogFile == "" || cfg.ErrorFile == "" {
		return nil, errors.New(
			"log and error file paths are required",
		)
	}

	logFile, err := openFile(cfg.LogFile)
	if err != nil {
		return nil, fmt.Errorf(
			"open log file: %w", err,
		)
	}

	errFile, err := openFile(cfg.ErrorFile)
	if err != nil {
		_ = logFile.Close()

		return nil, fmt.Errorf(
			"open error file: %w", err,
		)
	}

	logInfo, logStatErr := logFile.Stat()
	errInfo, errStatErr := errFile.Stat()

	if statErr := errors.Join(
		logStatErr,
		errStatErr,
	); statErr != nil {
		_ = logFile.Close()
		_ = errFile.Close()
		return nil, statErr
	}

	if os.SameFile(logInfo, errInfo) {
		_ = logFile.Close()
		_ = errFile.Close()

		return nil, errors.New(
			"log and error files must be different",
		)
	}

	m := &Manager{
		logChan: make(
			chan logging.LogEvent,
			cfg.LogChannelSize,
		),

		errChan: make(
			chan apperrors.ErrorEvent,
			cfg.ErrorChannelSize,
		),

		logFile: logFile,
		errFile: errFile,
	}

	m.start()

	return m, nil
}

// openFile creates the parent directory and opens a file
// for append-only logging.
func openFile(path string) (*os.File, error) {
	dir := filepath.Dir(path)

	if err := os.MkdirAll(dir, 0750); err != nil {
		return nil, err
	}

	return os.OpenFile(
		path,
		os.O_CREATE|os.O_WRONLY|os.O_APPEND,
		0640,
	)
}

// start launches the two independent consumers.
func (m *Manager) start() {
	m.wg.Add(2)

	go func() {
		defer m.wg.Done()

		m.logResult = logging.Log(
			m.logChan,
			m.logFile,
		)
	}()

	go func() {
		defer m.wg.Done()

		m.errResult = apperrors.Error(
			m.errChan,
			m.errFile,
		)
	}()
}

// TryLog submits a log without waiting for channel capacity.
//
// Returns false if the channel is full or the manager
// is closed.
func (m *Manager) TryLog(event logging.LogEvent) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		m.counters.logsRejected.Add(1)
		return false
	}

	select {
	case m.logChan <- event:
		m.counters.logsAccepted.Add(1)
		return true

	default:
		m.counters.logsDropped.Add(1)
		return false
	}
}

// TryError submits an error without waiting for channel capacity.
func (m *Manager) TryError(
	event apperrors.ErrorEvent,
) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		m.counters.errorsRejected.Add(1)
		return false
	}

	select {
	case m.errChan <- event:
		m.counters.errorsAccepted.Add(1)
		return true

	default:
		m.counters.errorsDropped.Add(1)
		return false
	}
}

// Stats returns a concurrency-safe statistics snapshot.
//
// Consumer statistics become available after shutdown.
func (m *Manager) Stats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	stats := Stats{
		LogsAccepted: m.counters.logsAccepted.Load(),
		LogsDropped:  m.counters.logsDropped.Load(),
		LogsRejected: m.counters.logsRejected.Load(),

		ErrorsAccepted: m.counters.errorsAccepted.Load(),
		ErrorsDropped:  m.counters.errorsDropped.Load(),
		ErrorsRejected: m.counters.errorsRejected.Load(),

		Closed: m.closed,
	}

	if m.finished {
		stats.LogsReceived = m.logResult.Received
		stats.LogsWritten = m.logResult.Written
		stats.LogWriteErrors = m.logResult.WriteErrors

		stats.ErrorsReceived = m.errResult.Received
		stats.ErrorsWritten = m.errResult.Written
		stats.ErrorWriteErrors = m.errResult.WriteErrors
	}

	return stats
}

// Close stops accepting events, drains both channels,
// synchronizes the files, and releases all resources.
//
// Close is safe to call multiple times concurrently.
func (m *Manager) Close() error {
	m.closeOnce.Do(func() {
		m.mu.Lock()

		m.closed = true

		close(m.logChan)
		close(m.errChan)

		m.mu.Unlock()

		// Wait for both consumers to finish draining.
		m.wg.Wait()

		m.closeErr = errors.Join(
			m.logResult.LastError,
			m.errResult.LastError,
			m.logFile.Sync(),
			m.errFile.Sync(),
			m.logFile.Close(),
			m.errFile.Close(),
		)

		m.mu.Lock()
		m.finished = true
		m.mu.Unlock()
	})

	return m.closeErr
}
