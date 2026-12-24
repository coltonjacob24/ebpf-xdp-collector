package telemetry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/consumerstats"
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

	counters    counters
	logCounters consumerstats.Counters
	errCounters consumerstats.Counters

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

		m.logResult = logging.LogWithStats(
			m.logChan,
			m.logFile,
			&m.logCounters,
		)
	}()

	go func() {
		defer m.wg.Done()

		m.errResult = apperrors.ErrorWithStats(
			m.errChan,
			m.errFile,
			&m.errCounters,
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

		updatePeak(
			&m.counters.logQueuePeak,
			len(m.logChan),
		)

		return true

	default:
		m.counters.logsDropped.Add(1)

		updatePeak(
			&m.counters.logQueuePeak,
			len(m.logChan),
		)

		return false
	}
}

func (m *Manager) TryError(event apperrors.ErrorEvent) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.closed {
		m.counters.errorsRejected.Add(1)
		return false
	}

	select {
	case m.errChan <- event:
		m.counters.errorsAccepted.Add(1)

		updatePeak(
			&m.counters.errorQueuePeak,
			len(m.errChan),
		)

		return true

	default:
		m.counters.errorsDropped.Add(1)

		updatePeak(
			&m.counters.errorQueuePeak,
			len(m.errChan),
		)

		return false
	}
}

// Stats returns a live snapshot of telemetry activity.
//
// Individual counters are concurrency-safe, but the
// complete snapshot is not transactionally consistent
// while producers and consumers are active.
func (m *Manager) Stats() Stats {
	m.mu.RLock()
	defer m.mu.RUnlock()

	logStats := m.logCounters.Snapshot()
	errStats := m.errCounters.Snapshot()

	logDepth := len(m.logChan)
	errDepth := len(m.errChan)

	updatePeak(
		&m.counters.logQueuePeak,
		logDepth,
	)

	updatePeak(
		&m.counters.errorQueuePeak,
		errDepth,
	)

	return Stats{
		LogsAccepted:   m.counters.logsAccepted.Load(),
		LogsDropped:    m.counters.logsDropped.Load(),
		LogsRejected:   m.counters.logsRejected.Load(),
		LogsReceived:   logStats.Received,
		LogsWritten:    logStats.Written,
		LogWriteErrors: logStats.WriteErrors,

		LogQueueDepth:    logDepth,
		LogQueueCapacity: cap(m.logChan),
		LogQueuePeak:     m.counters.logQueuePeak.Load(),

		ErrorsAccepted:   m.counters.errorsAccepted.Load(),
		ErrorsDropped:    m.counters.errorsDropped.Load(),
		ErrorsRejected:   m.counters.errorsRejected.Load(),
		ErrorsReceived:   errStats.Received,
		ErrorsWritten:    errStats.Written,
		ErrorWriteErrors: errStats.WriteErrors,

		ErrorQueueDepth:    errDepth,
		ErrorQueueCapacity: cap(m.errChan),
		ErrorQueuePeak:     m.counters.errorQueuePeak.Load(),

		Closed:   m.closed,
		Finished: m.finished,
	}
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
