package influx

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// recordingReporter captures diagnostic submissions
// without requiring a telemetry manager or filesystem.
type recordingReporter struct {
	mu sync.Mutex

	logs []logging.LogEvent
	errs []apperrors.ErrorEvent

	logAttempts   uint64
	errorAttempts uint64

	rejectLogs   bool
	rejectErrors bool
}

var _ telemetry.Reporter = (*recordingReporter)(nil)

func (r *recordingReporter) TryLog(
	event logging.LogEvent,
) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.logAttempts++

	if r.rejectLogs {
		return false
	}

	r.logs = append(r.logs, event)

	return true
}

func (r *recordingReporter) TryError(
	event apperrors.ErrorEvent,
) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.errorAttempts++

	if r.rejectErrors {
		return false
	}

	r.errs = append(r.errs, event)

	return true
}

type reporterSnapshot struct {
	Logs          []logging.LogEvent
	Errors        []apperrors.ErrorEvent
	LogAttempts   uint64
	ErrorAttempts uint64
}

func (r *recordingReporter) Snapshot() reporterSnapshot {
	r.mu.Lock()
	defer r.mu.Unlock()

	return reporterSnapshot{
		Logs: append(
			[]logging.LogEvent(nil),
			r.logs...,
		),
		Errors: append(
			[]apperrors.ErrorEvent(nil),
			r.errs...,
		),
		LogAttempts:   r.logAttempts,
		ErrorAttempts: r.errorAttempts,
	}
}

func TestWriterReporterSuccessfulBatch(t *testing.T) {
	cfg := testWriterConfig()

	reporter := &recordingReporter{}
	client := &fakePointClient{}

	w := newWriterWithClientReporter(
		cfg,
		client,
		reporter,
		defaultWriteTimeout,
	)

	defer closeTestWriter(t, w)

	for i := 0; i < cfg.BatchSize; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event: %v", err)
		}
	}

	closeTestWriter(t, w)

	snapshot := reporter.Snapshot()

	if len(snapshot.Logs) != 1 {
		t.Fatalf(
			"log count: got %d, want 1",
			len(snapshot.Logs),
		)
	}

	if snapshot.ErrorAttempts != 0 {
		t.Errorf("unexpected error submissions")
	}

	event := snapshot.Logs[0]

	if event.Level != logging.DEBUG {
		t.Errorf("unexpected log level: %s", event.Level)
	}

	if event.Component != "influx" {
		t.Errorf("unexpected component: %s", event.Component)
	}

	if event.Timestamp.IsZero() {
		t.Error("missing diagnostic timestamp")
	}

	for _, field := range []string{
		"batch flushed",
		"points=4",
		"duration=",
		"queue_depth=",
		"batch_pipeline_depth=",
	} {
		if !strings.Contains(event.Message, field) {
			t.Errorf("missing message field %q", field)
		}
	}

	expected := WriterStats{
		Queued:  4,
		Written: 4,
	}

	if got := w.Stats(); got != expected {
		t.Errorf("stats: got %+v, want %+v", got, expected)
	}

	t.Logf("Captured log: %+v", event)
}

func TestWriterReporterFailedBatch(t *testing.T) {
	cfg := testWriterConfig()

	databaseErr := errors.New(
		"simulated database failure",
	)

	reporter := &recordingReporter{}

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			return databaseErr
		},
	}

	w := newWriterWithClientReporter(
		cfg,
		client,
		reporter,
		defaultWriteTimeout,
	)

	defer closeTestWriter(t, w)

	for i := 0; i < cfg.BatchSize; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event: %v", err)
		}
	}

	closeTestWriter(t, w)

	snapshot := reporter.Snapshot()

	if len(snapshot.Errors) != 1 {
		t.Fatalf(
			"error count: got %d, want 1",
			len(snapshot.Errors),
		)
	}

	if snapshot.LogAttempts != 0 {
		t.Error("failed batch generated redundant log")
	}

	event := snapshot.Errors[0]

	if event.Severity != apperrors.Recoverable {
		t.Errorf("unexpected severity: %s", event.Severity)
	}

	if event.Component != "influx" {
		t.Errorf("unexpected component: %s", event.Component)
	}

	if event.Operation != "write_batch" {
		t.Errorf("unexpected operation: %s", event.Operation)
	}

	if event.Timestamp.IsZero() {
		t.Error("missing error timestamp")
	}

	if !errors.Is(event.Err, databaseErr) {
		t.Fatalf("original error was not preserved: %v", event.Err)
	}

	for _, field := range []string{
		"batch write failed",
		"points=4",
		"duration=",
		"total_failed=4",
		"queue_depth=",
		"batch_pipeline_depth=",
	} {
		if !strings.Contains(event.Err.Error(), field) {
			t.Errorf("missing error field %q", field)
		}
	}

	expected := WriterStats{
		Queued:       4,
		WriteDropped: 4,
		WriteErrors:  1,
	}

	if got := w.Stats(); got != expected {
		t.Errorf("stats: got %+v, want %+v", got, expected)
	}

	t.Logf("Captured error: %+v", event)
}

func TestWriterReporterEmptyBatch(t *testing.T) {
	reporter := &recordingReporter{}
	client := &fakePointClient{}

	w := &Writer{
		client:       client,
		reporter:     reporter,
		writeTimeout: defaultWriteTimeout,
	}

	w.writeBatch(nil)
	w.writeBatch([]*influxdb3.Point{})

	snapshot := reporter.Snapshot()

	if snapshot.LogAttempts != 0 ||
		snapshot.ErrorAttempts != 0 {
		t.Errorf("empty batch generated diagnostics")
	}

	if got := w.Stats(); got != (WriterStats{}) {
		t.Errorf("empty batch changed counters: %+v", got)
	}

	if got := client.Stats(); got.Batches != 0 {
		t.Errorf("empty batch reached database")
	}
}

func TestWriterReporterRejectedSubmission(t *testing.T) {
	tests := []struct {
		name         string
		databaseErr  error
		rejectLogs   bool
		rejectErrors bool
		expected     WriterStats
		logAttempts  uint64
		errAttempts  uint64
	}{
		{
			name:       "successful write rejected log",
			rejectLogs: true,
			expected: WriterStats{
				Queued:  4,
				Written: 4,
			},
			logAttempts: 1,
		},
		{
			name:         "failed write rejected error",
			databaseErr:  errors.New("database unavailable"),
			rejectErrors: true,
			expected: WriterStats{
				Queued:       4,
				WriteDropped: 4,
				WriteErrors:  1,
			},
			errAttempts: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testWriterConfig()

			reporter := &recordingReporter{
				rejectLogs:   tt.rejectLogs,
				rejectErrors: tt.rejectErrors,
			}

			client := &fakePointClient{
				writeFunc: func(
					ctx context.Context,
					points []*influxdb3.Point,
				) error {
					return tt.databaseErr
				},
			}

			w := newWriterWithClientReporter(
				cfg,
				client,
				reporter,
				defaultWriteTimeout,
			)

			defer closeTestWriter(t, w)

			for i := 0; i < cfg.BatchSize; i++ {
				if err := w.Write(testPacketEvent()); err != nil {
					t.Fatalf("enqueue event: %v", err)
				}
			}

			closeTestWriter(t, w)

			snapshot := reporter.Snapshot()

			if snapshot.LogAttempts != tt.logAttempts {
				t.Errorf("unexpected log attempts: %d",
					snapshot.LogAttempts)
			}

			if snapshot.ErrorAttempts != tt.errAttempts {
				t.Errorf("unexpected error attempts: %d",
					snapshot.ErrorAttempts)
			}

			if len(snapshot.Logs) != 0 ||
				len(snapshot.Errors) != 0 {
				t.Error("rejected diagnostics were retained")
			}

			if got := w.Stats(); got != tt.expected {
				t.Errorf(
					"stats: got %+v, want %+v",
					got,
					tt.expected,
				)
			}
		})
	}
}

func TestWriterReporterConcurrentWorkers(t *testing.T) {
	const (
		totalEvents = 2000
		batchSize   = 20
		workers     = 4
	)

	cfg := testWriterConfig()

	cfg.BatchSize = batchSize
	cfg.QueueSize = totalEvents
	cfg.Workers = workers

	reporter := &recordingReporter{}

	databaseErr := errors.New(
		"simulated intermittent database failure",
	)

	var mu sync.Mutex
	calls := 0

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			mu.Lock()
			calls++
			call := calls
			mu.Unlock()

			if call%2 == 0 {
				return databaseErr
			}

			return nil
		},
	}

	w := newWriterWithClientReporter(
		cfg,
		client,
		reporter,
		defaultWriteTimeout,
	)

	defer closeTestWriter(t, w)

	for i := 0; i < totalEvents; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	closeTestWriter(t, w)

	const (
		totalBatches   = totalEvents / batchSize
		successBatches = totalBatches / 2
		failedBatches  = totalBatches / 2
	)

	snapshot := reporter.Snapshot()

	if len(snapshot.Logs) != successBatches {
		t.Errorf(
			"logs: got %d, want %d",
			len(snapshot.Logs),
			successBatches,
		)
	}

	if len(snapshot.Errors) != failedBatches {
		t.Errorf(
			"errors: got %d, want %d",
			len(snapshot.Errors),
			failedBatches,
		)
	}

	for _, event := range snapshot.Logs {
		if event.Level != logging.DEBUG {
			t.Errorf("unexpected log level: %s", event.Level)
		}
	}

	for _, event := range snapshot.Errors {
		if event.Severity != apperrors.Recoverable {
			t.Errorf("unexpected severity: %s", event.Severity)
		}

		if !errors.Is(event.Err, databaseErr) {
			t.Errorf("original error lost: %v", event.Err)
		}
	}

	expected := WriterStats{
		Queued:       totalEvents,
		Written:      successBatches * batchSize,
		WriteDropped: failedBatches * batchSize,
		WriteErrors:  failedBatches,
	}

	if got := w.Stats(); got != expected {
		t.Errorf("stats: got %+v, want %+v", got, expected)
	}

	t.Logf(
		"Workers=%d batches=%d logs=%d errors=%d stats=%+v",
		workers,
		totalBatches,
		len(snapshot.Logs),
		len(snapshot.Errors),
		w.Stats(),
	)
}

func TestWriterReporterFiltering(t *testing.T) {
	tests := []struct {
		name         string
		level        logging.Level
		expectedLogs int
		filteredLogs uint64
	}{
		{
			name:         "debug",
			level:        logging.DEBUG,
			expectedLogs: 1,
		},
		{
			name:         "info",
			level:        logging.INFO,
			filteredLogs: 1,
		},
		{
			name:         "warn",
			level:        logging.WARN,
			filteredLogs: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := testWriterConfig()
			cfg.Workers = 1

			recorder := &recordingReporter{}

			reporter, err := telemetry.NewFilterReporter(
				recorder,
				tt.level,
			)

			if err != nil {
				t.Fatalf("create filter: %v", err)
			}

			calls := 0

			client := &fakePointClient{
				writeFunc: func(
					ctx context.Context,
					points []*influxdb3.Point,
				) error {
					calls++

					if calls == 2 {
						return errors.New("database failure")
					}

					return nil
				},
			}

			w := newWriterWithClientReporter(
				cfg,
				client,
				reporter,
				defaultWriteTimeout,
			)

			defer closeTestWriter(t, w)

			for i := 0; i < cfg.BatchSize*2; i++ {
				if err := w.Write(testPacketEvent()); err != nil {
					t.Fatalf("enqueue event: %v", err)
				}
			}

			closeTestWriter(t, w)

			snapshot := recorder.Snapshot()

			if len(snapshot.Logs) != tt.expectedLogs {
				t.Errorf(
					"logs: got %d, want %d",
					len(snapshot.Logs),
					tt.expectedLogs,
				)
			}

			if len(snapshot.Errors) != 1 {
				t.Errorf("errors: got %d, want 1",
					len(snapshot.Errors))
			}

			if got := reporter.FilteredLogs(); got != tt.filteredLogs {
				t.Errorf(
					"filtered logs: got %d, want %d",
					got,
					tt.filteredLogs,
				)
			}

			expected := WriterStats{
				Queued:       8,
				Written:      4,
				WriteDropped: 4,
				WriteErrors:  1,
			}

			if got := w.Stats(); got != expected {
				t.Errorf("stats: got %+v, want %+v",
					got, expected)
			}
		})
	}
}

func TestWriterReporterShutdownDrain(t *testing.T) {
	const (
		totalEvents = 103
		batchSize   = 16
	)

	cfg := testWriterConfig()

	cfg.BatchSize = batchSize
	cfg.QueueSize = totalEvents
	cfg.Workers = 4
	cfg.FlushInterval = time.Hour

	reporter := &recordingReporter{}
	client := &fakePointClient{}

	w := newWriterWithClientReporter(
		cfg,
		client,
		reporter,
		defaultWriteTimeout,
	)

	defer closeTestWriter(t, w)

	for i := 0; i < totalEvents; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	closeTestWriter(t, w)

	expectedBatches :=
		(totalEvents + batchSize - 1) / batchSize

	snapshot := reporter.Snapshot()

	if len(snapshot.Logs) != expectedBatches {
		t.Errorf(
			"logs: got %d, want %d",
			len(snapshot.Logs),
			expectedBatches,
		)
	}

	if snapshot.ErrorAttempts != 0 {
		t.Error("unexpected shutdown error submissions")
	}

	partialBatchFound := false

	for _, event := range snapshot.Logs {
		if strings.Contains(event.Message, "points=7 ") {
			partialBatchFound = true
		}
	}

	if !partialBatchFound {
		t.Error("final partial batch diagnostic missing")
	}

	expected := WriterStats{
		Queued:  totalEvents,
		Written: totalEvents,
	}

	if got := w.Stats(); got != expected {
		t.Errorf("stats: got %+v, want %+v", got, expected)
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf("client close calls: got %d, want 1", got)
	}

	t.Logf(
		"Shutdown: events=%d batches=%d diagnostics=%d",
		totalEvents,
		expectedBatches,
		len(snapshot.Logs),
	)
}

func TestWriterReporterNilRejected(t *testing.T) {
	w, err := NewWriterWithReporter(
		config.InfluxConfig{},
		nil,
	)

	if err == nil {
		t.Fatal("nil reporter was accepted")
	}

	if w != nil {
		t.Error("writer initialized with nil reporter")
	}

	if !strings.Contains(
		err.Error(),
		"influx diagnostic reporter is required",
	) {
		t.Errorf("unexpected initialization error: %v", err)
	}
}
