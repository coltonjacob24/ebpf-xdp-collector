package influx

import (
	"context"
	"sync"
	"testing"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
)

// fakePointClient implements the database transport
// without requiring an actual InfluxDB server.
type fakePointClient struct {
	mu sync.Mutex

	batches    [][]*influxdb3.Point
	closeCalls int

	writeFunc func(
		context.Context,
		[]*influxdb3.Point,
	) error

	closeErr error
}

var _ pointClient = (*fakePointClient)(nil)

func (f *fakePointClient) WritePoints(
	ctx context.Context,
	points []*influxdb3.Point,
	options ...influxdb3.WriteOption,
) error {
	// Copy the slice so the recorded batch does not
	// depend on the caller's backing array.
	batch := append(
		[]*influxdb3.Point(nil),
		points...,
	)

	f.mu.Lock()
	f.batches = append(f.batches, batch)
	writeFunc := f.writeFunc
	f.mu.Unlock()

	if writeFunc != nil {
		return writeFunc(ctx, batch)
	}

	return nil
}

func (f *fakePointClient) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.closeCalls++

	return f.closeErr
}

type fakeClientStats struct {
	Batches    int
	Points     int
	CloseCalls int
}

func (f *fakePointClient) Stats() fakeClientStats {
	f.mu.Lock()
	defer f.mu.Unlock()

	stats := fakeClientStats{
		Batches:    len(f.batches),
		CloseCalls: f.closeCalls,
	}

	for _, batch := range f.batches {
		stats.Points += len(batch)
	}

	return stats
}

func testWriterConfig() config.InfluxConfig {
	return config.InfluxConfig{
		BatchSize:     4,
		QueueSize:     32,
		FlushInterval: time.Hour,
		Workers:       1,
	}
}

func closeTestWriter(t *testing.T, w *Writer) {
	t.Helper()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	if err := w.Close(ctx); err != nil {
		t.Fatalf("close test writer: %v", err)
	}
}
func TestNormalizeWriterConfigDefaults(t *testing.T) {
	cfg := normalizeWriterConfig(
		config.InfluxConfig{},
	)

	if cfg.BatchSize != 5000 {
		t.Errorf(
			"batch size: got %d, want 5000",
			cfg.BatchSize,
		)
	}

	if cfg.QueueSize != 100000 {
		t.Errorf(
			"queue size: got %d, want 100000",
			cfg.QueueSize,
		)
	}

	if cfg.FlushInterval != time.Second {
		t.Errorf(
			"flush interval: got %s, want 1s",
			cfg.FlushInterval,
		)
	}

	if cfg.Workers != 1 {
		t.Errorf(
			"workers: got %d, want 1",
			cfg.Workers,
		)
	}
}

func TestNormalizeWriterConfigPreservesValues(
	t *testing.T,
) {
	original := testWriterConfig()
	normalized := normalizeWriterConfig(original)

	if normalized != original {
		t.Fatalf(
			"configuration changed: got %+v, want %+v",
			normalized,
			original,
		)
	}
}

func TestAsyncWriterInitialization(t *testing.T) {
	cfg := testWriterConfig()
	client := &fakePointClient{}

	w := newWriterWithClient(cfg, client)

	defer closeTestWriter(t, w)

	if got := cap(w.queue); got != cfg.QueueSize {
		t.Errorf(
			"queue capacity: got %d, want %d",
			got,
			cfg.QueueSize,
		)
	}

	if got := cap(w.batchPipeline); got != batchPipelineCapacity {
		t.Errorf(
			"pipeline capacity: got %d, want %d",
			got,
			batchPipelineCapacity,
		)
	}

	if w.batchSize != cfg.BatchSize {
		t.Errorf(
			"batch size: got %d, want %d",
			w.batchSize,
			cfg.BatchSize,
		)
	}

	if w.interval != cfg.FlushInterval {
		t.Errorf(
			"flush interval: got %s, want %s",
			w.interval,
			cfg.FlushInterval,
		)
	}

	if w.workers != cfg.Workers {
		t.Errorf(
			"workers: got %d, want %d",
			w.workers,
			cfg.Workers,
		)
	}

	if got := w.Stats(); got != (WriterStats{}) {
		t.Errorf(
			"initial writer counters are nonzero: %+v",
			got,
		)
	}
}

func TestAsyncWriterEmptyShutdown(t *testing.T) {
	client := &fakePointClient{}

	w := newWriterWithClient(
		testWriterConfig(),
		client,
	)

	closeTestWriter(t, w)

	stats := client.Stats()

	if stats.Batches != 0 {
		t.Errorf(
			"unexpected database batches: %d",
			stats.Batches,
		)
	}

	if stats.Points != 0 {
		t.Errorf(
			"unexpected database points: %d",
			stats.Points,
		)
	}

	if stats.CloseCalls != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			stats.CloseCalls,
		)
	}

	if got := w.Stats(); got != (WriterStats{}) {
		t.Errorf(
			"unexpected writer counters: %+v",
			got,
		)
	}
}

func TestAsyncWriterSingleEvent(t *testing.T) {
	client := &fakePointClient{}

	w := newWriterWithClient(
		testWriterConfig(),
		client,
	)

	if err := w.Write(testPacketEvent()); err != nil {
		closeTestWriter(t, w)
		t.Fatalf("enqueue event: %v", err)
	}

	// Shutdown must flush the partial batch.
	closeTestWriter(t, w)

	expected := WriterStats{
		Queued:  1,
		Written: 1,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	expectedClient := fakeClientStats{
		Batches:    1,
		Points:     1,
		CloseCalls: 1,
	}

	if got := client.Stats(); got != expectedClient {
		t.Errorf(
			"client stats: got %+v, want %+v",
			got,
			expectedClient,
		)
	}
}
