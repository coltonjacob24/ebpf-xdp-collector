package influx

import (
	"context"
	"errors"
	"runtime"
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

func TestAsyncWriterQueueCapacity(t *testing.T) {
	const capacity = 4

	w := &Writer{
		queue: make(chan *influxdb3.Point, capacity),
	}

	for i := 0; i < capacity; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	if got := len(w.queue); got != capacity {
		t.Fatalf(
			"queue length: got %d, want %d",
			got,
			capacity,
		)
	}

	// The next event must be rejected.
	err := w.Write(testPacketEvent())

	if !errors.Is(err, ErrQueueFull) {
		t.Fatalf(
			"expected ErrQueueFull, got %v",
			err,
		)
	}

	expected := WriterStats{
		Queued:       capacity,
		QueueDropped: 1,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}
}

func TestAsyncWriterQueueRecovery(t *testing.T) {
	w := &Writer{
		queue: make(chan *influxdb3.Point, 2),
	}

	for i := 0; i < 2; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	if err := w.Write(testPacketEvent()); !errors.Is(
		err,
		ErrQueueFull,
	) {
		t.Fatalf("expected ErrQueueFull, got %v", err)
	}

	// Simulate the assembler consuming one event.
	<-w.queue

	// The newly available slot must accept another event.
	if err := w.Write(testPacketEvent()); err != nil {
		t.Fatalf("enqueue after queue recovery: %v", err)
	}

	expected := WriterStats{
		Queued:       3,
		QueueDropped: 1,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	if got := len(w.queue); got != 2 {
		t.Errorf("queue length: got %d, want 2", got)
	}
}

func TestAsyncWriterConcurrentProducers(t *testing.T) {
	const (
		producers         = 8
		eventsPerProducer = 1000
		totalEvents       = producers * eventsPerProducer
	)

	cfg := testWriterConfig()

	cfg.BatchSize = 128
	cfg.QueueSize = totalEvents
	cfg.Workers = 1

	client := &fakePointClient{}
	w := newWriterWithClient(cfg, client)

	var wg sync.WaitGroup

	writeErrors := make(chan error, totalEvents)

	for producer := 0; producer < producers; producer++ {
		wg.Add(1)

		go func(producerID int) {
			defer wg.Done()

			for i := 0; i < eventsPerProducer; i++ {
				event := testPacketEvent()

				// Assign a unique timestamp to every event.
				offset := int64(
					producerID*eventsPerProducer + i,
				)

				event.EpochTime += offset

				event.Timestamp = time.Unix(
					0,
					event.EpochTime,
				).UTC()

				if err := w.Write(event); err != nil {
					writeErrors <- err
				}
			}
		}(producer)
	}

	wg.Wait()
	close(writeErrors)

	closeTestWriter(t, w)

	for err := range writeErrors {
		t.Errorf("concurrent enqueue failed: %v", err)
	}

	expected := WriterStats{
		Queued:  totalEvents,
		Written: totalEvents,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	stats := client.Stats()

	if stats.Points != totalEvents {
		t.Errorf(
			"database points: got %d, want %d",
			stats.Points,
			totalEvents,
		)
	}

	expectedBatches :=
		(totalEvents + cfg.BatchSize - 1) / cfg.BatchSize

	if stats.Batches != expectedBatches {
		t.Errorf(
			"database batches: got %d, want %d",
			stats.Batches,
			expectedBatches,
		)
	}

	// Verify that no event was duplicated or omitted.
	seen := make(map[int64]bool, totalEvents)

	client.mu.Lock()
	defer client.mu.Unlock()

	for _, batch := range client.batches {
		for _, point := range batch {
			epoch := point.GetIntegerField("epoch_time")

			if epoch == nil {
				t.Error("point is missing epoch_time")
				continue
			}

			if seen[*epoch] {
				t.Errorf(
					"duplicate event timestamp: %d",
					*epoch,
				)
			}

			seen[*epoch] = true
		}
	}

	for i := 0; i < totalEvents; i++ {
		expectedEpoch := testEpochTime + int64(i)

		if !seen[expectedEpoch] {
			t.Errorf(
				"missing event timestamp: %d",
				expectedEpoch,
			)
		}
	}

	t.Logf(
		"Concurrent producers: %d, events: %d, batches: %d",
		producers,
		stats.Points,
		stats.Batches,
	)
}

func TestAsyncWriterPipelineSaturation(t *testing.T) {
	cfg := testWriterConfig()

	cfg.BatchSize = 2
	cfg.QueueSize = 4
	cfg.Workers = 1

	workerStarted := make(chan struct{})
	releaseWorker := make(chan struct{})

	var startedOnce sync.Once
	var releaseOnce sync.Once

	release := func() {
		releaseOnce.Do(func() {
			close(releaseWorker)
		})
	}

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			startedOnce.Do(func() {
				close(workerStarted)
			})

			select {
			case <-releaseWorker:
				return nil

			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	w := newWriterWithClient(cfg, client)

	writerClosed := false

	// Ensure cleanup even if an assertion fails.
	defer func() {
		release()

		if !writerClosed {
			closeTestWriter(t, w)
		}
	}()

	// Submit the first batch.
	for i := 0; i < cfg.BatchSize; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue initial event: %v", err)
		}
	}

	// Confirm that the worker is blocked inside WritePoints.
	select {
	case <-workerStarted:

	case <-time.After(2 * time.Second):
		t.Fatal("database worker did not start")
	}

	// Total capacity includes:
	// - event queue
	// - assembler's current batch
	// - completed batches in the pipeline
	// - the worker's in-flight batch
	totalCapacity :=
		cfg.QueueSize +
			cfg.BatchSize +
			batchPipelineCapacity*cfg.BatchSize +
			cfg.Workers*cfg.BatchSize

	accepted := uint64(cfg.BatchSize)
	rejected := uint64(0)

	deadline := time.Now().Add(2 * time.Second)

	// Fill all available buffering stages.
	for accepted < uint64(totalCapacity) {
		if time.Now().After(deadline) {
			t.Fatalf(
				"pipeline did not fill: accepted=%d want=%d",
				accepted,
				totalCapacity,
			)
		}

		err := w.Write(testPacketEvent())

		switch {
		case err == nil:
			accepted++

		case errors.Is(err, ErrQueueFull):
			rejected++

			// Allow the assembler to move queued events.
			runtime.Gosched()

		default:
			t.Fatalf("unexpected writer error: %v", err)
		}
	}

	// Every buffering stage should now be saturated.
	const overflowAttempts = 10

	overflowDone := make(chan []error, 1)

	go func() {
		results := make([]error, overflowAttempts)

		for i := range results {
			results[i] = w.Write(testPacketEvent())
		}

		overflowDone <- results
	}()

	// Verify that writes return while the database
	// worker remains blocked.
	select {
	case results := <-overflowDone:
		for i, err := range results {
			if !errors.Is(err, ErrQueueFull) {
				t.Fatalf(
					"overflow attempt %d: got %v, want ErrQueueFull",
					i,
					err,
				)
			}

			rejected++
		}

	case <-time.After(time.Second):
		t.Fatal("writer blocked while queue was saturated")
	}

	saturatedStats := w.Stats()

	if saturatedStats.Queued != accepted {
		t.Errorf(
			"queued: got %d, want %d",
			saturatedStats.Queued,
			accepted,
		)
	}

	if saturatedStats.QueueDropped != rejected {
		t.Errorf(
			"queue dropped: got %d, want %d",
			saturatedStats.QueueDropped,
			rejected,
		)
	}

	if saturatedStats.Written != 0 {
		t.Errorf(
			"unexpected completed writes: %d",
			saturatedStats.Written,
		)
	}

	t.Logf(
		"Saturated: accepted=%d rejected=%d queue_depth=%d pipeline_depth=%d",
		accepted,
		rejected,
		len(w.queue),
		len(w.batchPipeline),
	)

	// Restore simulated database availability.
	release()

	// All accepted events must now drain.
	closeTestWriter(t, w)
	writerClosed = true

	expected := WriterStats{
		Queued:       accepted,
		QueueDropped: rejected,
		Written:      accepted,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"final writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	stats := client.Stats()

	if uint64(stats.Points) != accepted {
		t.Errorf(
			"database points: got %d, want %d",
			stats.Points,
			accepted,
		)
	}

	if stats.CloseCalls != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			stats.CloseCalls,
		)
	}

	t.Logf(
		"Recovered: accepted=%d written=%d rejected=%d",
		accepted,
		w.Stats().Written,
		rejected,
	)
}
