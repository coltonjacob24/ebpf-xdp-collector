package influx

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

const (
	batchPipelineCapacity = 4
	defaultWriteTimeout   = 10 * time.Second
)

var (
	ErrQueueFull    = errors.New("influx write queue is full")
	ErrWriterClosed = errors.New("influx writer is closed")
)

// PacketEvent contains metadata only; packet payloads are never persisted.

type PacketEvent struct {
	Timestamp time.Time
	EpochTime int64

	SourceIP string
	DestIP   string
	Protocol string
	VLANID   string

	TCPSourcePort string
	TCPDestPort   string
	UDPSourcePort string
	UDPDestPort   string
}

type WriterStats struct {
	Queued, QueueDropped, Written, WriteDropped, WriteErrors uint64
}

// pointClient abstracts the database operations required
// by the asynchronous writer after initialization.
type pointClient interface {
	WritePoints(
		ctx context.Context,
		points []*influxdb3.Point,
		options ...influxdb3.WriteOption,
	) error

	Close() error
}

// Verify that the production client satisfies the interface.
var _ pointClient = (*influxdb3.Client)(nil)

type Writer struct {
	client        pointClient
	reporter      telemetry.Reporter
	queue         chan *influxdb3.Point
	batchPipeline chan []*influxdb3.Point

	option       influxdb3.WriteOption
	batchSize    int
	interval     time.Duration
	workers      int
	writeTimeout time.Duration

	mu     sync.Mutex
	closed bool

	assemblerDone chan struct{}
	done          chan struct{}
	workerWG      sync.WaitGroup

	// closeErr is assigned by the lifecycle goroutine
	// before done is closed.
	closeErr error

	queued, queueDropped, written, writeDropped, writeErrors atomic.Uint64
}

// NewWriter initializes an InfluxDB writer with
// diagnostic reporting disabled.
func NewWriter(cfg config.InfluxConfig) (*Writer, error) {
	return NewWriterWithReporter(
		cfg,
		telemetry.NewDiscardReporter(),
	)
}

// NewWriterWithReporter initializes an InfluxDB writer
// using the supplied diagnostic reporter.
//
// The caller retains ownership of the reporter.
func NewWriterWithReporter(
	cfg config.InfluxConfig,
	reporter telemetry.Reporter,
) (*Writer, error) {
	if reporter == nil {
		return nil, errors.New(
			"influx diagnostic reporter is required",
		)
	}

	cfg = normalizeWriterConfig(cfg)

	client, err := influxdb3.New(influxdb3.ClientConfig{
		Host:     cfg.URL,
		Token:    cfg.Token,
		Database: cfg.Bucket,
	})
	if err != nil {
		return nil, fmt.Errorf(
			"create InfluxDB client: %w",
			err,
		)
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	iterator, err := client.Query(ctx, "SELECT 1")
	if err != nil {
		_ = client.Close()

		return nil, fmt.Errorf(
			"test InfluxDB connection: %w",
			err,
		)
	}

	for iterator.Next() {
	}

	if err := iterator.Err(); err != nil {
		_ = client.Close()

		return nil, fmt.Errorf(
			"read InfluxDB health check: %w",
			err,
		)
	}

	return newWriterWithClientReporter(
		cfg,
		client,
		reporter,
		defaultWriteTimeout,
	), nil
}

// normalizeWriterConfig applies the writer's existing
// default configuration values.
func normalizeWriterConfig(
	cfg config.InfluxConfig,
) config.InfluxConfig {
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 5000
	}

	if cfg.QueueSize < cfg.BatchSize {
		cfg.QueueSize = 100000
	}

	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = time.Second
	}

	if cfg.Workers <= 0 {
		cfg.Workers = 1
	}

	return cfg
}

// newWriterWithClient initializes the asynchronous writer
// using an already initialized database transport.
//
// The caller must provide a non-nil client and a valid,
// normalized writer configuration.
func newWriterWithClient(
	cfg config.InfluxConfig,
	client pointClient,
) *Writer {
	return newWriterWithClientTimeout(
		cfg,
		client,
		defaultWriteTimeout,
	)
}

func newWriterWithClientTimeout(
	cfg config.InfluxConfig,
	client pointClient,
	writeTimeout time.Duration,
) *Writer {
	return newWriterWithClientReporter(
		cfg,
		client,
		telemetry.NewDiscardReporter(),
		writeTimeout,
	)
}

// newWriterWithClientReporter initializes the writer
// and assigns its reporter before starting goroutines.
func newWriterWithClientReporter(
	cfg config.InfluxConfig,
	client pointClient,
	reporter telemetry.Reporter,
	writeTimeout time.Duration,
) *Writer {
	w := &Writer{
		client:   client,
		reporter: reporter,

		queue: make(
			chan *influxdb3.Point,
			cfg.QueueSize,
		),

		batchPipeline: make(
			chan []*influxdb3.Point,
			batchPipelineCapacity,
		),

		option: influxdb3.WithPrecision(
			influxdb3.Nanosecond,
		),

		batchSize:    cfg.BatchSize,
		interval:     cfg.FlushInterval,
		workers:      cfg.Workers,
		writeTimeout: writeTimeout,

		assemblerDone: make(chan struct{}),
		done:          make(chan struct{}),
	}

	// Start database workers.
	for i := 0; i < w.workers; i++ {
		w.workerWG.Add(1)
		go w.runWorker()
	}

	// Start the batch assembler.
	go w.runAssembler()

	// Complete shutdown after the assembler and all
	// database workers have finished processing.
	go func() {
		<-w.assemblerDone
		w.workerWG.Wait()

		// Only this goroutine closes the database client.
		w.closeErr = w.client.Close()

		// Publish the final shutdown result.
		close(w.done)
	}()

	return w
}

func newPacketPoint(event PacketEvent) *influxdb3.Point {
	return influxdb3.NewPoint(
		"network1",
		map[string]string{
			"ip_src":     event.SourceIP,
			"ip_dst":     event.DestIP,
			"proto":      event.Protocol,
			"FilterName": event.VLANID,
		},
		map[string]interface{}{
			"tcp_srcport": event.TCPSourcePort,
			"tcp_dstport": event.TCPDestPort,
			"udp_srcport": event.UDPSourcePort,
			"udp_dstport": event.UDPDestPort,
			"epoch_time":  event.EpochTime,
		},
		event.Timestamp,
	)
}

func (w *Writer) Write(event PacketEvent) error {
	point := newPacketPoint(event)

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return ErrWriterClosed
	}

	select {
	case w.queue <- point:
		w.queued.Add(1)
		return nil

	default:
		w.queueDropped.Add(1)
		return ErrQueueFull
	}
}

// runAssembler continuously builds batches independently of database writes.
func (w *Writer) runAssembler() {
	defer close(w.assemblerDone)

	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	batch := make([]*influxdb3.Point, 0, w.batchSize)

	// Transfer ownership of a completed batch to the pipeline.
	enqueueBatch := func() {
		if len(batch) == 0 {
			return
		}

		w.batchPipeline <- batch

		// Never reuse the transferred batch's backing array.
		batch = make([]*influxdb3.Point, 0, w.batchSize)
	}

	for {
		select {
		case point, ok := <-w.queue:
			if !ok {
				// Drain the final partial batch before shutting down.
				enqueueBatch()
				close(w.batchPipeline)
				return
			}

			batch = append(batch, point)

			if len(batch) >= w.batchSize {
				enqueueBatch()
			}

		case <-ticker.C:
			// Only flush partial batch when event queue's been drained.
			if len(w.queue) == 0 {
				enqueueBatch()
			}
		}
	}
}

// runWorker consumes completed batches and writes them to InfluxDB.
func (w *Writer) runWorker() {
	defer w.workerWG.Done()

	for batch := range w.batchPipeline {
		w.writeBatch(batch)
	}
}

func (w *Writer) writeBatch(batch []*influxdb3.Point) {
	if len(batch) == 0 {
		return
	}

	pointCount := uint64(len(batch))
	started := time.Now()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		w.writeTimeout,
	)

	err := w.client.WritePoints(ctx, batch, w.option)
	cancel()

	duration := time.Since(started)

	if err != nil {
		w.writeErrors.Add(1)
		totalFailed := w.writeDropped.Add(pointCount)

		w.reporter.TryError(
			apperrors.NewEvent(
				apperrors.Recoverable,
				"influx",
				"write_batch",
				fmt.Errorf(
					"batch write failed: points=%d duration=%s total_failed=%d queue_depth=%d batch_pipeline_depth=%d: %w",
					pointCount,
					duration,
					totalFailed,
					len(w.queue),
					len(w.batchPipeline),
					err,
				),
			),
		)

		return
	}

	w.written.Add(pointCount)

	w.reporter.TryLog(
		logging.NewEvent(
			logging.DEBUG,
			"influx",
			fmt.Sprintf(
				"batch flushed: points=%d duration=%s queue_depth=%d batch_pipeline_depth=%d",
				pointCount,
				duration,
				len(w.queue),
				len(w.batchPipeline),
			),
		),
	)
}

func (w *Writer) Stats() WriterStats {
	return WriterStats{
		Queued:       w.queued.Load(),
		QueueDropped: w.queueDropped.Load(),
		Written:      w.written.Load(),
		WriteDropped: w.writeDropped.Load(),
		WriteErrors:  w.writeErrors.Load(),
	}
}

// Finished reports whether the assembler, database workers,
// and client shutdown operations have completed.
//
// Finished does not indicate whether shutdown succeeded.
// Close must be used to obtain the shutdown result.
func (w *Writer) Finished() bool {
	select {
	case <-w.done:
		return true
	default:
		return false
	}
}

// Close stops accepting new events and waits for all
// accepted events to finish processing.
//
// Multiple callers may safely call Close concurrently.
//
// If the caller's context expires, shutdown continues
// asynchronously while the process remains running.
// A subsequent caller may wait for completion again.
func (w *Writer) Close(ctx context.Context) error {
	w.mu.Lock()

	if !w.closed {
		w.closed = true
		close(w.queue)
	}

	w.mu.Unlock()

	// Prefer the completed shutdown result when
	// shutdown has already finished.
	select {
	case <-w.done:
		return w.closeErr
	default:
	}

	// Wait for shutdown or the caller's deadline.
	select {
	case <-w.done:
		return w.closeErr

	case <-ctx.Done():
		return fmt.Errorf(
			"wait for InfluxDB writer shutdown: %w",
			ctx.Err(),
		)
	}
}
