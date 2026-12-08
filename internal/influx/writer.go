package influx

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/config"
)

const (
	batchPipelineCapacity = 4
)

var (
	ErrQueueFull    = errors.New("influx write queue is full")
	ErrWriterClosed = errors.New("influx writer is closed")
)

// PacketEvent contains metadata only; packet payloads are never persisted.
type PacketEvent struct {
	Timestamp            time.Time
	SourceIP, DestIP     string
	SourcePort, DestPort uint16
	Protocol             string
	PktLen               uint16
	Interface            string
	IfIndex              uint32
	VLANID               uint16
	VLANTagCount         uint8
}

type WriterStats struct {
	Queued, QueueDropped, Written, WriteDropped, WriteErrors uint64
}

type Writer struct {
	client        *influxdb3.Client
	queue         chan *influxdb3.Point
	batchPipeline chan []*influxdb3.Point

	option    influxdb3.WriteOption
	batchSize int
	interval  time.Duration
	workers   int

	mu     sync.Mutex
	closed bool

	assemblerDone chan struct{}
	done          chan struct{}
	workerWG      sync.WaitGroup

	queued, queueDropped, written, writeDropped, writeErrors atomic.Uint64
}

func NewWriter(cfg config.InfluxConfig) (*Writer, error) {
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

	client, err := influxdb3.New(influxdb3.ClientConfig{
		Host:     cfg.URL,
		Token:    cfg.Token,
		Database: cfg.Bucket,
	})
	if err != nil {
		return nil, fmt.Errorf("create InfluxDB client: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	iterator, err := client.Query(ctx, "SELECT 1")
	if err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("test InfluxDB connection: %w", err)
	}

	for iterator.Next() {
	}

	if err := iterator.Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("read InfluxDB health check: %w", err)
	}

	w := &Writer{
		client:        client,
		queue:         make(chan *influxdb3.Point, cfg.QueueSize),
		batchPipeline: make(chan []*influxdb3.Point, batchPipelineCapacity),

		option:    influxdb3.WithPrecision(influxdb3.Nanosecond),
		batchSize: cfg.BatchSize,
		interval:  cfg.FlushInterval,
		workers:   cfg.Workers,

		assemblerDone: make(chan struct{}),
		done:          make(chan struct{}),
	}

	// Start the database workers.
	for i := 0; i < w.workers; i++ {
		w.workerWG.Add(1)
		go w.runWorker()
	}

	// Start the independent batch assembler.
	go w.runAssembler()

	// Signal complete shutdown after both stages finish.
	go func() {
		<-w.assemblerDone
		w.workerWG.Wait()
		close(w.done)
	}()

	return w, nil
}

func (w *Writer) Write(event PacketEvent) error {
	point := influxdb3.NewPoint(
		"packet_event",
		map[string]string{
			"source_ip": event.SourceIP,
			"dest_ip":   event.DestIP,
			"protocol":  event.Protocol,
			"interface": event.Interface,
			"ifindex":   strconv.FormatUint(uint64(event.IfIndex), 10),
		},
		map[string]interface{}{
			"source_port":    event.SourcePort,
			"dest_port":      event.DestPort,
			"pkt_len":        event.PktLen,
			"vlan_id":        event.VLANID,
			"vlan_tag_count": event.VLANTagCount,
		},
		event.Timestamp,
	)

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
		10*time.Second,
	)

	err := w.client.WritePoints(ctx, batch, w.option)
	cancel()

	duration := time.Since(started)

	log.Printf(
		"Influx flush: points=%d duration=%s queue_depth=%d batch_pipeline_depth=%d",
		pointCount,
		duration,
		len(w.queue),
		len(w.batchPipeline),
	)

	if err != nil {
		w.writeErrors.Add(1)
		w.writeDropped.Add(pointCount)

		log.Printf(
			"InfluxDB batch write failed: points=%d total_failed=%d error=%v",
			pointCount,
			w.writeDropped.Load(),
			err,
		)

		return
	}

	w.written.Add(pointCount)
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

func (w *Writer) Close(ctx context.Context) error {
	w.mu.Lock()

	if !w.closed {
		w.closed = true
		close(w.queue)
	}

	w.mu.Unlock()

	select {
	case <-w.done:
	case <-ctx.Done():
		return fmt.Errorf(
			"wait for InfluxDB writer shutdown: %w",
			ctx.Err(),
		)
	}

	return w.client.Close()
}
