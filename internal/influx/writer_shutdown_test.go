package influx

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"
)

func TestAsyncWriterWriteAfterClose(t *testing.T) {
	client := &fakePointClient{}
	w := newWriterWithClient(testWriterConfig(), client)

	closeTestWriter(t, w)

	before := w.Stats()

	err := w.Write(testPacketEvent())

	if !errors.Is(err, ErrWriterClosed) {
		t.Fatalf(
			"write after close: got %v, want %v",
			err,
			ErrWriterClosed,
		)
	}

	if after := w.Stats(); after != before {
		t.Errorf(
			"rejected write changed counters: before=%+v after=%+v",
			before,
			after,
		)
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf("client close calls: got %d, want 1", got)
	}

	t.Log("Writes after shutdown correctly rejected")
}

func TestAsyncWriterRepeatedClose(t *testing.T) {
	client := &fakePointClient{}
	w := newWriterWithClient(testWriterConfig(), client)

	const closeAttempts = 10

	for i := 0; i < closeAttempts; i++ {
		closeTestWriter(t, w)
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			got,
		)
	}

	// Completed shutdown should return its stored
	// result even with an already-canceled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := w.Close(ctx); err != nil {
		t.Errorf("close completed writer: %v", err)
	}

	t.Logf(
		"Repeated closure: attempts=%d client_closures=%d",
		closeAttempts+1,
		client.Stats().CloseCalls,
	)
}

func TestAsyncWriterConcurrentClose(t *testing.T) {
	client := &fakePointClient{}
	w := newWriterWithClient(testWriterConfig(), client)

	const callers = 32

	var wg sync.WaitGroup

	start := make(chan struct{})
	results := make(chan error, callers)

	for i := 0; i < callers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			ctx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()

			results <- w.Close(ctx)
		}()
	}

	close(start)

	wg.Wait()
	close(results)

	for err := range results {
		if err != nil {
			t.Errorf("concurrent close: %v", err)
		}
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf("client close calls: got %d, want 1", got)
	}

	t.Logf(
		"Concurrent closure: callers=%d client_closures=%d",
		callers,
		client.Stats().CloseCalls,
	)
}

func TestAsyncWriterConcurrentWriteClose(t *testing.T) {
	const (
		producers         = 8
		eventsPerProducer = 1000
		totalAttempts     = producers * eventsPerProducer
	)

	cfg := testWriterConfig()

	cfg.BatchSize = 128
	cfg.QueueSize = totalAttempts
	cfg.Workers = 4

	client := &fakePointClient{}
	w := newWriterWithClient(cfg, client)

	var (
		accepted atomic.Uint64
		rejected atomic.Uint64
		wg       sync.WaitGroup
	)

	start := make(chan struct{})
	firstWrites := make(chan struct{}, producers)
	continueWrites := make(chan struct{})
	unexpected := make(chan error, totalAttempts)

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			for j := 0; j < eventsPerProducer; j++ {
				err := w.Write(testPacketEvent())

				switch {
				case err == nil:
					accepted.Add(1)

				case errors.Is(err, ErrWriterClosed):
					rejected.Add(1)

				default:
					unexpected <- err
				}

				if j == 0 {
					firstWrites <- struct{}{}
					<-continueWrites
				}
			}
		}()
	}

	close(start)

	// Ensure every producer has submitted at least
	// one event before initiating shutdown.
	for i := 0; i < producers; i++ {
		<-firstWrites
	}

	closeResult := make(chan error, 1)

	go func() {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		closeResult <- w.Close(ctx)
	}()

	// Allow producers to compete with shutdown.
	close(continueWrites)

	wg.Wait()
	close(unexpected)

	if err := <-closeResult; err != nil {
		t.Fatalf("concurrent shutdown: %v", err)
	}

	for err := range unexpected {
		t.Errorf("unexpected producer error: %v", err)
	}

	acceptedCount := accepted.Load()
	rejectedCount := rejected.Load()

	if acceptedCount+rejectedCount != totalAttempts {
		t.Errorf(
			"attempts do not reconcile: accepted=%d rejected=%d total=%d",
			acceptedCount,
			rejectedCount,
			totalAttempts,
		)
	}

	expected := WriterStats{
		Queued:  acceptedCount,
		Written: acceptedCount,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	clientStats := client.Stats()

	if uint64(clientStats.Points) != acceptedCount {
		t.Errorf(
			"database points: got %d, want %d",
			clientStats.Points,
			acceptedCount,
		)
	}

	if clientStats.CloseCalls != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			clientStats.CloseCalls,
		)
	}

	t.Logf(
		"Concurrent write/close: attempts=%d accepted=%d rejected=%d written=%d",
		totalAttempts,
		acceptedCount,
		rejectedCount,
		w.Stats().Written,
	)
}

func TestAsyncWriterShutdownDrain(t *testing.T) {
	const (
		totalEvents = 1003
		batchSize   = 64
		workers     = 4
	)

	cfg := testWriterConfig()

	cfg.BatchSize = batchSize
	cfg.QueueSize = totalEvents
	cfg.Workers = workers

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			select {
			case <-time.After(time.Millisecond):
				return nil

			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	w := newWriterWithClient(cfg, client)

	for i := 0; i < totalEvents; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			closeTestWriter(t, w)
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	closeTestWriter(t, w)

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

	expectedClient := fakeClientStats{
		Batches:    16,
		Points:     totalEvents,
		CloseCalls: 1,
	}

	if got := client.Stats(); got != expectedClient {
		t.Errorf(
			"client stats: got %+v, want %+v",
			got,
			expectedClient,
		)
	}

	t.Logf(
		"Shutdown drainage: queued=%d written=%d batches=%d",
		w.Stats().Queued,
		w.Stats().Written,
		client.Stats().Batches,
	)
}

func newBlockedShutdownWriter(t *testing.T) (
	*Writer,
	*fakePointClient,
	func(),
) {
	t.Helper()

	cfg := testWriterConfig()

	cfg.BatchSize = 2

	started := make(chan struct{})
	release := make(chan struct{})

	var startOnce sync.Once
	var releaseOnce sync.Once

	releaseWorker := func() {
		releaseOnce.Do(func() {
			close(release)
		})
	}

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			startOnce.Do(func() {
				close(started)
			})

			select {
			case <-release:
				return nil

			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	w := newWriterWithClient(cfg, client)

	t.Cleanup(func() {
		releaseWorker()
		closeTestWriter(t, w)
	})

	for i := 0; i < cfg.BatchSize; i++ {
		if err := w.Write(testPacketEvent()); err != nil {
			t.Fatalf("enqueue event %d: %v", i, err)
		}
	}

	select {
	case <-started:

	case <-time.After(2 * time.Second):
		t.Fatal("database worker did not start")
	}

	return w, client, releaseWorker
}

func TestAsyncWriterShutdownTimeout(t *testing.T) {
	w, client, releaseWorker := newBlockedShutdownWriter(t)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		25*time.Millisecond,
	)
	defer cancel()

	started := time.Now()

	err := w.Close(ctx)

	elapsed := time.Since(started)

	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf(
			"shutdown error: got %v, want DeadlineExceeded",
			err,
		)
	}

	if got := client.Stats().CloseCalls; got != 0 {
		t.Errorf(
			"client closed while worker active: calls=%d",
			got,
		)
	}

	select {
	case <-w.done:
		t.Error("shutdown completed while worker blocked")

	default:
	}

	if err := w.Write(testPacketEvent()); !errors.Is(
		err,
		ErrWriterClosed,
	) {
		t.Errorf("write during shutdown: %v", err)
	}

	t.Logf(
		"Shutdown timeout: configured=25ms observed=%s",
		elapsed,
	)

	releaseWorker()
	closeTestWriter(t, w)

	expected := WriterStats{
		Queued:  2,
		Written: 2,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}
}

func TestAsyncWriterCloseAfterTimeout(t *testing.T) {
	w, client, releaseWorker := newBlockedShutdownWriter(t)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	err := w.Close(ctx)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf(
			"first close: got %v, want context.Canceled",
			err,
		)
	}

	if got := client.Stats().CloseCalls; got != 0 {
		t.Errorf(
			"premature client closure: calls=%d",
			got,
		)
	}

	releaseWorker()

	closeTestWriter(t, w)
	closeTestWriter(t, w)

	expected := WriterStats{
		Queued:  2,
		Written: 2,
	}

	if got := w.Stats(); got != expected {
		t.Errorf(
			"writer stats: got %+v, want %+v",
			got,
			expected,
		)
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			got,
		)
	}

	t.Log("Shutdown resumed successfully after canceled wait")
}

func TestAsyncWriterClientCloseError(t *testing.T) {
	expectedErr := errors.New(
		"simulated database client closure failure",
	)

	client := &fakePointClient{
		closeErr: expectedErr,
	}

	w := newWriterWithClient(testWriterConfig(), client)

	if err := w.Write(testPacketEvent()); err != nil {
		t.Errorf("enqueue event: %v", err)
	}

	const callers = 16

	var wg sync.WaitGroup

	start := make(chan struct{})
	results := make(chan error, callers)

	for i := 0; i < callers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			ctx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)
			defer cancel()

			results <- w.Close(ctx)
		}()
	}

	close(start)

	wg.Wait()
	close(results)

	for err := range results {
		if !errors.Is(err, expectedErr) {
			t.Errorf(
				"close error: got %v, want %v",
				err,
				expectedErr,
			)
		}
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	if err := w.Close(ctx); !errors.Is(err, expectedErr) {
		t.Errorf("stored closure error: %v", err)
	}

	if got := client.Stats().CloseCalls; got != 1 {
		t.Errorf(
			"client close calls: got %d, want 1",
			got,
		)
	}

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

	t.Logf(
		"Client closure error propagated to %d callers",
		callers+1,
	)
}
