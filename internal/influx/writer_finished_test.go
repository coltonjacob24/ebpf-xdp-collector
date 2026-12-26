package influx

import (
	"context"
	"errors"
	"testing"
	"time"

	influxdb3 "github.com/InfluxCommunity/influxdb3-go/v2/influxdb3"
)

func TestWriterFinished(t *testing.T) {
	client := &fakePointClient{}

	writer := newWriterWithClient(
		testWriterConfig(),
		client,
	)

	if writer.Finished() {
		t.Fatal("running writer reported finished")
	}

	closeTestWriter(t, writer)

	if !writer.Finished() {
		t.Fatal("closed writer did not report finished")
	}
}

func TestWriterFinishedCloseFailure(t *testing.T) {
	expected := errors.New("client close failure")

	client := &fakePointClient{
		closeErr: expected,
	}

	writer := newWriterWithClient(
		testWriterConfig(),
		client,
	)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	err := writer.Close(ctx)

	if !errors.Is(err, expected) {
		t.Fatalf("unexpected close error: %v", err)
	}

	if !writer.Finished() {
		t.Fatal("completed writer reported unfinished")
	}
}

func TestWriterFinishedShutdownTimeout(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})

	client := &fakePointClient{
		writeFunc: func(
			ctx context.Context,
			points []*influxdb3.Point,
		) error {
			close(started)
			<-release
			return nil
		},
	}

	cfg := testWriterConfig()
	cfg.BatchSize = 1
	cfg.Workers = 1

	writer := newWriterWithClient(cfg, client)

	// Ensure cleanup even if an assertion fails.
	defer func() {
		close(release)

		ctx, cancel := context.WithTimeout(
			context.Background(),
			5*time.Second,
		)
		defer cancel()

		if err := writer.Close(ctx); err != nil {
			t.Errorf("cleanup writer: %v", err)
		}
	}()

	if err := writer.Write(testPacketEvent()); err != nil {
		t.Fatal(err)
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("database worker did not start")
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	err := writer.Close(ctx)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected close result: %v", err)
	}

	if writer.Finished() {
		t.Fatal("blocked writer incorrectly reported finished")
	}
}
