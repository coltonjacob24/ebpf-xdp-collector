package consumerstats

import (
	"sync"
	"testing"
)

func TestCountersZeroValue(t *testing.T) {
	var counters Counters

	if got := counters.Snapshot(); got != (Snapshot{}) {
		t.Fatalf("unexpected initial snapshot: %+v", got)
	}
}

func TestCountersAccounting(t *testing.T) {
	var counters Counters

	for i := 0; i < 100; i++ {
		counters.RecordReceived()

		if i%10 == 0 {
			counters.RecordWriteError()
		} else {
			counters.RecordWritten()
		}
	}

	expected := Snapshot{
		Received:    100,
		Written:     90,
		WriteErrors: 10,
	}

	if got := counters.Snapshot(); got != expected {
		t.Fatalf(
			"snapshot=%+v expected=%+v",
			got,
			expected,
		)
	}
}

func TestCountersIndependent(t *testing.T) {
	var first Counters
	var second Counters

	first.RecordReceived()
	first.RecordWritten()

	second.RecordReceived()
	second.RecordWriteError()

	if got := first.Snapshot(); got != (Snapshot{
		Received: 1,
		Written:  1,
	}) {
		t.Fatalf("unexpected first snapshot: %+v", got)
	}

	if got := second.Snapshot(); got != (Snapshot{
		Received:    1,
		WriteErrors: 1,
	}) {
		t.Fatalf("unexpected second snapshot: %+v", got)
	}
}

func TestCountersConcurrent(t *testing.T) {
	const workers = 16
	const events = 10000

	var counters Counters
	var wg sync.WaitGroup

	stop := make(chan struct{})
	observerDone := make(chan struct{})

	// Read snapshots while other goroutines update counters.
	go func() {
		defer close(observerDone)

		var previous Snapshot

		for {
			select {
			case <-stop:
				return

			default:
				current := counters.Snapshot()

				if current.Received < previous.Received ||
					current.Written < previous.Written ||
					current.WriteErrors < previous.WriteErrors {
					t.Error("cumulative counter decreased")
					return
				}

				previous = current
			}
		}
	}()

	for i := 0; i < workers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < events; j++ {
				counters.RecordReceived()

				if j%10 == 0 {
					counters.RecordWriteError()
				} else {
					counters.RecordWritten()
				}
			}
		}()
	}

	wg.Wait()

	close(stop)
	<-observerDone

	expected := Snapshot{
		Received:    workers * events,
		Written:     workers * events * 9 / 10,
		WriteErrors: workers * events / 10,
	}

	got := counters.Snapshot()

	if got != expected {
		t.Fatalf(
			"snapshot=%+v expected=%+v",
			got,
			expected,
		)
	}

	t.Logf("Final counters: %+v", got)
}
