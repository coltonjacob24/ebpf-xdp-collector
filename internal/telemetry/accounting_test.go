package telemetry

import (
	"errors"
	"sync"
	"testing"

	apperrors "github.com/coltonjacob24/ebpf-xdp-collector/internal/errors"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
)

func TestCountingDiscardReporter(t *testing.T) {
	r := NewCountingDiscardReporter()

	if got := r.Stats(); got != (DiscardStats{}) {
		t.Fatalf("unexpected initial stats: %+v", got)
	}

	for i := 0; i < 100; i++ {
		if !r.TryLog(logging.LogEvent{}) {
			t.Fatal("discarded log rejected")
		}
	}

	for i := 0; i < 50; i++ {
		if !r.TryError(apperrors.ErrorEvent{}) {
			t.Fatal("discarded error rejected")
		}
	}

	expected := DiscardStats{
		LogsDiscarded:   100,
		ErrorsDiscarded: 50,
	}

	if got := r.Stats(); got != expected {
		t.Fatalf("stats=%+v expected=%+v", got, expected)
	}
}

func TestFilterAccounting(t *testing.T) {
	target := &countingReporter{}

	r, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	for _, level := range []logging.Level{
		logging.DEBUG,
		logging.INFO,
		logging.WARN,
		"INVALID",
	} {
		accepted := r.TryLog(logging.NewEvent(
			level, "test", "message",
		))

		if accepted != level.Valid() {
			t.Errorf("unexpected result for %q", level)
		}
	}

	r.TryError(apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"accounting",
		errors.New("test error"),
	))

	expected := FilterStats{
		LogsAttempted:   4,
		LogsFiltered:    1,
		LogsInvalid:     1,
		LogsForwarded:   2,
		ErrorsAttempted: 1,
		ErrorsForwarded: 1,
	}

	if got := r.Stats(); got != expected {
		t.Fatalf("stats=%+v expected=%+v", got, expected)
	}

	if target.logs.Load() != 2 ||
		target.errors.Load() != 1 {
		t.Fatal("forwarded counts do not match target")
	}

	t.Logf("Filter accounting: %+v", r.Stats())
}

func TestFilterAccountingLazy(t *testing.T) {
	target := &countingReporter{}

	r, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	calls := 0

	message := func() string {
		calls++
		return "constructed message"
	}

	r.TryLogLazy(logging.DEBUG, "test", message)
	r.TryLogLazy(logging.INFO, "test", message)
	r.TryLogLazy(logging.WARN, "test", message)

	if r.TryLogLazy("INVALID", "test", message) {
		t.Error("invalid level accepted")
	}

	if r.TryLogLazy(logging.INFO, "test", nil) {
		t.Error("nil message constructor accepted")
	}

	if calls != 2 {
		t.Fatalf("message constructed %d times", calls)
	}

	expected := FilterStats{
		LogsAttempted: 5,
		LogsFiltered:  1,
		LogsInvalid:   2,
		LogsForwarded: 2,
	}

	if got := r.Stats(); got != expected {
		t.Fatalf("stats=%+v expected=%+v", got, expected)
	}

	t.Logf("Lazy construction calls: %d", calls)
}

func TestFilterAccountingDiscard(t *testing.T) {
	target := NewCountingDiscardReporter()

	r, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	message := func() string {
		t.Fatal("discarded message was constructed")
		return ""
	}

	r.TryLogLazy(logging.DEBUG, "test", message)
	r.TryLogLazy(logging.INFO, "test", message)
	r.TryLogLazy(logging.WARN, "test", message)

	r.TryError(apperrors.ErrorEvent{})

	filterStats := r.Stats()
	discardStats := target.Stats()

	if filterStats.LogsAttempted != 3 ||
		filterStats.LogsFiltered != 1 ||
		filterStats.LogsForwarded != 2 {
		t.Errorf("unexpected filter stats: %+v", filterStats)
	}

	if discardStats.LogsDiscarded != 2 ||
		discardStats.ErrorsDiscarded != 1 {
		t.Errorf("unexpected discard stats: %+v", discardStats)
	}

	t.Logf("Filter: %+v", filterStats)
	t.Logf("Discard: %+v", discardStats)
}

func TestFilterAccountingEnabled(t *testing.T) {
	r, err := NewFilterReporter(
		NewDiscardReporter(),
		logging.INFO,
	)
	if err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 1000; i++ {
		r.Enabled(logging.DEBUG)
		r.Enabled(logging.INFO)
		r.Enabled(logging.WARN)
	}

	if got := r.Stats(); got != (FilterStats{}) {
		t.Fatalf("Enabled modified counters: %+v", got)
	}
}

func TestFilterAccountingConcurrent(t *testing.T) {
	const (
		producers  = 16
		iterations = 10000
		total      = producers * iterations
	)

	target := NewCountingDiscardReporter()

	r, err := NewFilterReporter(target, logging.INFO)
	if err != nil {
		t.Fatal(err)
	}

	debug := logging.NewEvent(
		logging.DEBUG, "test", "debug",
	)

	info := logging.NewEvent(
		logging.INFO, "test", "info",
	)

	invalid := logging.NewEvent(
		"INVALID", "test", "invalid",
	)

	errorEvent := apperrors.NewEvent(
		apperrors.Recoverable,
		"test",
		"concurrency",
		errors.New("test error"),
	)

	var wg sync.WaitGroup

	for i := 0; i < producers; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for j := 0; j < iterations; j++ {
				r.TryLog(debug)
				r.TryLog(info)
				r.TryLog(invalid)
				r.TryError(errorEvent)
			}
		}()
	}

	wg.Wait()

	expectedFilter := FilterStats{
		LogsAttempted:   total * 3,
		LogsFiltered:    total,
		LogsInvalid:     total,
		LogsForwarded:   total,
		ErrorsAttempted: total,
		ErrorsForwarded: total,
	}

	expectedDiscard := DiscardStats{
		LogsDiscarded:   total,
		ErrorsDiscarded: total,
	}

	if got := r.Stats(); got != expectedFilter {
		t.Errorf(
			"filter stats=%+v expected=%+v",
			got,
			expectedFilter,
		)
	}

	if got := target.Stats(); got != expectedDiscard {
		t.Errorf(
			"discard stats=%+v expected=%+v",
			got,
			expectedDiscard,
		)
	}

	t.Logf("Concurrent filter: %+v", r.Stats())
	t.Logf("Concurrent discard: %+v", target.Stats())
}
