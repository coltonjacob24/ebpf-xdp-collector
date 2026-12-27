package telemetry

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

func TestFormatStats(t *testing.T) {
	stats := Stats{
		LogsAttempted:      1,
		LogsFiltered:       2,
		LogsInvalid:        3,
		LogsForwarded:      4,
		LogsDiscarded:      5,
		LogsAccepted:       6,
		LogsDropped:        7,
		LogsRejected:       8,
		LogsReceived:       9,
		LogsWritten:        10,
		LogWriteErrors:     11,
		LogQueueDepth:      12,
		LogQueueCapacity:   13,
		LogQueuePeak:       14,
		ErrorsAttempted:    15,
		ErrorsForwarded:    16,
		ErrorsDiscarded:    17,
		ErrorsAccepted:     18,
		ErrorsDropped:      19,
		ErrorsRejected:     20,
		ErrorsReceived:     21,
		ErrorsWritten:      22,
		ErrorWriteErrors:   23,
		ErrorQueueDepth:    24,
		ErrorQueueCapacity: 25,
		ErrorQueuePeak:     26,
		Closed:             true,
		Finished:           false,
	}

	want := "periodic " +
		"logs_attempted=1 " +
		"logs_filtered=2 " +
		"logs_invalid=3 " +
		"logs_forwarded=4 " +
		"logs_discarded=5 " +
		"logs_accepted=6 " +
		"logs_dropped=7 " +
		"logs_rejected=8 " +
		"logs_received=9 " +
		"logs_written=10 " +
		"log_write_errors=11 " +
		"log_queue_depth=12 " +
		"log_queue_capacity=13 " +
		"log_queue_peak=14 " +
		"errors_attempted=15 " +
		"errors_forwarded=16 " +
		"errors_discarded=17 " +
		"errors_accepted=18 " +
		"errors_dropped=19 " +
		"errors_rejected=20 " +
		"errors_received=21 " +
		"errors_written=22 " +
		"error_write_errors=23 " +
		"error_queue_depth=24 " +
		"error_queue_capacity=25 " +
		"error_queue_peak=26 " +
		"closed=true " +
		"finished=false"

	got := FormatStats("periodic", stats)

	if got != want {
		t.Fatalf(
			"unexpected statistics format:\ngot:  %s\nwant: %s",
			got,
			want,
		)
	}

	t.Log(got)
}

func TestFormatStatsZero(t *testing.T) {
	got := FormatStats("periodic", Stats{})
	fields := strings.Fields(got)

	if len(fields) != 29 {
		t.Fatalf(
			"expected label and 28 fields, got %d tokens",
			len(fields),
		)
	}

	if fields[0] != "periodic" {
		t.Fatalf("unexpected label: %q", fields[0])
	}

	seen := make(map[string]bool)

	for _, field := range fields[1:] {
		key, value, ok := strings.Cut(field, "=")

		if !ok || key == "" {
			t.Fatalf("invalid field: %q", field)
		}

		if seen[key] {
			t.Fatalf("duplicate field: %q", key)
		}

		seen[key] = true

		want := "0"

		if key == "closed" || key == "finished" {
			want = "false"
		}

		if value != want {
			t.Errorf(
				"%s = %q; want %q",
				key,
				value,
				want,
			)
		}
	}
}

func TestFormatStatsLabels(t *testing.T) {
	tests := []struct {
		name  string
		label string
	}{
		{
			name:  "periodic",
			label: "periodic",
		},
		{
			name:  "shutdown",
			label: "shutdown",
		},
		{
			name:  "extended",
			label: "shutdown mode=file accounting_valid=true",
		},
		{
			name:  "empty",
			label: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := FormatStats(tt.label, Stats{})

			want := tt.label + " logs_attempted=0 "

			if !strings.HasPrefix(got, want) {
				t.Errorf(
					"expected prefix %q; got %q",
					want,
					got,
				)
			}
		})
	}
}

func TestFormatStatsMaximumCounters(t *testing.T) {
	stats := Stats{
		LogsAttempted:   math.MaxUint64,
		LogsForwarded:   math.MaxUint64,
		LogsAccepted:    math.MaxUint64,
		LogsReceived:    math.MaxUint64,
		LogsWritten:     math.MaxUint64,
		ErrorsAttempted: math.MaxUint64,
		ErrorsForwarded: math.MaxUint64,
		ErrorsAccepted:  math.MaxUint64,
		ErrorsReceived:  math.MaxUint64,
		ErrorsWritten:   math.MaxUint64,
	}

	got := FormatStats("maximum", stats)

	maximum := fmt.Sprintf("%d", uint64(math.MaxUint64))

	keys := []string{
		"logs_attempted",
		"logs_forwarded",
		"logs_accepted",
		"logs_received",
		"logs_written",
		"errors_attempted",
		"errors_forwarded",
		"errors_accepted",
		"errors_received",
		"errors_written",
	}

	for _, key := range keys {
		want := key + "=" + maximum + " "

		if !strings.Contains(got, want) {
			t.Errorf("missing maximum counter: %s", key)
		}
	}

	if strings.Contains(got, "%!") {
		t.Errorf("unexpected formatting error: %s", got)
	}
}

func TestFormatStatsLifecycle(t *testing.T) {
	tests := []struct {
		name     string
		closed   bool
		finished bool
		want     string
	}{
		{"active", false, false, "closed=false finished=false"},
		{"draining", true, false, "closed=true finished=false"},
		{"finished", true, true, "closed=true finished=true"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			stats := Stats{
				Closed:   tt.closed,
				Finished: tt.finished,
			}

			got := FormatStats("lifecycle", stats)

			if !strings.HasSuffix(got, tt.want) {
				t.Errorf(
					"expected suffix %q; got %q",
					tt.want,
					got,
				)
			}
		})
	}
}
