package clock

import (
	"errors"
	"math"
	"testing"
	"time"
)

const (
	testMonotonicNS int64 = 10_000_000_000
	testRealtimeNS  int64 = 1_797_000_000_000_000_000
)

func testConverter(t testing.TB) Converter {
	t.Helper()

	converter, err := NewConverter(
		testMonotonicNS,
		testRealtimeNS,
		50,
	)
	if err != nil {
		t.Fatal(err)
	}

	return converter
}

func TestNewConverter(t *testing.T) {
	converter := testConverter(t)

	wantOffset := testRealtimeNS -
		testMonotonicNS

	if converter.OffsetNS() != wantOffset {
		t.Errorf(
			"offset = %d, want %d",
			converter.OffsetNS(),
			wantOffset,
		)
	}

	if converter.UncertaintyNS() != 50 {
		t.Errorf(
			"uncertainty = %d, want 50",
			converter.UncertaintyNS(),
		)
	}
}

func TestInvalidCalibration(t *testing.T) {
	tests := []struct {
		name        string
		monotonic   int64
		realtime    int64
		uncertainty int64
	}{
		{"Negative monotonic", -1, 100, 0},
		{"Zero realtime", 0, 0, 0},
		{"Negative realtime", 0, -1, 0},
		{"Negative uncertainty", 0, 100, -1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewConverter(
				tt.monotonic,
				tt.realtime,
				tt.uncertainty,
			)

			if !errors.Is(
				err,
				ErrInvalidCalibration,
			) {
				t.Fatalf(
					"expected calibration error, got %v",
					err,
				)
			}
		})
	}
}

func TestUnixNano(t *testing.T) {
	converter := testConverter(t)

	tests := []struct {
		name     string
		kernelNS uint64
		want     int64
	}{
		{
			"Calibration instant",
			uint64(testMonotonicNS),
			testRealtimeNS,
		},
		{
			"One nanosecond later",
			uint64(testMonotonicNS) + 1,
			testRealtimeNS + 1,
		},
		{
			"One second later",
			uint64(testMonotonicNS) +
				1_000_000_000,
			testRealtimeNS +
				1_000_000_000,
		},
		{
			"One second earlier",
			uint64(testMonotonicNS) -
				1_000_000_000,
			testRealtimeNS -
				1_000_000_000,
		},
		{
			"Zero monotonic timestamp",
			0,
			testRealtimeNS -
				testMonotonicNS,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := converter.UnixNano(
				tt.kernelNS,
			)
			if err != nil {
				t.Fatal(err)
			}

			if got != tt.want {
				t.Errorf(
					"epoch = %d, want %d",
					got,
					tt.want,
				)
			}
		})
	}
}

func TestConvertIdenticalTimestamps(t *testing.T) {
	converter := testConverter(t)

	timestamp, epochTime, err :=
		converter.Convert(
			uint64(testMonotonicNS) + 123,
		)

	if err != nil {
		t.Fatal(err)
	}

	want := testRealtimeNS + 123

	if epochTime != want {
		t.Errorf(
			"epoch_time = %d, want %d",
			epochTime,
			want,
		)
	}

	if timestamp.UnixNano() != epochTime {
		t.Fatalf(
			"Timestamp mismatch: point=%d field=%d",
			timestamp.UnixNano(),
			epochTime,
		)
	}

	if timestamp.Location() != time.UTC {
		t.Error("Timestamp is not UTC")
	}

	t.Logf(
		"Point timestamp: %d",
		timestamp.UnixNano(),
	)

	t.Logf(
		"epoch_time:      %d",
		epochTime,
	)
}

func TestTimestampOverflow(t *testing.T) {
	converter := testConverter(t)

	tests := []uint64{
		uint64(math.MaxInt64) + 1,
		math.MaxUint64,
		uint64(math.MaxInt64),
	}

	for _, kernelNS := range tests {
		_, err := converter.UnixNano(kernelNS)

		if !errors.Is(
			err,
			ErrTimestampOverflow,
		) {
			t.Errorf(
				"kernel=%d: expected overflow, got %v",
				kernelNS,
				err,
			)
		}
	}
}

func TestMaximumEpochTimestamp(t *testing.T) {
	converter := testConverter(t)

	kernelNS := uint64(
		math.MaxInt64 - converter.OffsetNS(),
	)

	got, err := converter.UnixNano(kernelNS)
	if err != nil {
		t.Fatal(err)
	}

	if got != math.MaxInt64 {
		t.Errorf(
			"epoch = %d, want %d",
			got,
			int64(math.MaxInt64),
		)
	}
}

func TestNegativeOffset(t *testing.T) {
	converter, err := NewConverter(
		200,
		100,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	got, err := converter.UnixNano(200)
	if err != nil {
		t.Fatal(err)
	}

	if got != 100 {
		t.Errorf("epoch = %d, want 100", got)
	}
}

func TestInvalidEpochTimestamp(t *testing.T) {
	converter, err := NewConverter(
		200,
		100,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}

	for _, kernelNS := range []uint64{0, 99, 100} {
		_, err := converter.UnixNano(kernelNS)

		if !errors.Is(
			err,
			ErrInvalidEpochTime,
		) {
			t.Errorf(
				"kernel=%d: expected epoch error, got %v",
				kernelNS,
				err,
			)
		}
	}
}

func TestConvertError(t *testing.T) {
	converter := testConverter(t)

	timestamp, epochTime, err :=
		converter.Convert(math.MaxUint64)

	if !errors.Is(
		err,
		ErrTimestampOverflow,
	) {
		t.Fatalf("unexpected error: %v", err)
	}

	if !timestamp.IsZero() || epochTime != 0 {
		t.Error(
			"Invalid conversion returned timestamp data",
		)
	}
}

var (
	benchmarkTimestamp time.Time
	benchmarkEpochNS   int64
)

func BenchmarkUnixNano(b *testing.B) {
	converter := testConverter(b)

	kernelNS := uint64(testMonotonicNS)

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		epochNS, err := converter.UnixNano(
			kernelNS,
		)
		if err != nil {
			b.Fatal(err)
		}

		benchmarkEpochNS = epochNS
	}
}

func BenchmarkConvert(b *testing.B) {
	converter := testConverter(b)

	kernelNS := uint64(testMonotonicNS)

	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		timestamp, epochNS, err :=
			converter.Convert(kernelNS)

		if err != nil {
			b.Fatal(err)
		}

		benchmarkTimestamp = timestamp
		benchmarkEpochNS = epochNS
	}
}
