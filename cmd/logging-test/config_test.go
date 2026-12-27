package main

import (
	"io"
	"testing"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := parseConfig(nil, io.Discard)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Producers != 4 ||
		cfg.Messages != 1000 ||
		cfg.LogBuffer != 4096 ||
		cfg.ErrorBuffer != 1024 ||
		cfg.Interval != time.Millisecond ||
		cfg.Directory != "logs/test" ||
		cfg.ErrorEvery != 10 ||
		cfg.Mode != telemetry.ModeFile ||
		cfg.LogLevel != logging.INFO ||
		cfg.EventLevel != logging.INFO ||
		cfg.StatsInterval != time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	logs, errs := cfg.expectedEvents()

	if logs != 4000 || errs != 400 {
		t.Fatalf("unexpected counts: %d %d", logs, errs)
	}
}

func TestParseConfigOverrides(t *testing.T) {
	cfg, err := parseConfig([]string{
		"-producers=8",
		"-messages=10000",
		"-log-buffer=16",
		"-err-buffer=8",
		"-interval=0",
		"-dir=test-output",
		"-error-every=1",
		"-mode=discard",
		"-log-level=warn",
		"-event-level=debug",
		"-stats-interval=250ms",
	}, io.Discard)

	if err != nil {
		t.Fatal(err)
	}

	if cfg.Producers != 8 ||
		cfg.Messages != 10000 ||
		cfg.LogBuffer != 16 ||
		cfg.ErrorBuffer != 8 ||
		cfg.Interval != 0 ||
		cfg.Directory != "test-output" ||
		cfg.ErrorEvery != 1 ||
		cfg.Mode != telemetry.ModeDiscard ||
		cfg.LogLevel != logging.WARN ||
		cfg.EventLevel != logging.DEBUG ||
		cfg.StatsInterval != 250*time.Millisecond {
		t.Fatalf("unexpected overrides: %+v", cfg)
	}

	logs, errs := cfg.expectedEvents()

	if logs != 80000 || errs != 80000 {
		t.Fatalf("unexpected counts: %d %d", logs, errs)
	}
}

func TestParseConfigDisabledControls(t *testing.T) {
	cfg, err := parseConfig([]string{
		"-error-every=0",
		"-stats-interval=0",
	}, io.Discard)

	if err != nil {
		t.Fatal(err)
	}

	logs, errs := cfg.expectedEvents()

	if logs != 4000 || errs != 0 ||
		cfg.StatsInterval != 0 {
		t.Fatalf("unexpected configuration: %+v", cfg)
	}
}

func TestParseConfigDiscardWithoutBuffers(t *testing.T) {
	_, err := parseConfig([]string{
		"-mode=discard",
		"-log-buffer=0",
		"-err-buffer=0",
	}, io.Discard)

	if err != nil {
		t.Fatal(err)
	}
}

func TestParseConfigInvalid(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{"producers", []string{"-producers=0"}},
		{"messages", []string{"-messages=0"}},
		{"log_buffer", []string{"-log-buffer=0"}},
		{"error_buffer", []string{"-err-buffer=0"}},
		{"interval", []string{"-interval=-1ms"}},
		{"error_every", []string{"-error-every=-1"}},
		{"stats_interval", []string{"-stats-interval=-1s"}},
		{"mode", []string{"-mode=unknown"}},
		{"log_level", []string{"-log-level=unknown"}},
		{"event_level", []string{"-event-level=unknown"}},
		{"directory", []string{"-dir="}},
		{"unknown_flag", []string{"-unknown"}},
		{"positional", []string{"unexpected"}},
		{"invalid_integer", []string{"-messages=abc"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseConfig(tt.args, io.Discard)

			if err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}

func TestExpectedEventsRemainder(t *testing.T) {
	cfg := workloadConfig{
		Producers:  3,
		Messages:   17,
		ErrorEvery: 5,
	}

	logs, errs := cfg.expectedEvents()

	if logs != 51 || errs != 9 {
		t.Fatalf("unexpected counts: %d %d", logs, errs)
	}
}
