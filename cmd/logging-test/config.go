package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

type workloadConfig struct {
	Producers     int
	Messages      int
	LogBuffer     int
	ErrorBuffer   int
	Interval      time.Duration
	Directory     string
	ErrorEvery    int
	Mode          telemetry.Mode
	LogLevel      logging.Level
	EventLevel    logging.Level
	StatsInterval time.Duration
}

func parseConfig(
	args []string,
	output io.Writer,
) (workloadConfig, error) {
	var cfg workloadConfig

	flags := flag.NewFlagSet(
		"logging-test",
		flag.ContinueOnError,
	)
	flags.SetOutput(output)

	flags.IntVar(&cfg.Producers,
		"producers", 4, "Number of concurrent producers")

	flags.IntVar(&cfg.Messages,
		"messages", 1000, "Messages per producer")

	flags.IntVar(&cfg.LogBuffer,
		"log-buffer", 4096, "Log channel capacity")

	flags.IntVar(&cfg.ErrorBuffer,
		"err-buffer", 1024, "Error channel capacity")

	flags.DurationVar(&cfg.Interval,
		"interval", time.Millisecond, "Producer pacing interval")

	flags.StringVar(&cfg.Directory,
		"dir", "logs/test", "Output directory")

	flags.IntVar(&cfg.ErrorEvery,
		"error-every", 10, "Generate an error every N messages; 0 disables errors")

	flags.DurationVar(&cfg.StatsInterval,
		"stats-interval", time.Second, "Statistics interval; 0 disables periodic reporting")

	mode := flags.String(
		"mode", "file", "Telemetry mode: file or discard",
	)

	logLevel := flags.String(
		"log-level", "info", "Minimum log level",
	)

	eventLevel := flags.String(
		"event-level", "info", "Generated log event level",
	)

	if err := flags.Parse(args); err != nil {
		return cfg, err
	}

	if flags.NArg() != 0 {
		return cfg, errors.New("unexpected positional arguments")
	}

	cfg.Mode = telemetry.Mode(
		strings.ToLower(strings.TrimSpace(*mode)),
	)

	var err error

	cfg.LogLevel, err = logging.ParseLevel(*logLevel)
	if err != nil {
		return cfg, fmt.Errorf("log level: %w", err)
	}

	cfg.EventLevel, err = logging.ParseLevel(*eventLevel)
	if err != nil {
		return cfg, fmt.Errorf("event level: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return cfg, err
	}

	return cfg, nil
}

func (cfg workloadConfig) validate() error {
	switch {
	case cfg.Producers <= 0:
		return errors.New("producers must be positive")

	case cfg.Messages <= 0:
		return errors.New("messages must be positive")

	case cfg.ErrorEvery < 0:
		return errors.New("error-every cannot be negative")

	case cfg.Interval < 0:
		return errors.New("interval cannot be negative")

	case cfg.StatsInterval < 0:
		return errors.New("stats-interval cannot be negative")

	case !cfg.Mode.Valid():
		return fmt.Errorf("invalid telemetry mode %q", cfg.Mode)

	case !cfg.LogLevel.Valid():
		return errors.New("invalid minimum log level")

	case !cfg.EventLevel.Valid():
		return errors.New("invalid event log level")

	case strings.TrimSpace(cfg.Directory) == "":
		return errors.New("output directory cannot be empty")
	}

	if cfg.Mode == telemetry.ModeFile {
		if cfg.LogBuffer <= 0 || cfg.ErrorBuffer <= 0 {
			return errors.New("file mode requires positive channel capacities")
		}
	}

	max := ^uint64(0)

	if uint64(cfg.Producers) > max/uint64(cfg.Messages) {
		return errors.New("workload event count overflows uint64")
	}

	logs, errs := cfg.expectedEvents()

	if errs > max-logs {
		return errors.New("combined event count overflows uint64")
	}

	return nil
}

func (cfg workloadConfig) expectedEvents() (
	logs uint64,
	errs uint64,
) {
	logs = uint64(cfg.Producers) * uint64(cfg.Messages)

	if cfg.ErrorEvery > 0 {
		errs = uint64(cfg.Producers) *
			uint64(cfg.Messages/cfg.ErrorEvery)
	}

	return logs, errs
}
