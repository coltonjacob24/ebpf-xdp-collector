package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// CollectorMode identifies the destination of processed
// packet metadata.
type CollectorMode string

const (
	ModeDiscard CollectorMode = "discard"
	ModeInflux  CollectorMode = "influx"
)

type CollectorConfig struct {
	Mode CollectorMode `yaml:"mode"`
}

type InfluxConfig struct {
	URL           string        `yaml:"url"`
	Token         string        `yaml:"token"`
	Org           string        `yaml:"org"`
	Bucket        string        `yaml:"bucket"`
	BatchSize     int           `yaml:"batch_size"`
	QueueSize     int           `yaml:"queue_size"`
	FlushInterval time.Duration `yaml:"flush_interval"`
	Workers       int           `yaml:"workers"`
}

type Config struct {
	Collector  CollectorConfig `yaml:"collector"`
	Interfaces []string        `yaml:"interfaces"`
	Influx     InfluxConfig    `yaml:"influx"`
	LogLevel   string          `yaml:"log_level"`
	Telemetry  TelemetryConfig `yaml:"telemetry"`
}

// Load reads and validates the collector configuration.
func Load(filePath string) (*Config, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf(
			"read config file: %w",
			err,
		)
	}

	cfg := Config{
		LogLevel:  "info",
		Telemetry: defaultTelemetryConfig(),
	}

	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf(
			"unmarshal config file: %w",
			err,
		)
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// validate checks configuration shared by all collection
// modes before applying mode-specific requirements.
func (cfg *Config) validate() error {
	if len(cfg.Interfaces) == 0 {
		return fmt.Errorf(
			"interface must be configured",
		)
	}

	for i, iface := range cfg.Interfaces {
		if strings.TrimSpace(iface) == "" {
			return fmt.Errorf(
				"interface at index %d is empty",
				i,
			)
		}
	}

	if err := cfg.validateTelemetry(); err != nil {
		return err
	}

	switch cfg.Collector.Mode {
	case ModeDiscard:
		// Discard mode does not initialize or require
		// an InfluxDB connection.
		return nil

	case ModeInflux:
		return cfg.validateInflux()

	case "":
		return fmt.Errorf(
			"collector.mode must be configured (discard or influx)",
		)

	default:
		return fmt.Errorf(
			"unsupported collector.mode %q (expected discard or influx)",
			cfg.Collector.Mode,
		)
	}
}

// validateInflux applies database environment overrides,
// default values, and production configuration validation.
func (cfg *Config) validateInflux() error {
	if url := os.Getenv("INFLUX_URL"); url != "" {
		cfg.Influx.URL = url
	}

	if strings.TrimSpace(cfg.Influx.URL) == "" {
		return fmt.Errorf(
			"influx.url must be configured",
		)
	}

	if strings.TrimSpace(cfg.Influx.Bucket) == "" {
		return fmt.Errorf(
			"influx.bucket (database) must be configured",
		)
	}

	if cfg.Influx.BatchSize == 0 {
		cfg.Influx.BatchSize = 5000
	}

	if cfg.Influx.QueueSize == 0 {
		cfg.Influx.QueueSize = 100000
	}

	if cfg.Influx.FlushInterval == 0 {
		cfg.Influx.FlushInterval = time.Second
	}

	if cfg.Influx.BatchSize < 1 {
		return fmt.Errorf(
			"influx.batch_size must be greater than zero",
		)
	}

	if cfg.Influx.QueueSize < cfg.Influx.BatchSize {
		return fmt.Errorf(
			"influx.queue_size must be >= influx.batch_size",
		)
	}

	if cfg.Influx.FlushInterval < time.Millisecond {
		return fmt.Errorf(
			"influx.flush_interval must be at least 1ms",
		)
	}

	if cfg.Influx.Workers < 1 {
		return fmt.Errorf(
			"influx.workers must be at least 1",
		)
	}

	if token := os.Getenv("INFLUX_TOKEN"); token != "" {
		cfg.Influx.Token = token
	}

	if strings.TrimSpace(cfg.Influx.Token) == "" {
		return fmt.Errorf(
			"influx.token must be configured (set INFLUX_TOKEN)",
		)
	}

	return nil
}
