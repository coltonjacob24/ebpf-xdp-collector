package config

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/coltonjacob24/ebpf-xdp-collector/internal/logging"
	"github.com/coltonjacob24/ebpf-xdp-collector/internal/telemetry"
)

// TelemetryMode identifies the diagnostic reporting destination.
type TelemetryMode = telemetry.Mode

const (
	TelemetryFile    = telemetry.ModeFile
	TelemetryDiscard = telemetry.ModeDiscard
)

// TelemetryConfig contains application diagnostic settings.
type TelemetryConfig struct {
	Mode             TelemetryMode `yaml:"mode"`
	LogFile          string        `yaml:"log_file"`
	ErrorFile        string        `yaml:"error_file"`
	LogChannelSize   int           `yaml:"log_channel_size"`
	ErrorChannelSize int           `yaml:"error_channel_size"`
	StatsInterval    time.Duration `yaml:"stats_interval"`
}

// defaultTelemetryConfig returns backward-compatible defaults.
func defaultTelemetryConfig() TelemetryConfig {
	defaults := telemetry.DefaultConfig()

	return TelemetryConfig{
		Mode:             TelemetryFile,
		LogFile:          defaults.LogFile,
		ErrorFile:        defaults.ErrorFile,
		LogChannelSize:   defaults.LogChannelSize,
		ErrorChannelSize: defaults.ErrorChannelSize,
		StatsInterval:    5 * time.Second,
	}
}

// validateTelemetry validates settings shared by all
// collector modes.
func (cfg *Config) validateTelemetry() error {
	level, err := logging.ParseLevel(cfg.LogLevel)
	if err != nil {
		return fmt.Errorf("log_level: %w", err)
	}

	cfg.LogLevel = strings.ToLower(string(level))

	cfg.Telemetry.Mode = TelemetryMode(
		strings.ToLower(
			strings.TrimSpace(string(cfg.Telemetry.Mode)),
		),
	)

	switch cfg.Telemetry.Mode {
	case TelemetryFile, TelemetryDiscard:

	default:
		return fmt.Errorf(
			"unsupported telemetry.mode %q (expected file or discard)",
			cfg.Telemetry.Mode,
		)
	}

	if cfg.Telemetry.StatsInterval < time.Millisecond {
		return fmt.Errorf(
			"telemetry.stats_interval must be at least 1ms",
		)
	}

	// File settings are not required in discard mode.
	if cfg.Telemetry.Mode == TelemetryDiscard {
		return nil
	}

	if strings.TrimSpace(cfg.Telemetry.LogFile) == "" {
		return fmt.Errorf(
			"telemetry.log_file must be configured",
		)
	}

	if strings.TrimSpace(cfg.Telemetry.ErrorFile) == "" {
		return fmt.Errorf(
			"telemetry.error_file must be configured",
		)
	}

	logPath, err := filepath.Abs(cfg.Telemetry.LogFile)
	if err != nil {
		return fmt.Errorf("resolve telemetry.log_file: %w", err)
	}

	errPath, err := filepath.Abs(cfg.Telemetry.ErrorFile)
	if err != nil {
		return fmt.Errorf("resolve telemetry.error_file: %w", err)
	}

	if logPath == errPath {
		return fmt.Errorf(
			"telemetry log and error files must be different",
		)
	}

	if cfg.Telemetry.LogChannelSize <= 0 {
		return fmt.Errorf(
			"telemetry.log_channel_size must be positive",
		)
	}

	if cfg.Telemetry.ErrorChannelSize <= 0 {
		return fmt.Errorf(
			"telemetry.error_channel_size must be positive",
		)
	}

	return nil
}

// ManagerConfig converts application configuration into
// the telemetry manager's configuration.
func (cfg TelemetryConfig) ManagerConfig() telemetry.Config {
	return telemetry.Config{
		LogFile:          cfg.LogFile,
		ErrorFile:        cfg.ErrorFile,
		LogChannelSize:   cfg.LogChannelSize,
		ErrorChannelSize: cfg.ErrorChannelSize,
	}
}
