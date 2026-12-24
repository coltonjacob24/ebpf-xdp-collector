package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func loadTelemetryTestConfig(
	t *testing.T,
	extra string,
) (*Config, error) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yaml")

	data := `
collector:
  mode: discard
interfaces:
  - ens160
` + extra

	if err := os.WriteFile(
		path, []byte(data), 0600,
	); err != nil {
		t.Fatal(err)
	}

	return Load(path)
}

func TestTelemetryDefaults(t *testing.T) {
	cfg, err := loadTelemetryTestConfig(t, "")
	if err != nil {
		t.Fatal(err)
	}

	if cfg.LogLevel != "info" {
		t.Fatal("unexpected default log level")
	}

	if cfg.Telemetry != defaultTelemetryConfig() {
		t.Fatalf(
			"unexpected defaults: %+v",
			cfg.Telemetry,
		)
	}
}

func TestTelemetryOverrides(t *testing.T) {
	cfg, err := loadTelemetryTestConfig(t, `
log_level: DEBUG
telemetry:
  mode: file
  log_file: "custom/app.log"
  error_file: "custom/errors.log"
  log_channel_size: 8192
  error_channel_size: 2048
  stats_interval: 15s
`)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.LogLevel != "debug" {
		t.Fatal("log level normalization failed")
	}

	if cfg.Telemetry.Mode != TelemetryFile ||
		cfg.Telemetry.LogFile != "custom/app.log" ||
		cfg.Telemetry.ErrorFile != "custom/errors.log" ||
		cfg.Telemetry.LogChannelSize != 8192 ||
		cfg.Telemetry.ErrorChannelSize != 2048 ||
		cfg.Telemetry.StatsInterval != 15*time.Second {
		t.Fatalf(
			"unexpected configuration: %+v",
			cfg.Telemetry,
		)
	}

	managerCfg := cfg.Telemetry.ManagerConfig()

	if managerCfg.LogFile != cfg.Telemetry.LogFile ||
		managerCfg.ErrorFile != cfg.Telemetry.ErrorFile ||
		managerCfg.LogChannelSize != cfg.Telemetry.LogChannelSize ||
		managerCfg.ErrorChannelSize != cfg.Telemetry.ErrorChannelSize {
		t.Fatal("manager configuration conversion failed")
	}
}

func TestTelemetryPartialOverride(t *testing.T) {
	cfg, err := loadTelemetryTestConfig(t, `
telemetry:
  log_channel_size: 8192
`)
	if err != nil {
		t.Fatal(err)
	}

	expected := defaultTelemetryConfig()
	expected.LogChannelSize = 8192

	if cfg.Telemetry != expected {
		t.Fatalf(
			"partial override lost defaults: %+v",
			cfg.Telemetry,
		)
	}
}

func TestTelemetryDiscardMode(t *testing.T) {
	cfg, err := loadTelemetryTestConfig(t, `
telemetry:
  mode: discard
  log_file: ""
  error_file: ""
  log_channel_size: 0
  error_channel_size: 0
`)
	if err != nil {
		t.Fatal(err)
	}

	if cfg.Telemetry.Mode != TelemetryDiscard {
		t.Fatal("expected discard reporting mode")
	}
}

func TestTelemetryInvalidConfig(t *testing.T) {
	tests := []struct {
		name string
		yaml string
	}{
		{
			"invalid log level",
			"log_level: invalid\n",
		},
		{
			"empty log level",
			"log_level: \"\"\n",
		},
		{
			"invalid mode",
			"telemetry:\n  mode: invalid\n",
		},
		{
			"empty log path",
			"telemetry:\n  log_file: \"\"\n",
		},
		{
			"empty error path",
			"telemetry:\n  error_file: \"\"\n",
		},
		{
			"zero log capacity",
			"telemetry:\n  log_channel_size: 0\n",
		},
		{
			"negative error capacity",
			"telemetry:\n  error_channel_size: -1\n",
		},
		{
			"zero stats interval",
			"telemetry:\n  stats_interval: 0s\n",
		},
		{
			"negative stats interval",
			"telemetry:\n  stats_interval: -1s\n",
		},
		{
			"invalid stats duration",
			"telemetry:\n  stats_interval: invalid\n",
		},
		{
			"same file",
			"telemetry:\n  log_file: same.log\n  error_file: same.log\n",
		},
		{
			"equivalent paths",
			"telemetry:\n  log_file: same.log\n  error_file: ./same.log\n",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadTelemetryTestConfig(
				t, tc.yaml,
			); err == nil {
				t.Fatal("expected configuration error")
			}
		})
	}
}
