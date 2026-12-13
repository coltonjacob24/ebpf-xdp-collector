package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validDiscardConfig = `
collector:
  mode: discard
interfaces:
  - ens224
  - ens256
log_level: info
`

const validInfluxConfig = `
collector:
  mode: influx
interfaces:
  - ens224
  - ens256
log_level: info
influx:
  url: http://localhost:8181
  token: test-token
  org: ""
  bucket: packet_metadata
  batch_size: 10000
  queue_size: 100000
  flush_interval: 1s
  workers: 4
`

func writeTestConfig(
	t *testing.T,
	content string,
) string {
	t.Helper()

	path := filepath.Join(
		t.TempDir(),
		"config.yaml",
	)

	if err := os.WriteFile(
		path,
		[]byte(content),
		0600,
	); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	return path
}

func clearInfluxEnvironment(t *testing.T) {
	t.Helper()

	t.Setenv("INFLUX_URL", "")
	t.Setenv("INFLUX_TOKEN", "")
}

func TestLoadDiscardMode(t *testing.T) {
	clearInfluxEnvironment(t)

	path := writeTestConfig(
		t,
		validDiscardConfig,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load discard config: %v", err)
	}

	if cfg.Collector.Mode != ModeDiscard {
		t.Errorf(
			"mode: got %q, want %q",
			cfg.Collector.Mode,
			ModeDiscard,
		)
	}

	if len(cfg.Interfaces) != 2 {
		t.Fatalf(
			"interfaces: got %d, want 2",
			len(cfg.Interfaces),
		)
	}

	if cfg.Interfaces[0] != "ens224" ||
		cfg.Interfaces[1] != "ens256" {
		t.Errorf(
			"unexpected interfaces: %v",
			cfg.Interfaces,
		)
	}

	if cfg.Influx != (InfluxConfig{}) {
		t.Errorf(
			"discard mode initialized database configuration",
		)
	}

	t.Log(
		"Discard configuration accepted without database credentials",
	)
}

func TestLoadDiscardIgnoresInfluxValidation(
	t *testing.T,
) {
	clearInfluxEnvironment(t)

	content := validDiscardConfig + `
influx:
  url: ""
  token: ""
  bucket: ""
  batch_size: -1
  queue_size: -1
  flush_interval: -1s
  workers: 0
`

	path := writeTestConfig(t, content)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf(
			"discard mode rejected unused database settings: %v",
			err,
		)
	}

	if cfg.Collector.Mode != ModeDiscard {
		t.Errorf(
			"unexpected mode: %q",
			cfg.Collector.Mode,
		)
	}
}

func TestLoadInfluxMode(t *testing.T) {
	clearInfluxEnvironment(t)

	path := writeTestConfig(
		t,
		validInfluxConfig,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load influx config: %v", err)
	}

	if cfg.Collector.Mode != ModeInflux {
		t.Errorf(
			"mode: got %q, want %q",
			cfg.Collector.Mode,
			ModeInflux,
		)
	}

	expected := InfluxConfig{
		URL:           "http://localhost:8181",
		Token:         "test-token",
		Org:           "",
		Bucket:        "packet_metadata",
		BatchSize:     10000,
		QueueSize:     100000,
		FlushInterval: time.Second,
		Workers:       4,
	}

	if cfg.Influx != expected {
		t.Error(
			"InfluxDB configuration did not match expected values",
		)
	}

	t.Log("Influx mode preserved configured database settings")
}

func TestLoadInvalidCollectorConfig(t *testing.T) {
	clearInfluxEnvironment(t)

	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "missing_mode",
			content: `
interfaces:
  - ens224
`,
			wantErr: "collector.mode must be configured",
		},
		{
			name: "empty_mode",
			content: `
collector:
  mode: ""
interfaces:
  - ens224
`,
			wantErr: "collector.mode must be configured",
		},
		{
			name: "unsupported_mode",
			content: `
collector:
  mode: unknown
interfaces:
  - ens224
`,
			wantErr: "unsupported collector.mode",
		},
		{
			name: "incorrect_mode_case",
			content: `
collector:
  mode: DISCARD
interfaces:
  - ens224
`,
			wantErr: "unsupported collector.mode",
		},
		{
			name: "missing_interfaces",
			content: `
collector:
  mode: discard
`,
			wantErr: "interface must be configured",
		},
		{
			name: "empty_interfaces",
			content: `
collector:
  mode: discard
interfaces: []
`,
			wantErr: "interface must be configured",
		},
		{
			name: "empty_interface",
			content: `
collector:
  mode: discard
interfaces:
  - ""
`,
			wantErr: "interface at index 0 is empty",
		},
		{
			name: "whitespace_interface",
			content: `
collector:
  mode: discard
interfaces:
  - ens224
  - "   "
`,
			wantErr: "interface at index 1 is empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeTestConfig(
				t,
				tt.content,
			)

			cfg, err := Load(path)

			if err == nil {
				t.Fatal("expected configuration error")
			}

			if cfg != nil {
				t.Error(
					"invalid configuration returned non-nil config",
				)
			}

			if !strings.Contains(
				err.Error(),
				tt.wantErr,
			) {
				t.Errorf(
					"error: got %q, want substring %q",
					err.Error(),
					tt.wantErr,
				)
			}
		})
	}
}

func TestLoadInvalidInfluxConfig(t *testing.T) {
	clearInfluxEnvironment(t)

	tests := []struct {
		name    string
		old     string
		new     string
		wantErr string
	}{
		{
			name:    "missing_url",
			old:     "url: http://localhost:8181",
			new:     `url: ""`,
			wantErr: "influx.url must be configured",
		},
		{
			name:    "missing_token",
			old:     "token: test-token",
			new:     `token: ""`,
			wantErr: "influx.token must be configured",
		},
		{
			name:    "missing_database",
			old:     "bucket: packet_metadata",
			new:     `bucket: ""`,
			wantErr: "influx.bucket",
		},
		{
			name:    "negative_batch_size",
			old:     "batch_size: 10000",
			new:     "batch_size: -1",
			wantErr: "influx.batch_size",
		},
		{
			name:    "queue_smaller_than_batch",
			old:     "queue_size: 100000",
			new:     "queue_size: 9999",
			wantErr: "influx.queue_size",
		},
		{
			name:    "negative_queue_size",
			old:     "queue_size: 100000",
			new:     "queue_size: -1",
			wantErr: "influx.queue_size",
		},
		{
			name:    "short_flush_interval",
			old:     "flush_interval: 1s",
			new:     "flush_interval: 500us",
			wantErr: "influx.flush_interval",
		},
		{
			name:    "negative_flush_interval",
			old:     "flush_interval: 1s",
			new:     "flush_interval: -1s",
			wantErr: "influx.flush_interval",
		},
		{
			name:    "zero_workers",
			old:     "workers: 4",
			new:     "workers: 0",
			wantErr: "influx.workers",
		},
		{
			name:    "negative_workers",
			old:     "workers: 4",
			new:     "workers: -1",
			wantErr: "influx.workers",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			content := strings.Replace(
				validInfluxConfig,
				tt.old,
				tt.new,
				1,
			)

			path := writeTestConfig(
				t,
				content,
			)

			cfg, err := Load(path)

			if err == nil {
				t.Fatal("expected InfluxDB configuration error")
			}

			if cfg != nil {
				t.Error(
					"invalid configuration returned non-nil config",
				)
			}

			if !strings.Contains(
				err.Error(),
				tt.wantErr,
			) {
				t.Errorf(
					"error: got %q, want substring %q",
					err.Error(),
					tt.wantErr,
				)
			}
		})
	}
}

func TestLoadInfluxDefaults(t *testing.T) {
	clearInfluxEnvironment(t)

	content := `
collector:
  mode: influx
interfaces:
  - ens224
influx:
  url: http://localhost:8181
  token: test-token
  bucket: packet_metadata
  workers: 1
`

	path := writeTestConfig(t, content)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load default config: %v", err)
	}

	if cfg.Influx.BatchSize != 5000 {
		t.Errorf(
			"batch size: got %d, want 5000",
			cfg.Influx.BatchSize,
		)
	}

	if cfg.Influx.QueueSize != 100000 {
		t.Errorf(
			"queue size: got %d, want 100000",
			cfg.Influx.QueueSize,
		)
	}

	if cfg.Influx.FlushInterval != time.Second {
		t.Errorf(
			"flush interval: got %s, want 1s",
			cfg.Influx.FlushInterval,
		)
	}

	if cfg.Influx.Workers != 1 {
		t.Errorf(
			"workers: got %d, want 1",
			cfg.Influx.Workers,
		)
	}
}

func TestLoadInfluxEnvironmentOverrides(t *testing.T) {
	t.Setenv(
		"INFLUX_URL",
		"http://192.0.2.10:8181",
	)

	t.Setenv(
		"INFLUX_TOKEN",
		"environment-test-token",
	)

	path := writeTestConfig(
		t,
		validInfluxConfig,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load environment config: %v", err)
	}

	if cfg.Influx.URL != "http://192.0.2.10:8181" {
		t.Errorf(
			"URL override failed: %q",
			cfg.Influx.URL,
		)
	}

	if cfg.Influx.Token != "environment-test-token" {
		t.Error("token override failed")
	}

	t.Log("Database environment overrides preserved")
}

func TestLoadInfluxEnvironmentCredentials(t *testing.T) {
	t.Setenv(
		"INFLUX_URL",
		"http://localhost:8181",
	)

	t.Setenv(
		"INFLUX_TOKEN",
		"environment-test-token",
	)

	content := `
collector:
  mode: influx
interfaces:
  - ens224
influx:
  bucket: packet_metadata
  workers: 1
`

	path := writeTestConfig(t, content)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf(
			"load environment credentials: %v",
			err,
		)
	}

	if cfg.Influx.URL != "http://localhost:8181" {
		t.Error("environment URL not applied")
	}

	if cfg.Influx.Token != "environment-test-token" {
		t.Error("environment token not applied")
	}
}

func TestLoadDiscardIgnoresEnvironment(t *testing.T) {
	t.Setenv(
		"INFLUX_URL",
		"http://192.0.2.10:8181",
	)

	t.Setenv(
		"INFLUX_TOKEN",
		"environment-test-token",
	)

	path := writeTestConfig(
		t,
		validDiscardConfig,
	)

	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("load discard config: %v", err)
	}

	if cfg.Influx != (InfluxConfig{}) {
		t.Error(
			"discard mode applied unused database environment variables",
		)
	}
}

func TestLoadMissingFile(t *testing.T) {
	path := filepath.Join(
		t.TempDir(),
		"missing.yaml",
	)

	cfg, err := Load(path)

	if err == nil {
		t.Fatal("expected missing file error")
	}

	if cfg != nil {
		t.Error("missing file returned non-nil config")
	}

	if !strings.Contains(
		err.Error(),
		"read config file",
	) {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestLoadMalformedYAML(t *testing.T) {
	path := writeTestConfig(
		t,
		"collector: [invalid",
	)

	cfg, err := Load(path)

	if err == nil {
		t.Fatal("expected malformed YAML error")
	}

	if cfg != nil {
		t.Error("malformed YAML returned non-nil config")
	}

	if !strings.Contains(
		err.Error(),
		"unmarshal config file",
	) {
		t.Errorf("unexpected error: %v", err)
	}
}
