package telemetry

// Config defines the telemetry manager configuration.
type Config struct {
	LogFile          string
	ErrorFile        string
	LogChannelSize   int
	ErrorChannelSize int
}

// DefaultConfig returns the default telemetry configuration.
func DefaultConfig() Config {
	return Config{
		LogFile:          "logs/collector.log",
		ErrorFile:        "logs/error.log",
		LogChannelSize:   4096,
		ErrorChannelSize: 1024,
	}
}
